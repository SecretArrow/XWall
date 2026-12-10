//! Windows connection table (GetExtendedTcpTable/GetExtendedUdpTable).
//!
//! Mirrors simplewall's `src/network.c`: a periodic refresh that
//! enumerates TCP4/TCP6/UDP4/UDP6 owner-module tables and computes
//! per-socket download/upload rates from real byte counters
//! (GetPerTcpConnectionEStats — collection is enabled on first sight of
//! each connection, cumulative bytes are diffed between passes).
//!
//! Rows are read through the real `MIB_*ROW_OWNER_MODULE` types with
//! `size_of`-driven strides, so the layout can never drift from what
//! the OS actually wrote (the earlier byte-offset parser mismatched the
//! requested table class and produced garbage rows).

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    MIB_TCP6ROW_OWNER_MODULE, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCPROW_OWNER_MODULE,
    MIB_UDP6ROW_OWNER_MODULE, MIB_UDPROW_OWNER_MODULE,
};
use xwall_core::net::{ConnState, ConnectionInfo, Proto};
use xwall_core::stats::rate_per_sec;

/// Errors from the table scan.
#[derive(Debug)]
pub struct ConnError(pub String);

impl std::fmt::Display for ConnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "conntable: {}", self.0)
    }
}

impl std::error::Error for ConnError {}

/// Live connection table with per-socket byte counters.
///
/// TCP byte accounting uses `GetPerTcpConnectionEStats` cumulative
/// Data-in/out counters (the same source simplewall uses); collection is
/// enabled per connection on first sight, so rates appear from the second
/// pass. UDP byte accounting rides on the AFD ETW session (v0.2); UDP
/// rows report connection counts only.
pub struct ConnectionTable {
    last: Vec<ConnectionInfo>,
    last_tick_ms: u64,
    /// Connections whose per-connection stats collection was enabled.
    stats_enabled: HashSet<SocketKey>,
}

impl Default for ConnectionTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionTable {
    pub fn new() -> Self {
        Self {
            last: Vec::new(),
            last_tick_ms: 0,
            stats_enabled: HashSet::new(),
        }
    }

    /// Simulator-parity hook: nothing to seed on Windows.
    pub fn seed_demo_if_empty(&mut self) -> bool {
        false
    }

    /// One monitoring pass (simulator-compatible name); returns rows with
    /// rates against the previous pass.
    pub fn tick(&mut self) -> Vec<ConnectionInfo> {
        self.refresh().unwrap_or_default()
    }

    /// One refresh pass; returns rows with rates against the previous pass.
    pub fn refresh(&mut self) -> Result<Vec<ConnectionInfo>, ConnError> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let dt = now_ms.saturating_sub(self.last_tick_ms).max(1).min(60_000);
        let mut rows = unsafe { enumerate_sockets(&mut self.stats_enabled)? };
        // Drop stats bookkeeping for sockets that no longer exist. Build
        // the key set once (O(n)) instead of re-hashing a SocketKey per
        // comparison (O(enabled × rows) — visible at thousands of sockets).
        let live: HashSet<SocketKey> = rows.iter().map(SocketKey::of).collect();
        self.stats_enabled.retain(|k| live.contains(k));
        let prev: std::collections::HashMap<SocketKey, (u64, u64)> = self
            .last
            .iter()
            .map(|r| (SocketKey::of(r), (r.bytes_in, r.bytes_out)))
            .collect();
        for row in rows.iter_mut() {
            if let Some((pin, pout)) = prev.get(&SocketKey::of(row)) {
                // Skip the first pass after counters appear: the diff
                // against a zero "previous" would show the connection's
                // entire cumulative count as a one-tick rate spike.
                if *pin == 0 && *pout == 0 && row.bytes_in + row.bytes_out > 0 {
                    continue;
                }
                row.rate_in = rate_per_sec(*pin, row.bytes_in, dt);
                row.rate_out = rate_per_sec(*pout, row.bytes_out, dt);
            }
        }
        self.last = rows.clone();
        self.last_tick_ms = now_ms;
        Ok(rows)
    }
}

/// Stable identity of a socket across passes.
#[derive(Hash, PartialEq, Eq, Clone)]
struct SocketKey {
    proto: u8,
    local: IpAddr,
    local_port: u16,
    remote: IpAddr,
    remote_port: u16,
    pid: u32,
}

impl SocketKey {
    fn of(r: &ConnectionInfo) -> Self {
        Self {
            proto: r.proto.number(),
            local: r.local_addr,
            local_port: r.local_port,
            remote: r.remote_addr,
            remote_port: r.remote_port,
            pid: r.pid,
        }
    }
}

/// Network-order u32 → Ipv4Addr (dwLocalAddr is stored big-endian).
fn v4_from_net_order(x: u32) -> Ipv4Addr {
    Ipv4Addr::from(x.swap_bytes())
}

/// MIB ports are big-endian in the low 16 bits: byteswap the low half.
fn port_from_mib(x: u32) -> u16 {
    ((x & 0xFFFF) as u16).swap_bytes()
}

unsafe fn enum_table(
    mut fill: impl FnMut(*mut std::ffi::c_void, *mut u32) -> u32,
) -> Result<Vec<u8>, ConnError> {
    let mut size: u32 = 0;
    let mut hr = fill(std::ptr::null_mut(), &mut size);
    if hr != 0 && hr != 122 {
        return Err(ConnError(format!("table size hr=0x{hr:08x}")));
    }
    if size < 4 {
        return Err(ConnError("table size 0".into()));
    }
    let mut buf = vec![0u8; size as usize];
    hr = fill(buf.as_mut_ptr() as *mut _, &mut size);
    if hr != 0 {
        return Err(ConnError(format!("table fill hr=0x{hr:08x}")));
    }
    Ok(buf)
}

/// Read `num` fixed-size rows out of an owner-module table buffer.
///
/// `T` is the real row type (e.g. `MIB_TCPROW_OWNER_MODULE`); the buffer
/// is `[u32 num; T rows[num]]` with possible tail padding, so both the
/// stride and the row pointer come from `size_of::<T>()` — never from a
/// hand-counted offset.
unsafe fn rows_of<T: Copy>(buf: &[u8]) -> Vec<T> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let num = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
    let stride = std::mem::size_of::<T>();
    // MIB_*TABLE_OWNER_MODULE layout: dwNumEntries(u32) then the row
    // array aligned to the row type's alignment (8 for these rows) —
    // i.e. rows begin at offset 8 (4 header + 4 padding), not 4.
    let align = std::mem::align_of::<T>();
    // Round the 4-byte header up to the row alignment (8 for these
    // rows): rows begin at offset 8 (4 header + 4 padding), not 4.
    let base_off = (4 + align - 1) & !(align - 1);
    if buf.len() < base_off {
        return Vec::new();
    }
    let avail = buf[base_off..].len() / stride;
    let n = num.min(avail); // never trust the header past the buffer
                            // Copy rows out of the buffer instead of forming references at
                            // potentially-unaligned offsets; copy_nonoverlapping handles
                            // unaligned source reads safely and returns owned rows.
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let mut tmp = std::mem::MaybeUninit::<T>::zeroed();
        std::ptr::copy_nonoverlapping(
            buf.as_ptr().add(base_off + i * stride) as *const T,
            tmp.as_mut_ptr(),
            1,
        );
        out.push(tmp.assume_init());
    }
    out
}

unsafe fn enumerate_sockets(
    stats_enabled: &mut HashSet<SocketKey>,
) -> Result<Vec<ConnectionInfo>, ConnError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    // TCP_TABLE_OWNER_MODULE_ALL = 8, UDP_TABLE_OWNER_MODULE = 2: the row
    // types above match exactly these table classes.
    let mut rows: Vec<ConnectionInfo> = Vec::new();

    let tcp4 = enum_table(|buf, size| GetExtendedTcpTable(buf, size, 0, AF_INET as u32, 8, 0))?;
    for r in rows_of::<MIB_TCPROW_OWNER_MODULE>(&tcp4) {
        parse_tcp_row(
            r.dwState,
            IpAddr::V4(v4_from_net_order(r.dwLocalAddr)),
            port_from_mib(r.dwLocalPort),
            IpAddr::V4(v4_from_net_order(r.dwRemoteAddr)),
            port_from_mib(r.dwRemotePort),
            r.dwOwningPid,
            filetime_to_unix_ms(r.liCreateTimestamp),
            None,
            stats_enabled,
            &mut rows,
        );
    }

    let tcp6 = enum_table(|buf, size| GetExtendedTcpTable(buf, size, 0, AF_INET6 as u32, 8, 0))?;
    for r in rows_of::<MIB_TCP6ROW_OWNER_MODULE>(&tcp6) {
        parse_tcp_row(
            r.dwState,
            IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
            port_from_mib(r.dwLocalPort),
            IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)),
            port_from_mib(r.dwRemotePort),
            r.dwOwningPid,
            filetime_to_unix_ms(r.liCreateTimestamp),
            Some((r.dwLocalScopeId, r.dwRemoteScopeId)),
            stats_enabled,
            &mut rows,
        );
    }

    let udp4 = enum_table(|buf, size| GetExtendedUdpTable(buf, size, 0, AF_INET as u32, 2, 0))?;
    for r in rows_of::<MIB_UDPROW_OWNER_MODULE>(&udp4) {
        rows.push(udp_row(
            IpAddr::V4(v4_from_net_order(r.dwLocalAddr)),
            port_from_mib(r.dwLocalPort),
            r.dwOwningPid,
            filetime_to_unix_ms(r.liCreateTimestamp),
        ));
    }

    let udp6 = enum_table(|buf, size| GetExtendedUdpTable(buf, size, 0, AF_INET6 as u32, 2, 0))?;
    for r in rows_of::<MIB_UDP6ROW_OWNER_MODULE>(&udp6) {
        rows.push(udp_row(
            IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
            port_from_mib(r.dwLocalPort),
            r.dwOwningPid,
            filetime_to_unix_ms(r.liCreateTimestamp),
        ));
    }
    Ok(rows)
}

fn udp_row(local: IpAddr, lport: u16, pid: u32, ts: i64) -> ConnectionInfo {
    ConnectionInfo {
        local_addr: local,
        local_port: lport,
        remote_addr: match local {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        },
        remote_port: 0,
        proto: Proto::Udp,
        state: ConnState::Bound,
        pid,
        app_id: String::new(),
        bytes_in: 0,
        bytes_out: 0,
        rate_in: 0.0,
        rate_out: 0.0,
        first_seen: ts,
    }
}

/// One TCP row (v4 or v6 unified) → ConnectionInfo with EStats counters.
/// `v6_scope` carries the (local, remote) IPv6 scope ids from the
/// enumerated row — needed to rebuild a MIB_TCP6ROW the EStats API can
/// actually find for link-local connections.
#[allow(clippy::too_many_arguments)]
fn parse_tcp_row(
    state: u32,
    local: IpAddr,
    lport: u16,
    remote: IpAddr,
    rport: u16,
    pid: u32,
    ts: i64,
    v6_scope: Option<(u32, u32)>,
    stats_enabled: &mut HashSet<SocketKey>,
    rows: &mut Vec<ConnectionInfo>,
) {
    let mut conn = ConnectionInfo {
        local_addr: local,
        local_port: lport,
        remote_addr: remote,
        remote_port: rport,
        proto: Proto::Tcp,
        state: ConnState::from_mib(state),
        pid,
        app_id: String::new(),
        bytes_in: 0,
        bytes_out: 0,
        rate_in: 0.0,
        rate_out: 0.0,
        first_seen: ts,
    };
    // Real byte counters for established-ish TCP traffic. LISTEN/Closed/
    // DeleteTcb states never have a per-connection TCB: enabling stats
    // there just burns a failing syscall every pass forever.
    if (3..=11).contains(&state) {
        let key = SocketKey::of(&conn);
        let (bin, bout) = unsafe { tcp_estats_bytes(&conn, v6_scope, stats_enabled, &key) };
        conn.bytes_in = bin;
        conn.bytes_out = bout;
    }
    rows.push(conn);
}

/// Cumulative TCP byte counters via the per-connection stats API.
/// `known` tracks the sockets whose collection was already enabled.
///
/// The row is rebuilt as a plain `MIB_TCPROW_LH`/`MIB_TCP6ROW` from the
/// parsed fields — exactly the shape the EStats API expects for that
/// connection.
unsafe fn tcp_estats_bytes(
    conn: &ConnectionInfo,
    v6_scope: Option<(u32, u32)>,
    known: &mut HashSet<SocketKey>,
    key: &SocketKey,
) -> (u64, u64) {
    use windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCP6ROW;
    use windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCP_STATE;
    let v6 = conn.local_addr.is_ipv6();
    let mib_state = conn.state.mib_code();
    if v6 {
        let mut row: MIB_TCP6ROW = std::mem::zeroed();
        row.State = mib_state as MIB_TCP_STATE;
        row.LocalAddr = in6_addr(conn.local_addr);
        row.dwLocalPort = to_mib_port(conn.local_port);
        row.RemoteAddr = in6_addr(conn.remote_addr);
        row.dwRemotePort = to_mib_port(conn.remote_port);
        // Scope ids matter for link-local (fe80::) connections: without
        // them the rebuilt row does not identify the real connection and
        // the EStats lookup fails.
        if let Some((ls, rs)) = v6_scope {
            row.dwLocalScopeId = ls;
            row.dwRemoteScopeId = rs;
        }
        tcp_estats_v6(&row, known, key)
    } else {
        let row = MIB_TCPROW_LH {
            Anonymous: MIB_TCPROW_LH_0 { dwState: mib_state },
            dwLocalAddr: to_mib_v4(conn.local_addr),
            dwLocalPort: to_mib_port(conn.local_port),
            dwRemoteAddr: to_mib_v4(conn.remote_addr),
            dwRemotePort: to_mib_port(conn.remote_port),
        };
        tcp_estats_v4(&row, known, key)
    }
}

/// V4 branch of the EStats counter read (see `tcp_estats_bytes`).
unsafe fn tcp_estats_v4(
    row: &MIB_TCPROW_LH,
    known: &mut HashSet<SocketKey>,
    key: &SocketKey,
) -> (u64, u64) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetPerTcpConnectionEStats, SetPerTcpConnectionEStats, TCP_ESTATS_DATA_ROD_v0,
        TCP_ESTATS_DATA_RW_v0, TcpConnectionEstatsData,
    };
    if !known.contains(key) {
        let rw = TCP_ESTATS_DATA_RW_v0 {
            EnableCollection: 1,
        };
        let hr = SetPerTcpConnectionEStats(
            row,
            TcpConnectionEstatsData,
            &rw as *const _ as *const u8,
            0,
            std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>() as u32,
            0,
        );
        if hr == 0 {
            known.insert(key.clone());
        }
        return (0, 0);
    }
    let mut rod: TCP_ESTATS_DATA_ROD_v0 = std::mem::zeroed();
    let hr = GetPerTcpConnectionEStats(
        row,
        TcpConnectionEstatsData,
        std::ptr::null_mut(),
        0,
        0,
        std::ptr::null_mut(),
        0,
        0,
        &mut rod as *mut _ as *mut u8,
        0,
        std::mem::size_of::<TCP_ESTATS_DATA_ROD_v0>() as u32,
    );
    if hr != 0 {
        return (0, 0);
    }
    (rod.DataBytesIn, rod.DataBytesOut)
}

/// V6 branch of the EStats counter read (see `tcp_estats_bytes`).
unsafe fn tcp_estats_v6(
    row: &windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCP6ROW,
    known: &mut HashSet<SocketKey>,
    key: &SocketKey,
) -> (u64, u64) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetPerTcp6ConnectionEStats, SetPerTcp6ConnectionEStats, TCP_ESTATS_DATA_ROD_v0,
        TCP_ESTATS_DATA_RW_v0, TcpConnectionEstatsData,
    };
    if !known.contains(key) {
        let rw = TCP_ESTATS_DATA_RW_v0 {
            EnableCollection: 1,
        };
        let hr = SetPerTcp6ConnectionEStats(
            row,
            TcpConnectionEstatsData,
            &rw as *const _ as *const u8,
            0,
            std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>() as u32,
            0,
        );
        if hr == 0 {
            known.insert(key.clone());
        }
        return (0, 0);
    }
    let mut rod: TCP_ESTATS_DATA_ROD_v0 = std::mem::zeroed();
    let hr = GetPerTcp6ConnectionEStats(
        row,
        TcpConnectionEstatsData,
        std::ptr::null_mut(),
        0,
        0,
        std::ptr::null_mut(),
        0,
        0,
        &mut rod as *mut _ as *mut u8,
        0,
        std::mem::size_of::<TCP_ESTATS_DATA_ROD_v0>() as u32,
    );
    if hr != 0 {
        return (0, 0);
    }
    (rod.DataBytesIn, rod.DataBytesOut)
}

/// Ipv4Addr → MIB dword (big-endian bytes in a little-endian dword).
fn to_mib_v4(a: IpAddr) -> u32 {
    match a {
        IpAddr::V4(v) => u32::from(v).swap_bytes(),
        _ => 0,
    }
}

/// Port → MIB dword: big-endian (network order) in the LOW 16 bits,
/// e.g. 443 (0x01BB) → 0x0000BB01. Mirrors `port_from_mib`.
fn to_mib_port(p: u16) -> u32 {
    u32::from(p.swap_bytes())
}

/// liCreateTimestamp is a FILETIME (100ns since 1601-01-01); the row
/// contract is unix milliseconds. 0 (unknown) maps to 0.
fn filetime_to_unix_ms(ticks: i64) -> i64 {
    if ticks <= 0 {
        return 0;
    }
    const MS_FROM_1601_TO_1970: i64 = 11_644_473_600_000;
    let ms = ticks / 10_000 - MS_FROM_1601_TO_1970;
    ms.max(0)
}

#[cfg(test)]
#[test]
fn to_mib_port_roundtrip() {
    // port_from_mib(to_mib_port(p)) == p for every port shape.
    for p in [0u16, 53, 443, 80, 65535] {
        assert_eq!(port_from_mib(to_mib_port(p)), p, "port {p}");
    }
    assert_eq!(to_mib_port(443), 0x0000_BB01);
}

fn in6_addr(a: IpAddr) -> windows_sys::Win32::Networking::WinSock::IN6_ADDR {
    let mut s: windows_sys::Win32::Networking::WinSock::IN6_ADDR = unsafe { std::mem::zeroed() };
    if let IpAddr::V6(v6) = a {
        s.u.Byte = v6.octets();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_byteswap() {
        // 443 = 0x01BB; MIB stores big-endian in the low 16 bits →
        // a little-endian read gives 0xBB01 → 0x01BB after swap back.
        // The second assertion documents the inverse on the SAME host
        // (endianness-independent phrasing: swapped input decodes to the
        // byte-swapped port), which holds on any target endianness.
        assert_eq!(port_from_mib(0xBB01), 443);
        let swapped = 443u16.swap_bytes(); // 47871 on LE, 443 on BE hosts
        assert_eq!(port_from_mib(0x01BB), swapped);
    }

    #[test]
    fn v4_net_order() {
        // 127.0.0.1 little-endian dword = 0x0100007f; net order swap.
        assert_eq!(v4_from_net_order(0x0100_007f), Ipv4Addr::new(127, 0, 0, 1));
    }

    #[test]
    fn row_sizes_match_windows_abi() {
        // The fixed-size real row types: stride comes from the compiler,
        // but pin the values so a crate upgrade that changes layout
        // fails loudly here instead of misparsing tables at runtime.
        assert_eq!(std::mem::size_of::<MIB_TCPROW_OWNER_MODULE>(), 160);
        assert_eq!(std::mem::size_of::<MIB_TCP6ROW_OWNER_MODULE>(), 192);
        assert_eq!(
            std::mem::size_of::<MIB_UDPROW_OWNER_MODULE>(),
            160,
            "MIB_UDPROW_OWNER_MODULE has a 4-byte flags union before the module array"
        );
        assert_eq!(std::mem::size_of::<MIB_UDP6ROW_OWNER_MODULE>(), 176);
    }

    #[test]
    fn rows_of_respects_buffer_end() {
        // Header says 3 rows but the buffer only holds 1 → must yield 1.
        // Rows begin at offset 8 (align-rounded header), so one row needs
        // 8 + row bytes; a 4 + row buffer holds zero rows.
        let row = std::mem::size_of::<MIB_TCPROW_OWNER_MODULE>();
        let mut buf = vec![0u8; 8 + row];
        buf[0..4].copy_from_slice(&3u32.to_le_bytes());
        let got = unsafe { rows_of::<MIB_TCPROW_OWNER_MODULE>(&buf) };
        assert_eq!(got.len(), 1);
        // And a buffer too small for any row yields none (no panic).
        let short = vec![0u8; 4 + row];
        assert_eq!(
            unsafe { rows_of::<MIB_TCPROW_OWNER_MODULE>(&short) }.len(),
            0
        );
    }

    #[test]
    fn filetime_to_unix_ms_matches_epoch() {
        // 2026-12-10T00:00:00Z = 1796860800 s = 1796860800000 ms; ticks
        // = (ms + 11644473600000) * 10000.
        let ticks = (1_796_860_800_000i64 + 11_644_473_600_000) * 10_000;
        assert_eq!(filetime_to_unix_ms(ticks), 1_796_860_800_000);
        assert_eq!(filetime_to_unix_ms(0), 0);
        assert_eq!(filetime_to_unix_ms(-5), 0);
    }
}
