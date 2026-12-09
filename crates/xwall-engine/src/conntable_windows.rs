//! Windows connection table (GetExtendedTcpTable/GetExtendedUdpTable).
//!
//! Mirrors simplewall's `src/network.c`: a periodic refresh that
//! enumerates TCP4/TCP6/UDP4/UDP6 owner-module tables and computes
//! per-socket download/upload rates from real byte counters
//! (GetPerTcpConnectionEStats — collection is enabled on first sight of
//! each connection, cumulative bytes are diffed between passes).

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    MIB_TCP6ROW, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCP_STATE,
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
        let dt = now_ms.saturating_sub(self.last_tick_ms).max(1);
        let mut rows = unsafe { enumerate_sockets(&mut self.stats_enabled)? };
        // Drop stats bookkeeping for sockets that no longer exist.
        self.stats_enabled
            .retain(|k| rows.iter().any(|r| SocketKey::of(r) == *k));
        let prev: std::collections::HashMap<SocketKey, (u64, u64)> = self
            .last
            .iter()
            .map(|r| (SocketKey::of(r), (r.bytes_in, r.bytes_out)))
            .collect();
        for row in rows.iter_mut() {
            if let Some((pin, pout)) = prev.get(&SocketKey::of(row)) {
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
    let mut buf = vec![0u8; size as usize];
    hr = fill(buf.as_mut_ptr() as *mut _, &mut size);
    if hr != 0 {
        return Err(ConnError(format!("table fill hr=0x{hr:08x}")));
    }
    Ok(buf)
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn read_i64(b: &[u8], off: usize) -> i64 {
    i64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// Layout (all little-endian): DWORD num; rows[num] where a row is
/// { state(4) localAddr(4) localPort(4) remoteAddr(4) remotePort(4)
///   pid(4) createTs(8) module(64) } = 88 bytes.
const TCP4_ROW: usize = 88;

/// TCP6 row: local(16) scope(4) port(4) remote(16) scope(4) port(4)
/// state(4) pid(4) ts(8) module(64) = 112.
const TCP6_ROW: usize = 112;

/// UDP4 row: localAddr(4) port(4) pid(4) ts(8) module(64) = 80.
const UDP4_ROW: usize = 80;

/// UDP6 row: local(16) scope(4) port(4) pid(4) ts(8) module(64) = 96.
const UDP6_ROW: usize = 96;

unsafe fn enumerate_sockets(
    stats_enabled: &mut HashSet<SocketKey>,
) -> Result<Vec<ConnectionInfo>, ConnError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    let mut rows: Vec<ConnectionInfo> = Vec::new();

    let tcp4 = enum_table(|buf, size| GetExtendedTcpTable(buf, size, 0, AF_INET as u32, 5, 0))?;
    parse_tcp4(&tcp4, &mut rows, stats_enabled);

    let tcp6 = enum_table(|buf, size| GetExtendedTcpTable(buf, size, 0, AF_INET6 as u32, 5, 0))?;
    parse_tcp6(&tcp6, &mut rows, stats_enabled);

    let udp4 = enum_table(|buf, size| GetExtendedUdpTable(buf, size, 0, AF_INET as u32, 2, 0))?;
    parse_udp4(&udp4, &mut rows);

    let udp6 = enum_table(|buf, size| GetExtendedUdpTable(buf, size, 0, AF_INET6 as u32, 2, 0))?;
    parse_udp6(&udp6, &mut rows);

    Ok(rows)
}

/// Cumulative TCP byte counters via the per-connection stats API.
/// `known` tracks the sockets whose collection was already enabled.
unsafe fn tcp_estats_bytes(
    row_ptr: *const std::ffi::c_void,
    v6: bool,
    known: &mut HashSet<SocketKey>,
    key: &SocketKey,
) -> (u64, u64) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetPerTcp6ConnectionEStats, GetPerTcpConnectionEStats, SetPerTcp6ConnectionEStats,
        SetPerTcpConnectionEStats, TCP_ESTATS_DATA_ROD_v0, TCP_ESTATS_DATA_RW_v0,
        TcpConnectionEstatsData,
    };
    if !known.contains(key) {
        let rw = TCP_ESTATS_DATA_RW_v0 {
            EnableCollection: 1,
        };
        let hr = if v6 {
            SetPerTcp6ConnectionEStats(
                row_ptr as *const _,
                TcpConnectionEstatsData,
                &rw as *const _ as *const u8,
                0,
                std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>() as u32,
                0,
            )
        } else {
            SetPerTcpConnectionEStats(
                row_ptr as *const _,
                TcpConnectionEstatsData,
                &rw as *const _ as *const u8,
                0,
                std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>() as u32,
                0,
            )
        };
        if hr == 0 {
            known.insert(key.clone());
        }
        return (0, 0);
    }
    let mut rod: TCP_ESTATS_DATA_ROD_v0 = std::mem::zeroed();
    let hr = if v6 {
        GetPerTcp6ConnectionEStats(
            row_ptr as *const _,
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
        )
    } else {
        GetPerTcpConnectionEStats(
            row_ptr as *const _,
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
        )
    };
    if hr != 0 {
        return (0, 0);
    }
    (rod.DataBytesIn, rod.DataBytesOut)
}

fn parse_tcp4(buf: &[u8], rows: &mut Vec<ConnectionInfo>, known: &mut HashSet<SocketKey>) {
    if buf.len() < 4 {
        return;
    }
    let num = read_u32(buf, 0) as usize;
    let mut off = 4;
    for _ in 0..num {
        if off + TCP4_ROW > buf.len() {
            break;
        }
        let state = read_u32(buf, off);
        let local = read_u32(buf, off + 4);
        let lport = read_u32(buf, off + 8);
        let remote = read_u32(buf, off + 12);
        let rport = read_u32(buf, off + 16);
        let pid = read_u32(buf, off + 20);
        let ts = read_i64(buf, off + 24);
        let mut conn = ConnectionInfo {
            local_addr: IpAddr::V4(v4_from_net_order(local)),
            local_port: port_from_mib(lport),
            remote_addr: IpAddr::V4(v4_from_net_order(remote)),
            remote_port: port_from_mib(rport),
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
        // Real byte counters for established-ish TCP traffic.
        if state >= 1 && state <= 12 {
            let row = MIB_TCPROW_LH {
                Anonymous: MIB_TCPROW_LH_0 { dwState: state },
                dwLocalAddr: local,
                dwLocalPort: lport,
                dwRemoteAddr: remote,
                dwRemotePort: rport,
            };
            let key = SocketKey::of(&conn);
            let (bin, bout) = unsafe {
                tcp_estats_bytes(
                    &row as *const _ as *const std::ffi::c_void,
                    false,
                    known,
                    &key,
                )
            };
            conn.bytes_in = bin;
            conn.bytes_out = bout;
        }
        rows.push(conn);
        off += TCP4_ROW;
    }
}

fn parse_tcp6(buf: &[u8], rows: &mut Vec<ConnectionInfo>, known: &mut HashSet<SocketKey>) {
    if buf.len() < 4 {
        return;
    }
    let num = read_u32(buf, 0) as usize;
    let mut off = 4;
    for _ in 0..num {
        if off + TCP6_ROW > buf.len() {
            break;
        }
        let local: [u8; 16] = buf[off..off + 16].try_into().unwrap();
        let lscope = read_u32(buf, off + 16);
        let lport = read_u32(buf, off + 20);
        let remote: [u8; 16] = buf[off + 24..off + 40].try_into().unwrap();
        let rscope = read_u32(buf, off + 40);
        let rport = read_u32(buf, off + 44);
        let state = read_u32(buf, off + 48);
        let pid = read_u32(buf, off + 52);
        let ts = read_i64(buf, off + 56);
        let mut conn = ConnectionInfo {
            local_addr: IpAddr::V6(Ipv6Addr::from(local)),
            local_port: port_from_mib(lport),
            remote_addr: IpAddr::V6(Ipv6Addr::from(remote)),
            remote_port: port_from_mib(rport),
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
        if state >= 1 && state <= 12 {
            let mut row: MIB_TCP6ROW = unsafe { std::mem::zeroed() };
            row.State = state as MIB_TCP_STATE;
            row.LocalAddr = in6_addr(local);
            row.dwLocalScopeId = lscope;
            row.dwLocalPort = lport;
            row.RemoteAddr = in6_addr(remote);
            row.dwRemoteScopeId = rscope;
            row.dwRemotePort = rport;
            let key = SocketKey::of(&conn);
            let (bin, bout) = unsafe {
                tcp_estats_bytes(
                    &row as *const _ as *const std::ffi::c_void,
                    true,
                    known,
                    &key,
                )
            };
            conn.bytes_in = bin;
            conn.bytes_out = bout;
        }
        rows.push(conn);
        off += TCP6_ROW;
    }
}

fn in6_addr(bytes: [u8; 16]) -> windows_sys::Win32::Networking::WinSock::IN6_ADDR {
    let mut a: windows_sys::Win32::Networking::WinSock::IN6_ADDR = unsafe { std::mem::zeroed() };
    a.u.Byte = bytes;
    a
}

fn parse_udp4(buf: &[u8], rows: &mut Vec<ConnectionInfo>) {
    if buf.len() < 4 {
        return;
    }
    let num = read_u32(buf, 0) as usize;
    let mut off = 4;
    for _ in 0..num {
        if off + UDP4_ROW > buf.len() {
            break;
        }
        let local = read_u32(buf, off);
        let lport = read_u32(buf, off + 4);
        let pid = read_u32(buf, off + 8);
        let ts = read_i64(buf, off + 12);
        rows.push(ConnectionInfo {
            local_addr: IpAddr::V4(v4_from_net_order(local)),
            local_port: port_from_mib(lport),
            remote_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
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
        });
        off += UDP4_ROW;
    }
}

fn parse_udp6(buf: &[u8], rows: &mut Vec<ConnectionInfo>) {
    if buf.len() < 4 {
        return;
    }
    let num = read_u32(buf, 0) as usize;
    let mut off = 4;
    for _ in 0..num {
        if off + UDP6_ROW > buf.len() {
            break;
        }
        let local: [u8; 16] = buf[off..off + 16].try_into().unwrap();
        let lport = read_u32(buf, off + 16);
        let pid = read_u32(buf, off + 20);
        let ts = read_i64(buf, off + 24);
        rows.push(ConnectionInfo {
            local_addr: IpAddr::V6(Ipv6Addr::from(local)),
            local_port: port_from_mib(lport),
            remote_addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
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
        });
        off += UDP6_ROW;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_byteswap() {
        // 443 = 0x01BB; MIB stores big-endian in the low 16 bits →
        // little-endian read gives 0xBB01 → 0x01BB after swap back.
        assert_eq!(port_from_mib(0xBB01), 443);
        assert_eq!(port_from_mib(0x01BB), 47871);
    }

    #[test]
    fn v4_net_order() {
        // 127.0.0.1 little-endian dword = 0x0100007f; net order swap.
        assert_eq!(v4_from_net_order(0x0100_007f), Ipv4Addr::new(127, 0, 0, 1));
    }

    #[test]
    fn parse_tcp4_layout() {
        let mut buf: Vec<u8> = vec![0; 4 + TCP4_ROW];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        let row_off = 4;
        buf[row_off..row_off + 4].copy_from_slice(&5u32.to_le_bytes()); // ESTABLISHED
                                                                        // 127.0.0.1 network order = 7F 00 00 01 → LE dword 0x0100_007f
        buf[row_off + 4..row_off + 8].copy_from_slice(&0x0100_007fu32.to_le_bytes());
        buf[row_off + 8..row_off + 12].copy_from_slice(&0xBB01u32.to_le_bytes()); // port 443
        buf[row_off + 12..row_off + 16].copy_from_slice(&0x0101_0101u32.to_le_bytes());
        buf[row_off + 16..row_off + 20].copy_from_slice(&0xBB01u32.to_le_bytes());
        buf[row_off + 20..row_off + 24].copy_from_slice(&4242u32.to_le_bytes());
        let mut rows = Vec::new();
        let mut known = HashSet::new();
        // tcp_estats_bytes is a real FFI call; on the test host (Linux CI
        // never runs this file, Windows dev boxes do) it is safe: Set/Get
        // fail with an error code and we keep zeros.
        parse_tcp4(&buf, &mut rows, &mut known);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].local_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(rows[0].local_port, 443);
        assert_eq!(rows[0].remote_port, 443);
        assert_eq!(rows[0].pid, 4242);
        assert_eq!(rows[0].state, ConnState::Established);
    }
}
