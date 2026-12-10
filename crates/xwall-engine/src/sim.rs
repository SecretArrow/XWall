//! Deterministic engine simulator (non-Windows platforms, CI).
//!
//! Implements the same public API as the Windows WFP engine so all
//! downstream logic (Tauri commands, e2e tests) is exercised on Linux.
//! The simulator models:
//! - install/uninstall state and the provider/sublayer presence,
//! - default-deny, loopback, per-app and per-rule filters on the weight
//!   ladder (rule strings are parsed exactly like on Windows),
//! - connection table with scripted traffic and traffic decisions,
//! - net-event stream with scripted allow/block decisions.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use xwall_core::net::{ConnectionInfo, EventLogEntry, Proto};
use xwall_core::rules::weights;

#[derive(Debug)]
pub struct WfpError(pub String);

impl std::fmt::Display for WfpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "wfp: {}", self.0)
    }
}

impl std::error::Error for WfpError {}

/// Errors from the net-event watcher (parity with the Windows binding).
#[derive(Debug)]
pub struct WatchError(pub String);

impl std::fmt::Display for WatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "netevents: {}", self.0)
    }
}

impl std::error::Error for WatchError {}

/// WfpEngine simulator: tracks installed filters by owner key.
pub struct WfpEngine {
    installed: AtomicBool,
    temporary: AtomicBool,
    /// owner key → filter guids
    filters: Mutex<HashMap<String, Vec<uuid::Uuid>>>,
}

impl Default for WfpEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl WfpEngine {
    pub fn new() -> Self {
        Self {
            installed: AtomicBool::new(false),
            temporary: AtomicBool::new(false),
            filters: Mutex::new(HashMap::new()),
        }
    }

    /// Simulates engine open + provider/sublayer creation.
    pub fn install(&self, temporary: bool) -> Result<(), WfpError> {
        self.installed.store(true, Ordering::SeqCst);
        self.temporary.store(temporary, Ordering::SeqCst);
        Ok(())
    }

    /// Windows-parity API: transactions are a no-op on the simulator
    /// (its HashMap either applies the whole rebuild or fails at the
    /// first filter — there is no engine state to roll back).
    pub fn txn_begin(&self) -> Result<(), WfpError> {
        Ok(())
    }
    pub fn txn_commit(&self) -> Result<(), WfpError> {
        Ok(())
    }
    pub fn txn_abort(&self) -> Result<(), WfpError> {
        Ok(())
    }

    /// Windows-parity hook: nothing persistent exists on this platform.
    pub fn refresh_install_state(&self) {}

    pub fn uninstall(&self) -> Result<(), WfpError> {
        self.filters
            .lock()
            .map_err(|e| WfpError(e.to_string()))?
            .clear();
        self.installed.store(false, Ordering::SeqCst);
        Ok(())
    }

    pub fn install_state(&self) -> crate::InstallState {
        if !self.installed.load(Ordering::SeqCst) {
            crate::InstallState::Disabled
        } else if self.temporary.load(Ordering::SeqCst) {
            crate::InstallState::EnabledTemporary
        } else {
            crate::InstallState::Enabled
        }
    }

    /// Add an app filter (allow or block); blocks sit above the rule
    /// ladder for parity with the Windows engine. The blob must be
    /// non-empty: the Windows engine refuses blanket (condition-free)
    /// app filters, and so does the simulator.
    pub fn add_app_filter(
        &self,
        owner: &str,
        display: &str,
        allow: bool,
        app_blob: &[u8],
    ) -> Result<uuid::Uuid, WfpError> {
        if app_blob.is_empty() {
            return Err(WfpError(format!(
                "app blob empty for {owner:?} — refusing blanket filter"
            )));
        }
        let weight = if allow {
            weights::APP
        } else {
            weights::HIGHEST
        };
        // Windows installs one filter per ALE layer (4); mirror that so
        // filter_count() parity holds across platforms.
        let mut first = None;
        for _ in 0..4 {
            let k = self.add_filter(owner, display, allow, weight)?;
            if first.is_none() {
                first = Some(k);
            }
        }
        Ok(first.unwrap_or_else(uuid::Uuid::new_v4))
    }

    /// Add filters for one rule string (one simulated filter per parsed
    /// part, matching the Windows per-part-per-layer model, including
    /// the layer/direction/family gating).
    #[allow(clippy::too_many_arguments)]
    pub fn add_rule_filter(
        &self,
        owner: &str,
        display: &str,
        rule_remote: &str,
        rule_local: &str,
        direction: xwall_core::rules::Direction,
        address_family: xwall_core::rules::AddressFamily,
        protocol: u8,
        allow: bool,
        weight: u8,
        app_blob: Option<&[u8]>,
    ) -> Result<usize, WfpError> {
        use xwall_core::rules::{
            direction_allows_side, family_allows, part_fits_family, AddressFamily, Direction,
            Direction::*,
        };
        let (remote_parts, err) = xwall_core::rules::parse_rule_string(rule_remote);
        if let Some(e) = err {
            return Err(WfpError(format!("rule remote: {e}")));
        }
        let (local_parts, err) = xwall_core::rules::parse_rule_string(rule_local);
        if let Some(e) = err {
            return Err(WfpError(format!("rule local: {e}")));
        }
        // Same layer table as Windows: (layer, family, side).
        const SIM_LAYERS: &[((), AddressFamily, Direction)] = &[
            ((), AddressFamily::V4, Outbound),
            ((), AddressFamily::V4, Inbound),
            ((), AddressFamily::V6, Outbound),
            ((), AddressFamily::V6, Inbound),
        ];
        let mut parts = 0usize;
        for &(_l, fam, side) in SIM_LAYERS {
            let layer_is_v6 = matches!(fam, AddressFamily::V6);
            let layer_is_inbound = matches!(side, Inbound);
            if !direction_allows_side(direction, layer_is_inbound)
                || !family_allows(address_family, layer_is_v6)
            {
                continue;
            }
            let any_remote = remote_parts
                .iter()
                .any(|p| part_fits_family(&p.address, layer_is_v6));
            let any_local = local_parts
                .iter()
                .any(|p| part_fits_family(&p.address, layer_is_v6));
            if app_blob.is_some() && !any_remote && !any_local {
                continue; // blanket-filter guard, same as Windows
            }
            parts += remote_parts
                .iter()
                .filter(|p| part_fits_family(&p.address, layer_is_v6))
                .count();
            parts += local_parts
                .iter()
                .filter(|p| part_fits_family(&p.address, layer_is_v6))
                .count();
        }
        // Windows semantics: empty part lists are an error, but a
        // non-empty list whose parts all skip every layer (e.g. a v6-only
        // rule with family=V4) adds zero filters and returns Ok(0).
        if parts == 0 {
            if remote_parts.is_empty() && local_parts.is_empty() {
                return Err(WfpError("rule has no matchers".into()));
            }
            return Ok(0);
        }
        let mut map = self.filters.lock().map_err(|e| WfpError(e.to_string()))?;
        let entry = map.entry(owner.to_string()).or_default();
        for _ in 0..parts {
            entry.push(uuid::Uuid::new_v4());
        }
        let _ = (display, allow, weight, protocol);
        Ok(parts)
    }

    /// Default-deny: two simulated filters per chosen direction.
    pub fn add_default_deny(
        &self,
        owner: &str,
        display: &str,
        block_outbound: bool,
        block_inbound: bool,
    ) -> Result<usize, WfpError> {
        let n = (block_outbound as usize + block_inbound as usize) * 2;
        for _ in 0..n {
            self.add_filter(owner, display, false, weights::LOWEST)?;
        }
        Ok(n)
    }

    /// Loopback permit: four simulated filters (one per layer).
    pub fn add_loopback_permit(&self, owner: &str, display: &str) -> Result<usize, WfpError> {
        for _ in 0..4 {
            self.add_filter(owner, display, true, weights::IMPORTANT)?;
        }
        Ok(4)
    }

    /// Wipe all simulated filters (parity with the Windows sublayer purge).
    pub fn reset_filters(&self) -> Result<(), WfpError> {
        self.filters
            .lock()
            .map_err(|e| WfpError(e.to_string()))?
            .clear();
        Ok(())
    }

    /// Remove all filters belonging to one owner (app id / rule name).
    pub fn remove_owner_filters(&self, owner: &str) -> Result<usize, WfpError> {
        let mut map = self.filters.lock().map_err(|e| WfpError(e.to_string()))?;
        Ok(map.remove(owner).map(|v| v.len()).unwrap_or(0))
    }

    /// Total filters currently installed (diagnostics).
    pub fn filter_count(&self) -> usize {
        self.filters
            .lock()
            .map(|m| m.values().map(|v| v.len()).sum())
            .unwrap_or(0)
    }

    fn add_filter(
        &self,
        owner: &str,
        display: &str,
        allow: bool,
        weight: u8,
    ) -> Result<uuid::Uuid, WfpError> {
        let guid = uuid::Uuid::new_v4();
        let mut map = self.filters.lock().map_err(|e| WfpError(e.to_string()))?;
        map.entry(owner.to_string())
            .or_default()
            .push((guid, display.to_string(), allow, weight).0);
        Ok(guid)
    }

    /// Canonicalize an app id (identity on this platform).
    pub fn canonical_app_id(&self, raw: &str) -> String {
        raw.trim_end_matches('\0').to_lowercase()
    }

    /// App-id blob (parity with the Windows FwpmGetAppIdFromFileName0).
    pub fn app_id_blob(path: &str) -> Result<Vec<u8>, WfpError> {
        Ok(path.as_bytes().to_vec())
    }
}

/// Simulated connection table. Pre-scripted rows plus per-socket byte
/// counters that grow deterministically each `tick()`.
pub struct ConnectionTable {
    rows: Mutex<Vec<ConnectionInfo>>,
    /// Bytes added per tick per row index.
    script: Vec<(u64, u64)>,
    tick_n: u64,
}

impl Default for ConnectionTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionTable {
    pub fn new() -> Self {
        Self {
            rows: Mutex::new(Vec::new()),
            script: Vec::new(),
            tick_n: 0,
        }
    }

    /// Seed the table with rows and per-tick byte deltas.
    pub fn seed(&mut self, rows: Vec<ConnectionInfo>, deltas: Vec<(u64, u64)>) {
        self.script = deltas;
        *self.rows.lock().unwrap() = rows;
    }

    /// Seed demo traffic once when empty (used by dev/CI dashboards).
    pub fn seed_demo_if_empty(&mut self) -> bool {
        if self.tick_n > 0 || !self.rows.lock().unwrap().is_empty() {
            return false;
        }
        let mk = |pid: u32, port: u16, din: u64, dout: u64| {
            let row = ConnectionInfo {
                local_addr: "127.0.0.1".parse().unwrap(),
                local_port: (44000 + pid) as u16,
                remote_addr: "93.184.216.34".parse().unwrap(),
                remote_port: port,
                proto: Proto::Tcp,
                state: xwall_core::net::ConnState::Established,
                pid,
                app_id: format!("demo_app_{pid}"),
                bytes_in: 0,
                bytes_out: 0,
                rate_in: 0.0,
                rate_out: 0.0,
                first_seen: 0,
            };
            (row, (din, dout))
        };
        let (r1, d1) = mk(101, 443, 24_000, 4_000);
        let (r2, d2) = mk(102, 53, 600, 120);
        let (r3, d3) = mk(103, 80, 3_000, 900);
        self.seed(vec![r1, r2, r3], vec![d1, d2, d3]);
        true
    }

    /// One monitoring pass: advances byte counters and rates.
    pub fn tick(&mut self) -> Vec<ConnectionInfo> {
        self.tick_n += 1;
        let mut rows = self.rows.lock().unwrap();
        for (i, row) in rows.iter_mut().enumerate() {
            if let Some((din, dout)) = self.script.get(i).copied() {
                let dt_ms = 1000u64;
                row.bytes_in += din;
                row.bytes_out += dout;
                row.rate_in = din as f64 * 1000.0 / dt_ms as f64;
                row.rate_out = dout as f64 * 1000.0 / dt_ms as f64;
            }
        }
        rows.clone()
    }
}

/// Simulated net-event watcher generating scripted decisions.
pub struct NetEventWatcher {
    queue: Mutex<Vec<ScriptedEvent>>,
    cursor: usize,
}

/// A scripted WFP decision to emit.
#[derive(Clone)]
pub struct ScriptedEvent {
    pub app_id: String,
    pub app_name: String,
    pub remote_port: u16,
    pub proto: Proto,
    pub allowed: bool,
    pub filter_name: String,
}

impl Default for NetEventWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl NetEventWatcher {
    pub fn new() -> Self {
        Self {
            queue: Mutex::new(Vec::new()),
            cursor: 0,
        }
    }

    /// Parity with the Windows watcher: subscribing is a no-op here; use
    /// `push_script` to feed events.
    pub fn start(&mut self, _engine: &WfpEngine) -> Result<(), WatchError> {
        Ok(())
    }

    /// Parity with the Windows watcher.
    pub fn stop(&mut self, _engine: &WfpEngine) {}

    pub fn push_script(&mut self, events: Vec<ScriptedEvent>) {
        *self.queue.lock().unwrap() = events;
    }

    /// Drain the next batch of events (simulating an OS callback burst).
    pub fn drain(&mut self) -> Vec<EventLogEntry> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let queue = self.queue.lock().unwrap().clone();
        let out: Vec<EventLogEntry> = queue
            .iter()
            .skip(self.cursor)
            .cloned()
            .enumerate()
            .map(|(i, e)| EventLogEntry {
                seq: (self.cursor as u64 + i as u64) + 1,
                ts: now_ms,
                app_id: e.app_id.clone(),
                app_name: e.app_name.clone(),
                local_addr: "127.0.0.1".parse().unwrap(),
                local_port: 44000 + i as u16,
                remote_addr: "1.1.1.1".parse().unwrap(),
                remote_port: e.remote_port,
                proto: e.proto,
                allowed: e.allowed,
                filter_name: e.filter_name.clone(),
                layer: "ALE_AUTH_CONNECT_V4".into(),
                inbound: false,
            })
            .collect();
        self.cursor += out.len();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_install_lifecycle() {
        let e = WfpEngine::new();
        assert_eq!(e.install_state(), crate::InstallState::Disabled);
        e.install(false).unwrap();
        assert_eq!(e.install_state(), crate::InstallState::Enabled);
        // Empty blob = blanket filter → refused, same as Windows.
        assert!(e.add_app_filter("a.exe", "a.exe", true, &[]).is_err());
        // A real blob installs one filter per ALE layer (4).
        let blob: Vec<u8> = vec![1, 2, 3];
        let g = e.add_app_filter("a.exe", "a.exe", true, &blob).unwrap();
        assert!(!g.as_hyphenated().to_string().is_empty());
        // Default deny + loopback + rules add their filters.
        assert_eq!(e.add_default_deny("#deny", "deny", true, true).unwrap(), 4);
        assert_eq!(e.add_loopback_permit("#lo", "lo").unwrap(), 4);
        let n = e
            .add_rule_filter(
                "rule dns",
                "dns",
                "53",
                "",
                xwall_core::rules::Direction::Outbound,
                xwall_core::rules::AddressFamily::Any,
                0,
                true,
                weights::RULE_USER,
                None,
            )
            .unwrap();
        // "53" ports-only + Outbound matches both v4-out and v6-out
        // layers → 2 filters (was 1 before the layer-parity fix).
        assert_eq!(n, 2);
        // 4 (app, per-layer) + 4 deny + 4 loopback + 2 rule.
        assert_eq!(e.filter_count(), 14);
        e.remove_owner_filters("a.exe").unwrap();
        assert_eq!(e.filter_count(), 10);
        e.reset_filters().unwrap();
        assert_eq!(e.filter_count(), 0);
        e.uninstall().unwrap();
        assert_eq!(e.install_state(), crate::InstallState::Disabled);
    }

    #[test]
    fn bad_rule_string_rejected() {
        let e = WfpEngine::new();
        e.install(false).unwrap();
        let r = e.add_rule_filter(
            "r",
            "r",
            "999.999.1.1",
            "",
            xwall_core::rules::Direction::Any,
            xwall_core::rules::AddressFamily::Any,
            0,
            true,
            weights::RULE_USER,
            None,
        );
        assert!(r.is_err());
    }

    #[test]
    fn conn_table_tick_grows_counters() {
        use std::net::IpAddr;
        let mut t = ConnectionTable::new();
        let row = ConnectionInfo {
            local_addr: "127.0.0.1".parse::<IpAddr>().unwrap(),
            local_port: 50000,
            remote_addr: "1.1.1.1".parse().unwrap(),
            remote_port: 443,
            proto: Proto::Tcp,
            state: xwall_core::net::ConnState::Established,
            pid: 42,
            app_id: "a.exe".into(),
            bytes_in: 0,
            bytes_out: 0,
            rate_in: 0.0,
            rate_out: 0.0,
            first_seen: 0,
        };
        t.seed(vec![row], vec![(1500, 300)]);
        let pass1 = t.tick();
        assert_eq!(pass1[0].bytes_in, 1500);
        let pass2 = t.tick();
        assert_eq!(pass2[0].bytes_in, 3000);
        assert!((pass2[0].rate_in - 1500.0).abs() < 1e-6);
    }

    #[test]
    fn demo_seeding_only_once() {
        let mut t = ConnectionTable::new();
        assert!(t.seed_demo_if_empty());
        assert!(!t.seed_demo_if_empty());
        assert_eq!(t.tick().len(), 3);
    }

    #[test]
    fn watcher_emits_scripted_events() {
        let mut w = NetEventWatcher::new();
        w.push_script(vec![ScriptedEvent {
            app_id: "a.exe".into(),
            app_name: "a".into(),
            remote_port: 443,
            proto: Proto::Tcp,
            allowed: false,
            filter_name: "BlockConnection".into(),
        }]);
        let batch = w.drain();
        assert_eq!(batch.len(), 1);
        assert!(!batch[0].allowed);
        assert_eq!(batch[0].filter_name, "BlockConnection");
        // Drained: no further events.
        assert!(w.drain().is_empty());
    }
}
