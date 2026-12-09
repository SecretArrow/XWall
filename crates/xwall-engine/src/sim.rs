//! Deterministic engine simulator (non-Windows platforms, CI).
//!
//! Implements the same public API as the Windows WFP engine so all
//! downstream logic (Tauri commands, e2e tests) is exercised on Linux.
//! The simulator models:
//! - install/uninstall state and the provider/sublayer presence,
//! - per-app and per-rule filters with the weight ladder,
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

    /// Add an app filter (allow or block) at the app weight.
    /// `app_blob` is accepted for signature parity with the Windows
    /// engine; the simulator ignores it.
    pub fn add_app_filter(
        &self,
        owner: &str,
        display: &str,
        allow: bool,
        _app_blob: &[u8],
    ) -> Result<uuid::Uuid, WfpError> {
        self.add_filter(owner, display, allow, weights::APP)
    }

    /// Add a rule filter with an explicit weight.
    pub fn add_rule_filter(
        &self,
        owner: &str,
        display: &str,
        allow: bool,
        weight: u8,
        _app_blob: Option<&[u8]>,
    ) -> Result<uuid::Uuid, WfpError> {
        self.add_filter(owner, display, allow, weight)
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
        let g = e.add_app_filter("a.exe", "a.exe", true, &[]).unwrap();
        assert!(!g.as_hyphenated().to_string().is_empty());
        assert_eq!(e.filter_count(), 1);
        e.remove_owner_filters("a.exe").unwrap();
        assert_eq!(e.filter_count(), 0);
        e.uninstall().unwrap();
        assert_eq!(e.install_state(), crate::InstallState::Disabled);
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
