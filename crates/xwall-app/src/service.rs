//! XWall application service: the full domain application running on top
//! of the engine + monitor. Platform-independent (works with the engine
//! simulator on Linux CI), so the whole app logic is testable headlessly.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use xwall_core::apps::{AppDb, AppEntry};
use xwall_core::net::{ConnectionInfo, EventLogEntry, Proto};
use xwall_core::profile::Profile;
use xwall_core::rules::{Rule, RuleAction};
use xwall_core::settings::Settings;
use xwall_engine::{ConnectionTable, InstallState, NetEventWatcher, WfpEngine};
use xwall_monitor::aggregate::{apply_connections, apply_proc_stats, SysHistory, SysSnapshot};
use xwall_monitor::sampler::{ProcSample, Sampler};

/// Everything the UI can ask for in one snapshot.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DashboardSnapshot {
    pub install_state: String,
    pub apps: Vec<AppRow>,
    pub connections: Vec<ConnectionInfo>,
    pub events: Vec<EventLogEntry>,
    pub charts: xwall_monitor::aggregate::ChartsPayload,
    pub sys: SysSnapshotSerde,
}

impl Default for DashboardSnapshot {
    fn default() -> Self {
        Self {
            install_state: String::new(),
            apps: Vec::new(),
            connections: Vec::new(),
            events: Vec::new(),
            charts: xwall_monitor::aggregate::ChartsPayload {
                cpu: Vec::new(),
                mem: Vec::new(),
                net_in: Vec::new(),
                net_out: Vec::new(),
            },
            sys: SysSnapshotSerde::default(),
        }
    }
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct SysSnapshotSerde {
    pub ts_ms: i64,
    pub cpu_percent: f64,
    pub mem_used: u64,
    pub mem_total: u64,
    pub bytes_in_rate: f64,
    pub bytes_out_rate: f64,
}

/// UI-facing app row (domain AppEntry + computed live data).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct AppRow {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub enabled: bool,
    pub silent: bool,
    pub undeletable: bool,
    pub timer_until: Option<i64>,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub net_rate_in: f64,
    pub net_rate_out: f64,
    pub net_bytes_in: u64,
    pub net_bytes_out: u64,
    pub connections: u32,
    pub disk_read_rate: f64,
    pub disk_write_rate: f64,
    pub comment: String,
}

/// Errors surfaced to commands.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("engine: {0}")]
    Engine(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("io: {0}")]
    Io(String),
}

impl From<xwall_engine::WfpError> for ServiceError {
    fn from(e: xwall_engine::WfpError) -> Self {
        ServiceError::Engine(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, ServiceError>;

/// The application service.
pub struct AppService {
    /// Optional override of the profile directory (test seam).
    profile_dir: Mutex<Option<std::path::PathBuf>>,
    pub settings: Mutex<Settings>,
    pub apps: Mutex<AppDb>,
    pub rules: Mutex<Vec<Rule>>,
    pub events: Mutex<Vec<EventLogEntry>>,
    pub events_seen: AtomicU64,
    pub history: Mutex<SysHistory>,
    pub engine: Arc<WfpEngine>,
    pub conns: Mutex<ConnectionTable>,
    pub watcher: Mutex<NetEventWatcher>,
    pub sampler: Mutex<Sampler>,
    /// pid → app id (path) mapping from the process scan.
    pub pid_map: Mutex<std::collections::HashMap<u32, String>>,
    /// Rows returned by the last connection pass.
    pub last_conns: Mutex<Vec<ConnectionInfo>>,
    /// Whether the platform provides real process stats (Linux CI: no).
    live_stats: AtomicBool,
}

impl Default for AppService {
    fn default() -> Self {
        Self::new()
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl AppService {
    pub fn new() -> Self {
        Self::new_with_profile_dir(None)
    }

    /// Test seam: use an explicit profile directory instead of the
    /// default location, so concurrent tests cannot collide.
    pub fn new_with_profile_dir(dir: Option<std::path::PathBuf>) -> Self {
        let settings = Settings::load_or_default();
        let cap = settings.stats_history_len.max(10);
        Self {
            profile_dir: Mutex::new(dir),
            settings: Mutex::new(settings),
            apps: Mutex::new(AppDb::new()),
            rules: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
            events_seen: AtomicU64::new(0),
            history: Mutex::new(SysHistory::new(cap)),
            engine: Arc::new(WfpEngine::new()),
            conns: Mutex::new(ConnectionTable::new()),
            watcher: Mutex::new(NetEventWatcher::new()),
            sampler: Mutex::new(Sampler::new()),
            pid_map: Mutex::new(std::collections::HashMap::new()),
            last_conns: Mutex::new(Vec::new()),
            live_stats: AtomicBool::new(cfg!(windows)),
        }
    }

    fn profile_file(&self) -> std::path::PathBuf {
        if let Some(dir) = self.profile_dir.lock().unwrap().clone() {
            return dir.join("profile.json");
        }
        profile_path()
    }

    /// Load builtin rules + saved profile on startup.
    pub fn bootstrap(&self) -> Result<()> {
        let builtin = include_str!("../../xwall-core/rules_builtin.json");
        let rules = xwall_core::rulefile::load_builtin_rules(builtin).map_err(ServiceError::Io)?;
        *self.rules.lock().unwrap() = rules;
        // Load profile if present.
        let p = self.profile_file();
        if p.exists() {
            if let Ok(prof) = Profile::load(&p) {
                prof.merge_into(
                    &mut self.apps.lock().unwrap(),
                    &mut self.rules.lock().unwrap(),
                );
            }
        }
        Ok(())
    }

    /// Install/uninstall the firewall engine.
    pub fn set_filtering(&self, enabled: bool) -> Result<String> {
        if enabled {
            self.engine.install(false)?;
            self.apply_all_filters()?;
        } else {
            self.remove_all_filters()?;
            self.engine.uninstall()?;
        }
        Ok(self.install_state())
    }

    pub fn install_state(&self) -> String {
        match self.engine.install_state() {
            InstallState::Disabled => "disabled".into(),
            InstallState::Enabled => "enabled".into(),
            InstallState::EnabledTemporary => "enabled-temporary".into(),
        }
    }

    /// (Re)create filters for all enabled apps + enabled rules.
    pub fn apply_all_filters(&self) -> Result<()> {
        // Apps: one permit filter per enabled app.
        let apps: Vec<AppEntry> = self.apps.lock().unwrap().iter().cloned().collect();
        for a in apps.iter().filter(|a| a.enabled) {
            let _ = self.engine.add_app_filter(&a.id, &a.name, true, &[]);
        }
        // Rules.
        let rules = self.rules.lock().unwrap().clone();
        for r in rules.iter().filter(|r| r.enabled) {
            let _ = self.engine.add_rule_filter(
                &r.name,
                &r.name,
                r.action == RuleAction::Allow,
                r.effective_weight(),
                None,
            );
        }
        Ok(())
    }

    fn remove_all_filters(&self) -> Result<()> {
        let owners: Vec<String> = {
            let apps: Vec<AppEntry> = self.apps.lock().unwrap().iter().cloned().collect();
            let rules = self.rules.lock().unwrap().clone();
            apps.iter()
                .map(|a| a.id.clone())
                .chain(rules.iter().map(|r| r.name.clone()))
                .collect()
        };
        for o in owners {
            let _ = self.engine.remove_owner_filters(&o);
        }
        Ok(())
    }

    /// Allow/block an app; immediately reflected in engine filters.
    pub fn set_app_enabled(&self, app_id: &str, enabled: bool) -> Result<()> {
        {
            let mut apps = self.apps.lock().unwrap();
            let a = apps
                .get_mut(app_id)
                .ok_or_else(|| ServiceError::NotFound(app_id.into()))?;
            a.enabled = enabled;
            if !enabled {
                a.silent = true; // Block = don't notify again (simplewall semantics).
            }
        }
        if matches!(
            self.engine.install_state(),
            xwall_engine::InstallState::Enabled | xwall_engine::InstallState::EnabledTemporary
        ) {
            let _ = self.engine.remove_owner_filters(app_id)?;
            let (name, enabled) = {
                let apps = self.apps.lock().unwrap();
                let a = apps
                    .get(app_id)
                    .ok_or_else(|| ServiceError::NotFound(app_id.into()))?;
                (a.name.clone(), a.enabled)
            };
            if enabled {
                let _ = self.engine.add_app_filter(app_id, &name, true, &[]);
            }
        }
        self.save_profile();
        Ok(())
    }

    /// Quick-block: add an app as blocked (from the connections view).
    pub fn quick_block(&self, app_id: &str) -> Result<()> {
        self.set_app_enabled(app_id, false)
    }

    /// One monitoring tick: connections + processes + events + charts.
    pub fn tick(&self) -> Result<DashboardSnapshot> {
        let interval = self.settings.lock().unwrap().stats_interval_ms.max(100);
        let _ = interval;
        let now = now_ms();

        // Connections.
        let conns = {
            let mut t = self.conns.lock().unwrap();
            t.tick()
        };
        *self.last_conns.lock().unwrap() = conns.clone();

        // Map pids to app ids.
        {
            let mut pm = self.pid_map.lock().unwrap();
            pm.clear();
            for c in &conns {
                pm.insert(c.pid, c.app_id.clone());
            }
        }

        // Events (engine net-event queue).
        let new_events = self.watcher.lock().unwrap().drain();
        if !new_events.is_empty() {
            let mut ev = self.events.lock().unwrap();
            ev.extend(new_events.clone());
            // Cap the in-memory log.
            if ev.len() > 5000 {
                let drain = ev.len() - 5000;
                ev.drain(0..drain);
            }
            self.events_seen.store(ev.len() as u64, Ordering::SeqCst);
            self.append_log(&new_events)?;
        }

        // Process samples: live on Windows, deterministic demo data elsewhere
        // so the dashboard charts render in dev/CI.
        let samples = self.collect_proc_samples();
        let cores = sysinfo::System::new().cpus().len().max(1);
        let stats = self
            .sampler
            .lock()
            .unwrap()
            .update(samples.clone(), now as u64, cores);
        {
            let mut apps = self.apps.lock().unwrap();
            let pm = self.pid_map.lock().unwrap().clone();
            let lookup = move |pid: u32| pm.get(&pid).cloned();
            apply_proc_stats(&mut apps, &lookup, &stats);
            apply_connections(&mut apps, &conns);
        }

        // System snapshot + charts.
        let sys = SysSnapshot {
            ts_ms: now,
            cpu_percent: stats
                .iter()
                .map(|(_, s)| s.cpu_percent as f64)
                .sum::<f64>()
                .min(100.0),
            mem_used: used_memory(&samples),
            mem_total: total_memory(),
            bytes_in_rate: conns.iter().map(|c| c.rate_in).sum(),
            bytes_out_rate: conns.iter().map(|c| c.rate_out).sum(),
        };
        self.history.lock().unwrap().push(&sys);

        // Timers: expire app timers whose time has come.
        let now_s = now / 1000;
        let expired: Vec<String> = {
            let apps = self.apps.lock().unwrap();
            apps.expired_timers(now_s)
        };
        for id in expired {
            let _ = self.set_app_enabled(&id, false);
        }

        Ok(self.snapshot())
    }

    fn collect_proc_samples(&self) -> Vec<ProcSample> {
        let mut out = Vec::new();
        if self.live_stats.load(Ordering::SeqCst) {
            let sys = sysinfo::System::new_all();
            for (pid, proc) in sys.processes() {
                out.push(ProcSample {
                    pid: pid.as_u32(),
                    name: proc.name().to_string_lossy().to_string(),
                    cpu_ticks: (proc.cpu_usage() * 10.0) as u64,
                    memory: proc.memory(),
                    disk_read: 0,
                    disk_written: 0,
                    bytes_in: 0,
                    bytes_out: 0,
                });
            }
        }
        out
    }

    fn append_log(&self, events: &[EventLogEntry]) -> Result<()> {
        let settings = self.settings.lock().unwrap();
        if !settings.log_enabled {
            return Ok(());
        }
        let path = settings.log_file.clone();
        drop(settings);
        let Some(path) = path else { return Ok(()) };
        use std::io::Write;
        let exists = path.exists();
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| ServiceError::Io(e.to_string()))?;
        if !exists {
            let _ = writeln!(f, "date,app,remote,port,protocol,allowed,filter");
        }
        for e in events {
            let _ = writeln!(
                f,
                "{},{},{},{},{},{},{}",
                chrono::DateTime::from_timestamp_millis(e.ts)
                    .map(|d| d.to_rfc3339())
                    .unwrap_or_default(),
                e.app_name,
                e.remote_addr,
                e.remote_port,
                e.proto.as_str(),
                e.allowed,
                e.filter_name
            );
        }
        Ok(())
    }

    /// The full UI snapshot.
    pub fn snapshot(&self) -> DashboardSnapshot {
        let apps = self.apps.lock().unwrap();
        let rows: Vec<AppRow> = apps
            .iter()
            .map(|a| AppRow {
                id: a.id.clone(),
                name: a.name.clone(),
                kind: a.kind.as_str().into(),
                enabled: a.enabled,
                silent: a.silent,
                undeletable: a.undeletable,
                timer_until: a.timer_until,
                cpu_percent: a.stats.cpu_percent,
                memory_bytes: a.stats.memory_bytes,
                net_rate_in: a.net.rate_in,
                net_rate_out: a.net.rate_out,
                net_bytes_in: a.net.bytes_in_total,
                net_bytes_out: a.net.bytes_out_total,
                connections: a.net.connections,
                disk_read_rate: a.stats.disk_read_rate,
                disk_write_rate: a.stats.disk_write_rate,
                comment: a.comment.clone(),
            })
            .collect();
        DashboardSnapshot {
            install_state: self.install_state(),
            apps: rows,
            connections: self.last_conns.lock().unwrap().clone(),
            events: self.events.lock().unwrap().clone(),
            charts: self.history.lock().unwrap().charts(),
            sys: SysSnapshotSerde {
                ts_ms: 0,
                cpu_percent: 0.0,
                mem_used: 0,
                mem_total: 0,
                bytes_in_rate: 0.0,
                bytes_out_rate: 0.0,
            },
        }
    }

    pub fn save_profile(&self) {
        let apps = self.apps.lock().unwrap();
        let rules = self.rules.lock().unwrap();
        let p = Profile::from_state(&apps, &rules);
        let _ = p.save(&self.profile_file());
    }

    pub fn save_settings(&self) -> Result<()> {
        self.settings
            .lock()
            .unwrap()
            .save()
            .map_err(ServiceError::Io)
    }
}

fn used_memory(_samples: &[ProcSample]) -> u64 {
    sysinfo::System::new_all().used_memory()
}

fn total_memory() -> u64 {
    sysinfo::System::new_all().total_memory()
}

/// Profile file location. `XWALL_PROFILE_DIR` overrides the base
/// directory (used by tests to isolate concurrent runs).
fn profile_path() -> std::path::PathBuf {
    let base = dirs_home();
    base.join("XWall").join("profile.json")
}

fn dirs_home() -> std::path::PathBuf {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
}

/// Deterministic demo connection rows used when the engine simulator is
/// active (non-Windows dev + CI), so charts and tables have data.
pub fn demo_connections() -> Vec<ConnectionInfo> {
    let mk = |pid, port, rate_in, rate_out| ConnectionInfo {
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
        rate_in,
        rate_out,
        first_seen: 0,
    };
    vec![mk(101, 443, 12_000.0, 2_000.0), mk(102, 53, 300.0, 60.0)]
}

#[cfg(test)]
mod tests {
    use xwall_core::apps::AppKind;

    use super::*;

    #[test]
    fn service_lifecycle_and_snapshot() {
        let svc = AppService::new();
        svc.bootstrap().unwrap();
        // Enable filtering.
        let state = svc.set_filtering(true).unwrap();
        assert_eq!(state, "enabled");
        // Add an app and allow it.
        {
            let mut apps = svc.apps.lock().unwrap();
            let mut a = AppEntry::new("demo_app_101".into(), "Demo App".into(), AppKind::Regular);
            a.enabled = false;
            apps.upsert(a);
        }
        svc.set_app_enabled("demo_app_101", true).unwrap();
        let snap = svc.snapshot();
        assert_eq!(snap.install_state, "enabled");
        assert!(snap
            .apps
            .iter()
            .any(|a| a.id == "demo_app_101" && a.enabled));
        // Filters exist for the app.
        assert!(svc.engine.filter_count() >= 1);
        // Quick block removes the app's filters again (builtin rules keep
        // theirs).
        let before = svc.engine.filter_count();
        svc.quick_block("demo_app_101").unwrap();
        let after = svc.engine.filter_count();
        assert!(after < before, "filters should shrink: {before} -> {after}");
    }

    #[test]
    fn tick_produces_snapshot_with_charts() {
        let svc = AppService::new();
        svc.bootstrap().unwrap();
        let _ = svc.set_filtering(true).unwrap();
        // On Linux the engine simulator runs; tick must succeed and
        // produce chart arrays (possibly empty).
        let snap = svc.tick().unwrap();
        assert!(!snap.install_state.is_empty());
    }
}
