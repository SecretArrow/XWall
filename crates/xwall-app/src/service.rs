//! XWall application service: the full domain application running on top
//! of the engine + monitor. Platform-independent (works with the engine
//! simulator on Linux CI), so the whole app logic is testable headlessly.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use xwall_core::apps::{AppDb, AppEntry, AppKind};
use xwall_core::net::{ConnectionInfo, EventLogEntry};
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

/// Engine + runtime status for the UI.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ServiceStatus {
    pub install_state: String,
    pub filter_count: usize,
    /// True when the process runs elevated (Windows; always true elsewhere).
    pub elevated: bool,
    /// True when the engine talks to the real OS (Windows); false = simulator.
    pub live_engine: bool,
    pub profile_path: String,
    pub settings_path: String,
    pub last_error: String,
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
    /// pid → app id (canonical exe path) mapping from the process scan.
    pub pid_map: Mutex<HashMap<u32, String>>,
    /// Rows returned by the last connection pass.
    pub last_conns: Mutex<Vec<ConnectionInfo>>,
    /// Last system snapshot (surfaced verbatim to the UI).
    last_sys: Mutex<SysSnapshotSerde>,
    /// Persistent process sampler state (CPU% needs consecutive refreshes).
    sysinfo: Mutex<sysinfo::System>,
    last_refresh_ms: AtomicU64,
    /// Whether the platform provides real process stats (Linux CI: no).
    live_stats: AtomicBool,
    last_error: Mutex<String>,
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
        // Persistent system sampler: per-process CPU% is only valid when
        // the same System instance is refreshed repeatedly.
        let mut sys = sysinfo::System::new_all();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        sys.refresh_memory();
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
            pid_map: Mutex::new(HashMap::new()),
            last_conns: Mutex::new(Vec::new()),
            last_sys: Mutex::new(SysSnapshotSerde::default()),
            sysinfo: Mutex::new(sys),
            last_refresh_ms: AtomicU64::new(0),
            live_stats: AtomicBool::new(cfg!(windows)),
            last_error: Mutex::new(String::new()),
        }
    }

    fn profile_file(&self) -> std::path::PathBuf {
        if let Some(dir) = self.profile_dir.lock().unwrap().clone() {
            return dir.join("profile.json");
        }
        profile_path()
    }

    fn note_error(&self, e: &str) {
        if let Ok(mut slot) = self.last_error.lock() {
            *slot = e.to_string();
        }
    }

    /// Load builtin rules + saved profile on startup; re-attach the WFP
    /// engine when a persistent install (or "start filtering" setting)
    /// asks for it.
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
        // Re-attach to a persistent install left by an earlier run, or
        // start filtering when the user asked for it.
        self.engine.refresh_install_state();
        if self.install_state() == "enabled" || self.settings.lock().unwrap().firewall_on_start {
            match self.set_filtering(true) {
                Ok(_) => {}
                Err(e) => self.note_error(&e.to_string()),
            }
        }
        Ok(())
    }

    /// Install/uninstall the firewall engine (with settings-driven
    /// default-deny, loopback permit and per-app/rule filters).
    pub fn set_filtering(&self, enabled: bool) -> Result<String> {
        if enabled {
            self.engine.install(false)?;
            if let Err(e) = self.watcher.lock().unwrap().start(&self.engine) {
                self.note_error(&e.to_string());
            }
            self.apply_all_filters()?;
        } else {
            self.watcher.lock().unwrap().stop(&self.engine);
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

    /// (Re)create every filter from the settings + databases. Full wipe
    /// and rebuild, so the engine always mirrors the profile exactly.
    pub fn apply_all_filters(&self) -> Result<()> {
        self.engine.reset_filters()?;

        let s = self.settings.lock().unwrap().clone();
        if s.block_outbound || s.block_inbound {
            self.engine.add_default_deny(
                "#default-deny",
                "XWall default deny",
                s.block_outbound,
                s.block_inbound,
            )?;
        }
        if s.allow_loopback {
            self.engine
                .add_loopback_permit("#loopback", "XWall allow loopback")?;
        }

        // Apps: one filter per app with a user decision.
        let apps: Vec<AppEntry> = self.apps.lock().unwrap().iter().cloned().collect();
        for a in apps.iter().filter(|a| a.enabled || a.silent) {
            let blob = WfpEngine::app_id_blob(&a.id).unwrap_or_default();
            let _ = self.engine.remove_owner_filters(&a.id);
            self.engine
                .add_app_filter(&a.id, &a.name, a.enabled, &blob)?;
        }

        // Rules: one filter per parsed part per applicable layer.
        let rules = self.rules.lock().unwrap().clone();
        for r in rules.iter().filter(|r| r.enabled) {
            self.apply_rule(r)?;
        }
        Ok(())
    }

    /// (Re)install the filters of a single rule (incremental).
    fn apply_rule(&self, r: &Rule) -> Result<()> {
        let _ = self.engine.remove_owner_filters(&r.name);
        let app_blobs: Vec<(String, Vec<u8>)> = r
            .apps
            .iter()
            .map(|id| (id.clone(), WfpEngine::app_id_blob(id).unwrap_or_default()))
            .collect();
        if r.apps.is_empty() {
            self.engine.add_rule_filter(
                &r.name,
                &r.name,
                &r.rule_remote,
                &r.rule_local,
                r.direction,
                r.address_family,
                r.protocol,
                r.action == RuleAction::Allow,
                r.effective_weight(),
                None,
            )?;
        } else {
            for (id, blob) in &app_blobs {
                self.engine.add_rule_filter(
                    &r.name,
                    &r.name,
                    &r.rule_remote,
                    &r.rule_local,
                    r.direction,
                    r.address_family,
                    r.protocol,
                    r.action == RuleAction::Allow,
                    r.effective_weight(),
                    Some(blob),
                )?;
                let _ = id;
            }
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
            InstallState::Enabled | InstallState::EnabledTemporary
        ) {
            let (name, enabled) = {
                let apps = self.apps.lock().unwrap();
                let a = apps
                    .get(app_id)
                    .ok_or_else(|| ServiceError::NotFound(app_id.into()))?;
                (a.name.clone(), a.enabled)
            };
            let _ = self.engine.remove_owner_filters(app_id)?;
            let blob = WfpEngine::app_id_blob(app_id).unwrap_or_default();
            self.engine.add_app_filter(app_id, &name, enabled, &blob)?;
        }
        self.save_profile();
        Ok(())
    }

    /// Quick-block: add an app as blocked (from the connections view).
    pub fn quick_block(&self, app_id: &str) -> Result<()> {
        if app_id.is_empty() {
            return Err(ServiceError::NotFound("app".into()));
        }
        self.set_app_enabled(app_id, false)
    }

    /// Insert or replace a user rule (mirrors the Tauri command).
    pub fn upsert_rule(&self, rule: Rule) -> Result<()> {
        let mut r = rule;
        let (_, err) = xwall_core::rules::parse_rule_string(&r.rule_remote);
        r.parse_error = err;
        {
            let mut rules = self.rules.lock().unwrap();
            match rules.iter_mut().find(|x| x.name == r.name) {
                Some(existing) => *existing = r.clone(),
                None => rules.push(r.clone()),
            }
        }
        self.save_profile();
        if matches!(
            self.engine.install_state(),
            InstallState::Enabled | InstallState::EnabledTemporary
        ) {
            if r.enabled && r.parse_error.is_none() {
                self.apply_rule(&r)?;
            } else {
                let _ = self.engine.remove_owner_filters(&r.name);
            }
        }
        Ok(())
    }

    /// Delete a user rule (mirrors the Tauri command).
    pub fn delete_rule(&self, name: &str) -> Result<()> {
        {
            let mut rules = self.rules.lock().unwrap();
            rules.retain(|r| r.name != name);
        }
        self.save_profile();
        let _ = self.engine.remove_owner_filters(name);
        Ok(())
    }

    /// One monitoring tick: connections + processes + events + charts.
    pub fn tick(&self) -> Result<DashboardSnapshot> {
        let now = now_ms();

        // Connections first (rates need the previous pass).
        let conns = {
            let mut t = self.conns.lock().unwrap();
            if !self.live_stats.load(Ordering::SeqCst) {
                t.seed_demo_if_empty();
            }
            t.tick()
        };

        // Process scan (persistent sampler → valid CPU%).
        let dt_ms = {
            let prev = self.last_refresh_ms.load(Ordering::SeqCst);
            let dt = (now as u64).saturating_sub(prev).max(1);
            self.last_refresh_ms.store(now as u64, Ordering::SeqCst);
            dt
        };
        let (samples, pid_map) = self.collect_proc_samples(dt_ms);

        // Map connection pids onto app ids and sum per-pid bytes.
        let mut pid_bytes: HashMap<u32, (u64, u64)> = HashMap::new();
        let mut conns = conns;
        for c in conns.iter_mut() {
            if let Some(id) = pid_map.get(&c.pid) {
                c.app_id = id.clone();
            }
            let e = pid_bytes.entry(c.pid).or_insert((0, 0));
            e.0 += c.bytes_in;
            e.1 += c.bytes_out;
        }
        *self.pid_map.lock().unwrap() = pid_map.clone();
        *self.last_conns.lock().unwrap() = conns.clone();

        // Auto-populate the app db from running processes (Windows) and
        // prune entries whose process is gone without a user decision.
        if self.live_stats.load(Ordering::SeqCst) {
            let self_exe = std::env::current_exe()
                .ok()
                .map(|p| AppEntry::normalize_id(&p.to_string_lossy()));
            let mut apps = self.apps.lock().unwrap();
            for id in pid_map.values() {
                if apps.get(id).is_none() {
                    let mut e = AppEntry::new(id.clone(), file_name_of(id), AppKind::Regular);
                    e.undeletable = self_exe.as_deref() == Some(id.as_str());
                    apps.upsert(e);
                }
            }
            let seen: std::collections::HashSet<&String> = pid_map.values().collect();
            apps.retain(|id, a| {
                a.enabled
                    || a.silent
                    || a.undeletable
                    || a.timer_until.is_some()
                    || !a.comment.is_empty()
                    || seen.contains(&id.to_string())
            });
        }

        // Events (engine net-event queue).
        let new_events = self.watcher.lock().unwrap().drain();
        if !new_events.is_empty() {
            let mut resolved = new_events.clone();
            {
                let apps = self.apps.lock().unwrap();
                for ev in resolved.iter_mut() {
                    ev.app_id = self.engine.canonical_app_id(&ev.app_id);
                    if ev.app_name.is_empty() {
                        ev.app_name = apps
                            .get(&ev.app_id)
                            .map(|a| a.name.clone())
                            .unwrap_or_else(|| file_name_of(&ev.app_id));
                    }
                }
            }
            let mut ev = self.events.lock().unwrap();
            ev.extend(resolved);
            if ev.len() > 5000 {
                let drain = ev.len() - 5000;
                ev.drain(0..drain);
            }
            self.events_seen.store(ev.len() as u64, Ordering::SeqCst);
            drop(ev);
            let _ = self.append_log(&new_events);
        }

        // Fold per-process + per-connection stats into the app db.
        let cores = {
            let sys = self.sysinfo.lock().unwrap();
            sys.cpus().len().max(1)
        };
        let samples: Vec<ProcSample> = samples
            .into_iter()
            .map(|mut s| {
                if let Some((bin, bout)) = pid_bytes.get(&s.pid) {
                    s.bytes_in = *bin;
                    s.bytes_out = *bout;
                }
                s
            })
            .collect();
        let stats = self
            .sampler
            .lock()
            .unwrap()
            .update(samples, now as u64, cores);
        {
            let mut apps = self.apps.lock().unwrap();
            let pm = self.pid_map.lock().unwrap().clone();
            let lookup = move |pid: u32| pm.get(&pid).cloned();
            apply_proc_stats(&mut apps, &lookup, &stats);
            apply_connections(&mut apps, &conns);
        }

        // System snapshot + charts (real global CPU + memory).
        let (cpu_percent, mem_used, mem_total) = {
            let mut sys = self.sysinfo.lock().unwrap();
            sys.refresh_cpu_usage();
            sys.refresh_memory();
            (
                sys.global_cpu_usage() as f64,
                sys.used_memory(),
                sys.total_memory(),
            )
        };
        let sys = SysSnapshot {
            ts_ms: now,
            cpu_percent: cpu_percent.clamp(0.0, 100.0),
            mem_used,
            mem_total,
            bytes_in_rate: conns.iter().map(|c| c.rate_in).sum(),
            bytes_out_rate: conns.iter().map(|c| c.rate_out).sum(),
        };
        let serde_sys = SysSnapshotSerde {
            ts_ms: sys.ts_ms,
            cpu_percent: sys.cpu_percent,
            mem_used: sys.mem_used,
            mem_total: sys.mem_total,
            bytes_in_rate: sys.bytes_in_rate,
            bytes_out_rate: sys.bytes_out_rate,
        };
        self.history.lock().unwrap().push(&sys);
        *self.last_sys.lock().unwrap() = serde_sys.clone();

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

    /// Refresh the persistent process sampler; returns samples plus the
    /// pid → canonical exe path map.
    fn collect_proc_samples(&self, dt_ms: u64) -> (Vec<ProcSample>, HashMap<u32, String>) {
        let mut out = Vec::new();
        let mut map = HashMap::new();
        if self.live_stats.load(Ordering::SeqCst) {
            let mut sys = self.sysinfo.lock().unwrap();
            sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
            for (pid, proc) in sys.processes() {
                // Processes without an executable path cannot be matched
                // to firewall rules (kernel threads, pid 0/4...).
                let Some(exe) = proc.exe() else { continue };
                let path = exe.to_string_lossy().to_string();
                if path.is_empty() {
                    continue;
                }
                let id = AppEntry::normalize_id(&path);
                let du = proc.disk_usage();
                out.push(ProcSample {
                    pid: pid.as_u32(),
                    name: proc.name().to_string_lossy().to_string(),
                    cpu_ticks: (proc.cpu_usage() as f64 / 100.0 * dt_ms as f64) as u64,
                    memory: proc.memory(),
                    disk_read: 0,
                    disk_written: 0,
                    disk_read_rate: du.read_bytes as f64 * 1000.0 / dt_ms.max(1) as f64,
                    disk_write_rate: du.written_bytes as f64 * 1000.0 / dt_ms.max(1) as f64,
                    bytes_in: 0,
                    bytes_out: 0,
                });
                map.insert(pid.as_u32(), id);
            }
        }
        (out, map)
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
            sys: self.last_sys.lock().unwrap().clone(),
        }
    }

    /// Runtime status for the Settings/diagnostics panel.
    pub fn status(&self) -> ServiceStatus {
        ServiceStatus {
            install_state: self.install_state(),
            filter_count: self.engine.filter_count(),
            elevated: is_elevated(),
            live_engine: cfg!(windows),
            profile_path: self.profile_file().to_string_lossy().to_string(),
            settings_path: Settings::settings_path().to_string_lossy().to_string(),
            last_error: self.last_error.lock().unwrap().clone(),
        }
    }

    /// Export connections/events/apps as CSV or JSON into the user's
    /// Downloads folder; returns the written file path.
    pub fn export(&self, kind: &str, format: &str) -> Result<String> {
        let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
        let ext = if format.eq_ignore_ascii_case("json") {
            "json"
        } else {
            "csv"
        };
        let dir = dirs_home().join("Downloads");
        std::fs::create_dir_all(&dir).map_err(|e| ServiceError::Io(e.to_string()))?;
        let path = dir.join(format!("XWall_{kind}_{stamp}.{ext}"));

        let content = match (kind, ext) {
            ("connections", "csv") => {
                let mut out = String::from(
                    "proto,local,remote,state,pid,app,bytes_in,bytes_out,rate_in,rate_out\n",
                );
                for c in self.last_conns.lock().unwrap().iter() {
                    let local = format!("{}:{}", c.local_addr, c.local_port);
                    let remote = format!("{}:{}", c.remote_addr, c.remote_port);
                    out.push_str(&format!(
                        "{},{},{},{},{},{},{},{},{:.0},{:.0}\n",
                        c.proto.as_str(),
                        local,
                        remote,
                        c.state.as_str(),
                        c.pid,
                        c.app_id,
                        c.bytes_in,
                        c.bytes_out,
                        c.rate_in,
                        c.rate_out
                    ));
                }
                out
            }
            ("events", "csv") => {
                let mut out = String::from("date,app,remote,port,protocol,allowed,filter\n");
                for e in self.events.lock().unwrap().iter() {
                    out.push_str(&format!(
                        "{},{},{},{},{},{},{}\n",
                        chrono::DateTime::from_timestamp_millis(e.ts)
                            .map(|d| d.to_rfc3339())
                            .unwrap_or_default(),
                        e.app_name,
                        e.remote_addr,
                        e.remote_port,
                        e.proto.as_str(),
                        e.allowed,
                        e.filter_name
                    ));
                }
                out
            }
            ("apps", "csv") => {
                let mut out = String::from(
                    "app,allowed,cpu_percent,memory_bytes,rate_in,rate_out,total_in,total_out,sockets\n",
                );
                for a in self.apps.lock().unwrap().iter() {
                    out.push_str(&format!(
                        "{},{},{:.1},{},{:.0},{:.0},{},{},{}\n",
                        a.name,
                        a.enabled,
                        a.stats.cpu_percent,
                        a.stats.memory_bytes,
                        a.net.rate_in,
                        a.net.rate_out,
                        a.net.bytes_in_total,
                        a.net.bytes_out_total,
                        a.net.connections
                    ));
                }
                out
            }
            (_, "json") => {
                let payload: serde_json::Value = match kind {
                    "connections" => {
                        serde_json::to_value(&*self.last_conns.lock().unwrap()).unwrap_or_default()
                    }
                    "events" => {
                        serde_json::to_value(&*self.events.lock().unwrap()).unwrap_or_default()
                    }
                    _ => {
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
                        serde_json::to_value(rows).unwrap_or_default()
                    }
                };
                serde_json::to_string_pretty(&payload)
                    .map_err(|e| ServiceError::Io(e.to_string()))?
            }
            _ => return Err(ServiceError::NotFound(kind.into())),
        };
        std::fs::write(&path, content).map_err(|e| ServiceError::Io(e.to_string()))?;
        Ok(path.to_string_lossy().to_string())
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

/// Best-effort elevation check. Used for the UI status badge; the shipped
/// binary additionally carries a requireAdministrator manifest.
#[cfg(windows)]
fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev: TOKEN_ELEVATION = std::mem::zeroed();
        let mut ret = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut _ as *mut std::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        );
        let elevated = ok != 0 && elev.TokenIsElevated != 0;
        let _ = CloseHandle(token);
        elevated
    }
}

#[cfg(not(windows))]
fn is_elevated() -> bool {
    true
}

fn file_name_of(path: &str) -> String {
    path.trim_end_matches('/')
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .to_string()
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

#[cfg(test)]
mod tests {
    use xwall_core::apps::AppKind;

    use super::*;

    /// Hermetic service instance: own temp profile dir so tests cannot
    /// read or write the user's real profile.
    fn test_service() -> AppService {
        let dir = std::env::temp_dir().join(format!(
            "xwall-svc-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        AppService::new_with_profile_dir(Some(dir))
    }

    /// Exact wiring of one full rebuild on the simulator: default deny
    /// (2 directions × 2 layers) + loopback (4 layers) + the 5 builtin
    /// system rules (parts: 2+1+1+1+1) + one app permit.
    #[test]
    fn apply_all_filters_matches_expected_layout() {
        let svc = test_service();
        svc.bootstrap().unwrap();
        svc.set_filtering(true).unwrap();
        let base = svc.engine.filter_count();
        assert_eq!(base, 4 + 4 + 6, "default-deny + loopback + builtin rules");

        // Allowing one app adds exactly one permit (sim: one entry).
        {
            let mut apps = svc.apps.lock().unwrap();
            let a = AppEntry::new("demo_app_101".into(), "Demo App".into(), AppKind::Regular);
            apps.upsert(a);
        }
        svc.set_app_enabled("demo_app_101", true).unwrap();
        assert_eq!(svc.engine.filter_count(), base + 1);

        // Re-enabling the same app must not duplicate its filter.
        svc.set_app_enabled("demo_app_101", true).unwrap();
        assert_eq!(svc.engine.filter_count(), base + 1);

        // A scoped rule with 2 remote parts adds 2 filters.
        let mut r = Rule::new("scoped");
        r.rule_remote = "1.1.1.1:443;8.8.8.8".into();
        r.apps = vec!["demo_app_101".into()];
        svc.upsert_rule(r).unwrap();
        assert_eq!(svc.engine.filter_count(), base + 3);
        // Editing the rule replaces (not accumulates) its filters.
        let mut r2 = Rule::new("scoped");
        r2.rule_remote = "1.1.1.1".into();
        r2.apps = vec!["demo_app_101".into()];
        svc.upsert_rule(r2).unwrap();
        assert_eq!(svc.engine.filter_count(), base + 2);
        // Deleting removes them again.
        svc.delete_rule("scoped").unwrap();
        assert_eq!(svc.engine.filter_count(), base + 1);
        svc.set_filtering(false).unwrap();
        assert_eq!(svc.engine.filter_count(), 0);
    }

    #[test]
    fn service_lifecycle_and_snapshot() {
        let svc = test_service();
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
        // Filters exist for the app (default deny + loopback + rules + permit).
        assert!(svc.engine.filter_count() >= 1);
        let before = svc.engine.filter_count();
        // Quick block swaps the permit for a block filter (same count).
        svc.quick_block("demo_app_101").unwrap();
        let after = svc.engine.filter_count();
        assert_eq!(after, before);
        let blocked = svc
            .apps
            .lock()
            .unwrap()
            .get("demo_app_101")
            .cloned()
            .unwrap();
        assert!(!blocked.enabled && blocked.silent);
        // Uninstall clears everything.
        svc.set_filtering(false).unwrap();
        assert_eq!(svc.engine.filter_count(), 0);
    }

    #[test]
    fn tick_produces_snapshot_with_real_sys() {
        let svc = test_service();
        svc.bootstrap().unwrap();
        let _ = svc.set_filtering(true).unwrap();
        let snap = svc.tick().unwrap();
        assert!(!snap.install_state.is_empty());
        // The system snapshot must carry real memory figures (sysinfo
        // works on Linux CI too), never the zeroed placeholder.
        assert!(snap.sys.mem_total > 0);
        assert!(snap.sys.ts_ms > 0);
    }

    #[test]
    fn rules_upsert_and_delete_reapply() {
        let svc = test_service();
        svc.bootstrap().unwrap();
        svc.set_filtering(true).unwrap();
        let before = svc.engine.filter_count();
        let mut r = Rule::new("e2e rule");
        r.rule_remote = "10.0.0.0/8:443".into();
        r.kind = xwall_core::rules::RuleKind::User;
        svc.upsert_rule(r).unwrap();
        let after_add = svc.engine.filter_count();
        assert!(after_add > before);
        svc.delete_rule("e2e rule").unwrap();
        assert_eq!(svc.engine.filter_count(), before);
        svc.set_filtering(false).unwrap();
    }

    #[test]
    fn export_writes_file() {
        let svc = test_service();
        svc.bootstrap().unwrap();
        let _ = svc.tick().unwrap();
        for kind in ["connections", "events", "apps"] {
            for format in ["csv", "json"] {
                let p = svc.export(kind, format).unwrap();
                assert!(std::path::Path::new(&p).exists(), "{p}");
                let _ = std::fs::remove_file(&p);
            }
        }
    }

    #[test]
    fn export_connections_csv_has_demo_rows() {
        let svc = test_service();
        svc.bootstrap().unwrap();
        svc.tick().unwrap();
        let p = svc.export("connections", "csv").unwrap();
        let content = std::fs::read_to_string(&p).unwrap();
        assert!(content.starts_with("proto,local,remote,state"));
        // Simulator demo traffic seeded on tick → 3 data rows.
        assert_eq!(content.lines().count(), 4, "header + 3 demo rows");
        let _ = std::fs::remove_file(&p);
    }
}
