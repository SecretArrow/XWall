//! Application (process) domain types and the app database.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use uuid::Uuid;

/// How an app was discovered / what kind of thing it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AppKind {
    /// A regular user or system executable.
    #[default]
    Regular,
    /// A Windows device driver path.
    Device,
    /// A network service executable (e.g. svchost-hosted service).
    Network,
    /// A Windows service (matched by service SID).
    Service,
    /// A UWP / packaged app container (matched by package SID).
    Uwp,
    /// A WSL / pico-process entry.
    Pico,
}

impl AppKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AppKind::Regular => "regular",
            AppKind::Device => "device",
            AppKind::Network => "network",
            AppKind::Service => "service",
            AppKind::Uwp => "uwp",
            AppKind::Pico => "pico",
        }
    }
}

/// Per-app network counters, kept as monotonic totals plus derived rates.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppNetStats {
    pub bytes_in_total: u64,
    pub bytes_out_total: u64,
    /// Bytes/second, smoothed over the last sample window.
    pub rate_in: f64,
    pub rate_out: f64,
    /// Active socket count attributed to this app.
    pub connections: u32,
}

/// One row of the per-app resource table (the "top processes" feature).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppResourceStats {
    /// Percent of total system CPU used by this app (0..100).
    pub cpu_percent: f32,
    /// Resident memory in bytes.
    pub memory_bytes: u64,
    /// Bytes/sec down + up.
    pub net_rate_in: f64,
    pub net_rate_out: f64,
    /// Cumulative network I/O.
    pub net_bytes_in: u64,
    pub net_bytes_out: u64,
    /// Number of live TCP/UDP sockets.
    pub connections: u32,
    /// Number of disk bytes/sec read + written (best effort, Windows only).
    pub disk_read_rate: f64,
    pub disk_write_rate: f64,
    /// When this sample was taken (unix ms).
    pub sampled_at: i64,
    /// The per-socket cumulative level already folded into the app's
    /// lifetime "total" columns on the previous tick. Totals must only
    /// grow by the level DELTA; keeping the previous level here lets
    /// aggregate compute it (not serialized: derived each session).
    #[serde(skip)]
    pub total_seen_in: u64,
    #[serde(skip)]
    pub total_seen_out: u64,
}

/// A tracked application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppEntry {
    /// Canonical key: lowercase full NT-style path (or service/package id).
    pub id: String,
    /// Display name.
    pub name: String,
    /// File path if it is a file-backed app.
    pub path: Option<PathBuf>,
    pub kind: AppKind,
    /// Whether the app is currently allowed through the firewall.
    pub enabled: bool,
    /// "Silent": never show notifications for this app (Block was chosen).
    pub silent: bool,
    /// Undeletable built-ins (self, System, svchost…).
    pub undeletable: bool,
    /// Temporary allow/block expiry (unix seconds). None = permanent.
    pub timer_until: Option<i64>,
    /// Free-form user comment.
    pub comment: String,
    /// Live resource counters.
    #[serde(default)]
    pub stats: AppResourceStats,
    /// Live network totals/rates.
    #[serde(default)]
    pub net: AppNetStats,
    /// Filter GUIDs installed for this app (WFP bookkeeping).
    #[serde(skip)]
    pub filter_guids: Vec<Uuid>,
}

impl AppEntry {
    pub fn new(id: String, name: String, kind: AppKind) -> Self {
        Self {
            id,
            name,
            path: None,
            kind,
            enabled: false,
            silent: false,
            undeletable: false,
            timer_until: None,
            comment: String::new(),
            stats: AppResourceStats::default(),
            net: AppNetStats::default(),
            filter_guids: Vec::new(),
        }
    }

    /// Case-insensitive stable hash key used by simplewall for persistence.
    /// We keep the same idea but store the plain lowercased string.
    pub fn normalize_id(path: &str) -> String {
        path.trim_end_matches('\0').to_lowercase()
    }
}

/// The app database. Keyed by [`AppEntry::id`].
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct AppDb {
    apps: HashMap<String, AppEntry>,
}

impl AppDb {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.apps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.apps.is_empty()
    }

    pub fn get(&self, id: &str) -> Option<&AppEntry> {
        self.apps.get(id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut AppEntry> {
        self.apps.get_mut(id)
    }

    /// Insert or replace an entry, returns the previous entry.
    pub fn upsert(&mut self, entry: AppEntry) -> Option<AppEntry> {
        self.apps.insert(entry.id.clone(), entry)
    }

    pub fn remove(&mut self, id: &str) -> Option<AppEntry> {
        self.apps.remove(id)
    }

    /// Keep only the entries matching `f`.
    pub fn retain(&mut self, mut f: impl FnMut(&str, &mut AppEntry) -> bool) {
        self.apps.retain(|k, v| f(k.as_str(), v));
    }

    pub fn iter(&self) -> impl Iterator<Item = &AppEntry> {
        self.apps.values()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut AppEntry> {
        self.apps.values_mut()
    }

    /// Apps whose timer expired at `now` (unix seconds).
    pub fn expired_timers(&self, now: i64) -> Vec<String> {
        self.apps
            .values()
            .filter(|a| a.timer_until.map(|t| t <= now).unwrap_or(false))
            .map(|a| a.id.clone())
            .collect()
    }

    /// Top-N apps by a metric, for the "biggest consumers" widgets.
    pub fn top_by_cpu(&self, n: usize) -> Vec<&AppEntry> {
        let mut v: Vec<&AppEntry> = self.apps.values().collect();
        v.sort_by(|a, b| b.stats.cpu_percent.total_cmp(&a.stats.cpu_percent));
        v.truncate(n);
        v
    }

    pub fn top_by_memory(&self, n: usize) -> Vec<&AppEntry> {
        let mut v: Vec<&AppEntry> = self.apps.values().collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.stats.memory_bytes));
        v.truncate(n);
        v
    }

    pub fn top_by_bandwidth(&self, n: usize) -> Vec<&AppEntry> {
        let mut v: Vec<&AppEntry> = self.apps.values().collect();
        v.sort_by(|a, b| {
            (b.net.rate_in + b.net.rate_out).total_cmp(&(a.net.rate_in + a.net.rate_out))
        });
        v.truncate(n);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(id: &str, cpu: f32, mem: u64, rate: f64) -> AppEntry {
        let mut a = AppEntry::new(id.into(), id.into(), AppKind::Regular);
        a.stats.cpu_percent = cpu;
        a.stats.memory_bytes = mem;
        a.net.rate_in = rate;
        a
    }

    #[test]
    fn top_by_orders_correctly() {
        let mut db = AppDb::new();
        db.upsert(app("a.exe", 5.0, 100, 10.0));
        db.upsert(app("b.exe", 30.0, 900, 2.0));
        db.upsert(app("c.exe", 1.0, 500, 50.0));
        let top_cpu: Vec<_> = db.top_by_cpu(2).iter().map(|a| a.id.as_str()).collect();
        assert_eq!(top_cpu, ["b.exe", "a.exe"]);
        let top_mem: Vec<_> = db.top_by_memory(1).iter().map(|a| a.id.as_str()).collect();
        assert_eq!(top_mem, ["b.exe"]);
        let top_bw: Vec<_> = db
            .top_by_bandwidth(1)
            .iter()
            .map(|a| a.id.as_str())
            .collect();
        assert_eq!(top_bw, ["c.exe"]);
    }

    #[test]
    fn timers_expire() {
        let mut db = AppDb::new();
        let mut a = AppEntry::new("x".into(), "x".into(), AppKind::Regular);
        a.timer_until = Some(1000);
        db.upsert(a);
        assert_eq!(db.expired_timers(999).len(), 0);
        assert_eq!(db.expired_timers(1000).len(), 1);
    }

    #[test]
    fn normalize_id_lowercases() {
        assert_eq!(
            AppEntry::normalize_id("C:\\Tools\\App.EXE"),
            "c:\\tools\\app.exe"
        );
    }
}
