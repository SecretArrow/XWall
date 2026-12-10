//! Aggregation of per-process samples into the app database and the
//! system-wide rings that feed the dashboard charts.

use std::collections::HashMap;
use xwall_core::apps::{AppDb, AppResourceStats};
use xwall_core::history::SampleRing;
use xwall_core::net::ConnectionInfo;

/// Snapshot of system-wide counters for one tick.
#[derive(Debug, Clone, Default)]
pub struct SysSnapshot {
    pub ts_ms: i64,
    pub cpu_percent: f64,
    pub mem_used: u64,
    pub mem_total: u64,
    pub bytes_in_rate: f64,
    pub bytes_out_rate: f64,
}

/// Rolling system history for the dashboard charts.
pub struct SysHistory {
    pub cpu: SampleRing,
    pub mem: SampleRing,
    pub net_in: SampleRing,
    pub net_out: SampleRing,
}

impl SysHistory {
    pub fn new(cap: usize) -> Self {
        Self {
            cpu: SampleRing::new(cap),
            mem: SampleRing::new(cap),
            net_in: SampleRing::new(cap),
            net_out: SampleRing::new(cap),
        }
    }

    pub fn push(&mut self, s: &SysSnapshot) {
        self.cpu.push(s.ts_ms, s.cpu_percent);
        let mem_pct = if s.mem_total > 0 {
            s.mem_used as f64 / s.mem_total as f64 * 100.0
        } else {
            0.0
        };
        self.mem.push(s.ts_ms, mem_pct);
        self.net_in.push(s.ts_ms, s.bytes_in_rate);
        self.net_out.push(s.ts_ms, s.bytes_out_rate);
    }

    /// Serialized form for the UI.
    pub fn charts(&self) -> ChartsPayload {
        ChartsPayload {
            cpu: self.cpu.snapshot(),
            mem: self.mem.snapshot(),
            net_in: self.net_in.snapshot(),
            net_out: self.net_out.snapshot(),
        }
    }
}

/// UI chart payload (arrays of [ts, value]).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ChartsPayload {
    pub cpu: Vec<(i64, f64)>,
    pub mem: Vec<(i64, f64)>,
    pub net_in: Vec<(i64, f64)>,
    pub net_out: Vec<(i64, f64)>,
}

/// Fold per-connection rates into per-app network totals.
pub fn apply_connections(apps: &mut AppDb, conns: &[ConnectionInfo]) {
    // Reset per-pass connections count, then sum.
    for app in apps.iter_mut() {
        app.net.connections = 0;
        app.net.rate_in = 0.0;
        app.net.rate_out = 0.0;
    }
    // Map: app_id → aggregate
    use std::collections::HashMap;
    let mut per_app: HashMap<&str, (f64, f64, u32)> = HashMap::new();
    for c in conns {
        let e = per_app.entry(c.app_id.as_str()).or_insert((0.0, 0.0, 0));
        e.0 += c.rate_in;
        e.1 += c.rate_out;
        e.2 += 1;
    }
    for (app_id, (ri, ro, n)) in per_app {
        if let Some(app) = apps.get_mut(app_id) {
            app.net.rate_in = ri;
            app.net.rate_out = ro;
            app.net.connections = n;
        }
    }
}

/// Fold per-pid resource samples into the app database (pid → app_id map
/// provided by the caller).
///
/// `net_bytes_in/out` from the sampler are per-socket cumulative EStats
/// counters summed across an app's pids — a LEVEL, not a delta. The
/// "total" columns must accumulate the per-tick DELTA, not the level:
/// adding the level every tick would double-count everything (a browser
/// holding 2 GiB cumulative reads as ~7 TiB after an hour of 1 Hz ticks).
pub fn apply_proc_stats(
    apps: &mut AppDb,
    pid_to_app: &dyn Fn(u32) -> Option<String>,
    stats: &[(u32, AppResourceStats)],
) {
    /// cpu, max-memory, bytes in/out, disk read/write rates, sample count.
    #[derive(Default, Clone, Copy)]
    struct Agg {
        cpu: f64,
        mem: u64,
        bytes_in: u64,
        bytes_out: u64,
        disk_r: f64,
        disk_w: f64,
        n: u32,
    }
    let mut per_app: HashMap<String, Agg> = HashMap::new();
    for (pid, st) in stats {
        let Some(app_id) = pid_to_app(*pid) else {
            continue;
        };
        let e = per_app.entry(app_id).or_default();
        e.cpu += st.cpu_percent as f64;
        e.mem = e.mem.max(st.memory_bytes);
        e.bytes_in += st.net_bytes_in;
        e.bytes_out += st.net_bytes_out;
        e.disk_r += st.disk_read_rate;
        e.disk_w += st.disk_write_rate;
        e.n += 1;
    }
    for (app_id, agg) in &per_app {
        if let Some(app) = apps.get_mut(app_id) {
            app.stats.cpu_percent = agg.cpu as f32;
            app.stats.memory_bytes = agg.mem;
            // Level (current cumulative sum) for the live columns.
            app.stats.net_bytes_in = agg.bytes_in;
            app.stats.net_bytes_out = agg.bytes_out;
            // Totals accumulate only the per-tick delta above the level
            // seen last tick (saturating: a closed socket drops the level,
            // and negative deltas must not shrink the lifetime total).
            let d_in = agg.bytes_in.saturating_sub(app.stats.total_seen_in);
            let d_out = agg.bytes_out.saturating_sub(app.stats.total_seen_out);
            app.net.bytes_in_total = app.net.bytes_in_total.saturating_add(d_in);
            app.net.bytes_out_total = app.net.bytes_out_total.saturating_add(d_out);
            app.stats.total_seen_in = agg.bytes_in;
            app.stats.total_seen_out = agg.bytes_out;
            app.stats.disk_read_rate = agg.disk_r;
            app.stats.disk_write_rate = agg.disk_w;
            app.stats.sampled_at = stats.first().map(|(_, s)| s.sampled_at).unwrap_or(0);
        } else {
            // App rows not present this pass (process gone) must not
            // keep stale cpu/mem/disk values forever.
            if let Some(app) = apps.get_mut(app_id) {
                app.stats.cpu_percent = 0.0;
                app.stats.memory_bytes = 0;
                app.stats.disk_read_rate = 0.0;
                app.stats.disk_write_rate = 0.0;
            }
        }
    }
    // Reset stale stats for apps with no live processes this pass.
    let live: std::collections::HashSet<&String> = per_app.keys().collect();
    for app in apps.iter_mut() {
        if !live.contains(&app.id) {
            app.stats.cpu_percent = 0.0;
            app.stats.memory_bytes = 0;
            app.stats.net_bytes_in = 0;
            app.stats.net_bytes_out = 0;
            app.stats.disk_read_rate = 0.0;
            app.stats.disk_write_rate = 0.0;
            app.stats.total_seen_in = 0;
            app.stats.total_seen_out = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xwall_core::apps::{AppEntry, AppKind};

    fn db_with(app_id: &str) -> AppDb {
        let mut db = AppDb::new();
        db.upsert(AppEntry::new(
            app_id.into(),
            app_id.into(),
            AppKind::Regular,
        ));
        db
    }

    #[test]
    fn connections_fold_into_apps() {
        let mut db = db_with("a.exe");
        let conns = vec![
            ConnectionInfo {
                local_addr: "127.0.0.1".parse().unwrap(),
                local_port: 1,
                remote_addr: "1.1.1.1".parse().unwrap(),
                remote_port: 443,
                proto: xwall_core::net::Proto::Tcp,
                state: xwall_core::net::ConnState::Established,
                pid: 1,
                app_id: "a.exe".into(),
                bytes_in: 10,
                bytes_out: 20,
                rate_in: 5.0,
                rate_out: 6.0,
                first_seen: 0,
            },
            ConnectionInfo {
                local_addr: "127.0.0.1".parse().unwrap(),
                local_port: 2,
                remote_addr: "8.8.8.8".parse().unwrap(),
                remote_port: 53,
                proto: xwall_core::net::Proto::Udp,
                state: xwall_core::net::ConnState::Bound,
                pid: 2,
                app_id: "a.exe".into(),
                bytes_in: 30,
                bytes_out: 40,
                rate_in: 7.0,
                rate_out: 8.0,
                first_seen: 0,
            },
        ];
        apply_connections(&mut db, &conns);
        let a = db.get("a.exe").unwrap();
        assert_eq!(a.net.connections, 2);
        assert!((a.net.rate_in - 12.0).abs() < 1e-9);
        assert!((a.net.rate_out - 14.0).abs() < 1e-9);
    }

    #[test]
    fn proc_stats_fold_and_top_queries() {
        let mut db = db_with("a.exe");
        let pid_map = |pid: u32| {
            if pid == 42 {
                Some("a.exe".to_string())
            } else {
                None
            }
        };
        let stats = vec![(
            42u32,
            AppResourceStats {
                cpu_percent: 12.5,
                memory_bytes: 2048,
                net_rate_in: 0.0,
                net_rate_out: 0.0,
                net_bytes_in: 100,
                net_bytes_out: 200,
                connections: 0,
                disk_read_rate: 1.0,
                disk_write_rate: 2.0,
                sampled_at: 7,
                total_seen_in: 0,
                total_seen_out: 0,
            },
        )];
        apply_proc_stats(&mut db, &pid_map, &stats);
        apply_proc_stats(&mut db, &pid_map, &stats);
        let a = db.get("a.exe").unwrap();
        assert_eq!(a.stats.cpu_percent, 12.5);
        assert_eq!(a.stats.memory_bytes, 2048);
        assert_eq!(a.stats.net_bytes_in, 100);
        // Totals accumulate the per-tick DELTA, not the cumulative level:
        // a second identical pass must add exactly the same 100/200 once
        // (not double-count the level into 200/400).
        assert_eq!(a.net.bytes_in_total, 100);
        assert_eq!(a.net.bytes_out_total, 200);
        // top_by_cpu finds it.
        assert_eq!(db.top_by_cpu(5)[0].id, "a.exe");
    }

    #[test]
    fn sys_history_push_and_charts() {
        let mut h = SysHistory::new(4);
        h.push(&SysSnapshot {
            ts_ms: 1,
            cpu_percent: 10.0,
            mem_used: 50,
            mem_total: 100,
            bytes_in_rate: 100.0,
            bytes_out_rate: 50.0,
        });
        let c = h.charts();
        assert_eq!(c.cpu.len(), 1);
        assert_eq!(c.mem[0].1, 50.0);
        assert_eq!(c.net_in[0].1, 100.0);
    }
}
