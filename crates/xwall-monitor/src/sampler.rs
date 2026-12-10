//! Process resource sampling with the `sysinfo` crate.

use xwall_core::apps::AppResourceStats;
use xwall_core::stats::rate_per_sec;

/// One process sample.
#[derive(Debug, Clone, Default)]
pub struct ProcSample {
    pub pid: u32,
    pub name: String,
    /// Cumulative CPU time in milliseconds (when the source provides it;
    /// 0 when `cpu_percent` is supplied directly instead).
    pub cpu_ticks: u64,
    /// Windowed CPU percentage from the source (sysinfo semantics: a
    /// per-refresh-window value, NOT cumulative). When non-zero it is
    /// used as-is; the tick differ is only a fallback for sources that
    /// only have cumulative ticks.
    pub cpu_percent: f32,
    /// Resident memory bytes.
    pub memory: u64,
    /// Cumulative disk bytes read/written if available.
    pub disk_read: u64,
    pub disk_written: u64,
    /// Disk I/O rates in bytes/sec (measured by the sampler source).
    pub disk_read_rate: f64,
    pub disk_write_rate: f64,
    /// Total inbound bytes reported by the engine (socket-based).
    pub bytes_in: u64,
    /// Total outbound bytes reported by the engine (socket-based).
    pub bytes_out: u64,
}

/// Sampler state: previous totals per pid for rate computation.
pub struct Sampler {
    prev: std::collections::HashMap<u32, ProcSample>,
    prev_ts_ms: u64,
    sys_cpu_cores: usize,
}

impl Sampler {
    pub fn new() -> Self {
        Self {
            prev: std::collections::HashMap::new(),
            prev_ts_ms: 0,
            sys_cpu_cores: 1,
        }
    }

    /// Record a fresh set of process samples; computes cpu percent and
    /// rates into per-pid AppResourceStats.
    ///
    /// CPU percent = (delta_ticks / dt_ms) / cores where sysinfo ticks
    /// are already CPU-seconds; one core fully busy for the window yields
    /// 100% per core.
    pub fn update(
        &mut self,
        samples: Vec<ProcSample>,
        now_ms: u64,
        system_cpu_cores: usize,
    ) -> Vec<(u32, AppResourceStats)> {
        let dt = now_ms.saturating_sub(self.prev_ts_ms).max(1);
        let cores = system_cpu_cores.max(1) as f64;
        let mut out = Vec::with_capacity(samples.len());
        for s in samples {
            let (cpu_percent, rate_in, rate_out) = if let Some(p) = self.prev.get(&s.pid) {
                // Prefer the source's windowed percentage when supplied:
                // differencing two windowed values measures only the
                // CHANGE between windows (steady processes read 0%).
                let cpu = if s.cpu_percent > 0.0 {
                    s.cpu_percent as f64
                } else {
                    // Fallback: `cpu_ticks` is cumulative CPU-milliseconds;
                    // one core fully busy for the whole window scores
                    // 100%/core, so divide by cores for a system-wide figure.
                    let delta_ms = s.cpu_ticks.saturating_sub(p.cpu_ticks) as f64;
                    delta_ms / dt as f64 / cores * 100.0
                };
                let ri = xwall_core::stats::rate_per_sec(p.bytes_in, s.bytes_in, dt);
                let ro = xwall_core::stats::rate_per_sec(p.bytes_out, s.bytes_out, dt);
                (cpu as f32, ri, ro)
            } else {
                // First pass for this pid: the source's windowed value is
                // valid immediately (the tick differ needs two passes).
                (s.cpu_percent, 0.0, 0.0)
            };
            // Disk rates: sysinfo counters are cumulative since process
            // start, so the rate is the per-second delta (rate_per_sec
            // also guards dt == 0 and counter resets).
            let (drr, dwr) = match self.prev.get(&s.pid) {
                Some(prev) => (
                    rate_per_sec(prev.disk_read, s.disk_read, dt),
                    rate_per_sec(prev.disk_written, s.disk_written, dt),
                ),
                None => (0.0, 0.0),
            };
            out.push((
                s.pid,
                AppResourceStats {
                    cpu_percent: cpu_percent.clamp(0.0, 100.0),
                    memory_bytes: s.memory,
                    net_rate_in: rate_in,
                    net_rate_out: rate_out,
                    net_bytes_in: s.bytes_in,
                    net_bytes_out: s.bytes_out,
                    connections: 0,
                    disk_read_rate: drr,
                    disk_write_rate: dwr,
                    sampled_at: now_ms as i64,
                    total_seen_in: 0,
                    total_seen_out: 0,
                },
            ));
            self.prev.insert(s.pid, s.clone());
        }
        self.prev_ts_ms = now_ms;
        self.sys_cpu_cores = system_cpu_cores;
        out
    }

    /// PIDs not seen in the last pass (exited processes) for pruning.
    pub fn gone_pids(&mut self, seen: &[u32]) -> Vec<u32> {
        let seen: std::collections::HashSet<u32> = seen.iter().copied().collect();
        let gone: Vec<u32> = self
            .prev
            .keys()
            .copied()
            .filter(|k| !seen.contains(k))
            .collect();
        for g in &gone {
            self.prev.remove(g);
        }
        gone
    }

    pub fn core_count_hint(&self) -> usize {
        self.sys_cpu_cores
    }
}

impl Default for Sampler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_percent_math() {
        let mut s = Sampler::new();
        // 1 core; 1000ms window; delta 1000 ticks where 1000 ticks = 1 core-second.
        let first = vec![ProcSample {
            pid: 1,
            name: "a".into(),
            cpu_ticks: 0,
            cpu_percent: 0.0,
            memory: 0,
            disk_read: 0,
            disk_written: 0,
            disk_read_rate: 0.0,
            disk_write_rate: 0.0,
            bytes_in: 0,
            bytes_out: 0,
        }];
        let _ = s.update(first, 1000, 1);
        let second = vec![ProcSample {
            pid: 1,
            name: "a".into(),
            cpu_ticks: 500, // 500 CPU-ms over a 1000ms window = 50% of one core
            cpu_percent: 0.0,
            memory: 0,
            disk_read: 0,
            disk_written: 0,
            disk_read_rate: 0.0,
            disk_write_rate: 0.0,
            bytes_in: 1000,
            bytes_out: 2000,
        }];
        let out = s.update(second, 2000, 1);
        // 500 CPU-ms over 1 s on 1 core = 50 %.
        assert!(
            (out[0].1.cpu_percent - 50.0).abs() < 0.1,
            "got {}",
            out[0].1.cpu_percent
        );
        assert!((out[0].1.net_rate_in - 1000.0).abs() < 1e-6);
        assert!((out[0].1.net_rate_out - 2000.0).abs() < 1e-6);
    }

    #[test]
    fn gone_pids_pruned() {
        let mut s = Sampler::new();
        let mk = |pid, ticks| ProcSample {
            pid,
            name: "x".into(),
            cpu_ticks: ticks,
            cpu_percent: 0.0,
            memory: 0,
            disk_read: 0,
            disk_written: 0,
            disk_read_rate: 0.0,
            disk_write_rate: 0.0,
            bytes_in: 0,
            bytes_out: 0,
        };
        s.update(vec![mk(1, 0), mk(2, 0)], 1000, 1);
        s.update(vec![mk(1, 10)], 2000, 1);
        assert_eq!(s.gone_pids(&[1]), vec![2]);
    }
}
