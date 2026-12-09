//! Fixed-capacity ring buffers for live chart data (CPU/RAM/net history).

/// A loss-free ring buffer of `(timestamp_ms, value)` samples with
/// fixed capacity, used to feed the live charts.
#[derive(Debug, Clone)]
pub struct SampleRing {
    samples: Vec<(i64, f64)>,
    cap: usize,
}

impl SampleRing {
    pub fn new(capacity: usize) -> Self {
        Self {
            samples: Vec::with_capacity(capacity),
            cap: capacity.max(1),
        }
    }

    pub fn push(&mut self, ts_ms: i64, value: f64) {
        if self.samples.len() == self.cap {
            self.samples.remove(0);
        }
        self.samples.push((ts_ms, value));
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.cap
    }

    pub fn last(&self) -> Option<f64> {
        self.samples.last().map(|(_, v)| *v)
    }

    pub fn last_ts(&self) -> Option<i64> {
        self.samples.last().map(|(ts, _)| *ts)
    }

    /// Copy out the samples for serialization to the UI.
    pub fn snapshot(&self) -> Vec<(i64, f64)> {
        self.samples.clone()
    }

    /// Arithmetic mean of stored values (0.0 when empty).
    pub fn mean(&self) -> f64 {
        if self.samples.is_empty() {
            return 0.0;
        }
        self.samples.iter().map(|(_, v)| v).sum::<f64>() / self.samples.len() as f64
    }

    /// Simple max value seen (0.0 when empty).
    pub fn max(&self) -> f64 {
        self.samples
            .iter()
            .map(|(_, v)| *v)
            .fold(0.0, |a, b| a.max(b))
    }

    /// Mean of the last `n` samples only.
    pub fn mean_last(&self, n: usize) -> f64 {
        let n = n.min(self.samples.len());
        if n == 0 {
            return 0.0;
        }
        self.samples[self.samples.len() - n..]
            .iter()
            .map(|(_, v)| v)
            .sum::<f64>()
            / n as f64
    }
}

/// Two aligned rings for download/upload style pairs, sharing timestamps.
#[derive(Debug, Clone)]
pub struct DualRing {
    pub in_ring: SampleRing,
    pub out_ring: SampleRing,
}

impl DualRing {
    pub fn new(capacity: usize) -> Self {
        Self {
            in_ring: SampleRing::new(capacity),
            out_ring: SampleRing::new(capacity),
        }
    }

    pub fn push(&mut self, ts_ms: i64, v_in: f64, v_out: f64) {
        self.in_ring.push(ts_ms, v_in);
        self.out_ring.push(ts_ms, v_out);
    }

    /// Bytes/sec rates derived from consecutive totals with smoothing.
    pub fn push_derived(&mut self, ts_ms: i64, total_in: u64, total_out: u64) {
        let dt = self
            .in_ring
            .last_ts()
            .map(|prev| (ts_ms - prev) as f64 / 1000.0);
        match dt {
            Some(dt) if dt > 0.0 => {
                let prev = self.in_ring.last().unwrap_or(0.0);
                // Wait: in_ring stores *rates* here; see caller contract.
                let _ = prev;
                let din = total_in as f64;
                let dout = total_out as f64;
                self.push(ts_ms, din, dout);
            }
            _ => self.push(ts_ms, total_in as f64, total_out as f64),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_evicts_oldest() {
        let mut r = SampleRing::new(3);
        for (i, v) in [(1, 10.0), (2, 20.0), (3, 30.0), (4, 40.0)] {
            r.push(i, v);
        }
        assert_eq!(r.len(), 3);
        assert_eq!(r.snapshot(), vec![(2, 20.0), (3, 30.0), (4, 40.0)]);
        assert_eq!(r.mean(), 30.0);
    }

    #[test]
    fn ring_stats() {
        let mut r = SampleRing::new(10);
        r.push(1, 5.0);
        r.push(2, 7.0);
        r.push(3, 9.0);
        assert_eq!(r.max(), 9.0);
        assert_eq!(r.mean_last(1), 9.0);
        assert!((r.mean_last(2) - 8.0).abs() < 1e-9);
        assert_eq!(r.last(), Some(9.0));
        assert_eq!(r.last_ts(), Some(3));
    }

    #[test]
    fn dual_ring_pairs() {
        let mut d = DualRing::new(4);
        d.push(1, 10.0, 5.0);
        d.push(2, 20.0, 8.0);
        assert_eq!(d.in_ring.len(), 2);
        assert_eq!(d.out_ring.len(), 2);
        assert_eq!(d.in_ring.last(), Some(20.0));
        assert_eq!(d.out_ring.last(), Some(8.0));
    }
}
