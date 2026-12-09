//! Statistics math: rate computation, smoothing, formatting helpers.

/// Compute a per-second rate from two cumulative counters.
/// Returns 0.0 when dt is not positive.
pub fn rate_per_sec(prev: u64, cur: u64, dt_ms: u64) -> f64 {
    if dt_ms == 0 || cur < prev {
        return 0.0;
    }
    (cur - prev) as f64 * 1000.0 / dt_ms as f64
}

/// Exponential moving average smoothing for chart lines.
pub fn ema(prev: f64, cur: f64, alpha: f64) -> f64 {
    let a = alpha.clamp(0.0, 1.0);
    prev * (1.0 - a) + cur * a
}

/// Percentage of `part` of `total`, 0.0 when total is 0.
pub fn percent(part: f64, total: f64) -> f64 {
    if total <= 0.0 {
        return 0.0;
    }
    (part / total * 100.0).clamp(0.0, 100.0)
}

/// Human-readable byte formatting (binary prefixes).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let mut n = bytes as f64;
    let mut unit = 0usize;
    while n >= 1024.0 && unit < UNITS.len() - 1 {
        n /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{:.1} {}", n, UNITS[unit])
    }
}

/// Human-readable byte-rate formatting.
pub fn format_rate(bytes_per_sec: f64) -> String {
    let bps = bytes_per_sec.clamp(0.0, u64::MAX as f64) as u64;
    format!("{}/s", format_bytes(bps))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_computation() {
        assert!((rate_per_sec(100, 200, 1000) - 100.0).abs() < 1e-9);
        assert_eq!(rate_per_sec(200, 100, 1000), 0.0);
        assert_eq!(rate_per_sec(0, 100, 0), 0.0);
        // 500 bytes over 250 ms = 2 KB/s.
        assert!((rate_per_sec(0, 500, 250) - 2000.0).abs() < 1e-6);
    }

    #[test]
    fn ema_smoothing() {
        assert!((ema(0.0, 10.0, 0.5) - 5.0).abs() < 1e-9);
        assert!((ema(10.0, 10.0, 0.1) - 10.0).abs() < 1e-9);
        assert_eq!(ema(5.0, 7.0, 1.5), ema(5.0, 7.0, 1.0));
    }

    #[test]
    fn percent_clamps() {
        assert_eq!(percent(1.0, 4.0), 25.0);
        assert_eq!(percent(10.0, 0.0), 0.0);
        assert_eq!(percent(10.0, 4.0), 100.0);
    }

    #[test]
    fn bytes_formatting() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(999), "999 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.0 GiB");
    }

    #[test]
    fn rate_formatting() {
        assert_eq!(format_rate(1024.0), "1.0 KiB/s");
        assert_eq!(format_rate(0.0), "0 B/s");
    }
}
