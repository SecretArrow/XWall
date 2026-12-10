//! Settings model with simplewall-compatible key names and defaults.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// How to react on a new blocked connection (notification center).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NotifyMode {
    /// Show a toast in-app (and in the events feed).
    #[default]
    Toast,
    /// Only record into the events feed; no toast.
    Quiet,
}

/// Global settings (persisted to `xwall.json` next to the binary or in
/// `%APPDATA%\SecretArrow\XWall`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    // Filtering
    pub block_outbound: bool,
    pub block_inbound: bool,
    pub allow_loopback: bool,
    pub allow_ipv6: bool,
    pub use_stealth_mode: bool,
    pub install_boottime_filters: bool,
    pub allow_ip_forwarding: bool,
    pub use_security_hardening: bool,

    // Notifications
    pub notifications_enabled: bool,
    pub notifications_sound: bool,
    pub notifications_timeout_sec: u64,
    pub notify_mode: NotifyMode,

    // Logging
    pub log_enabled: bool,
    pub log_file: Option<PathBuf>,
    pub log_size_limit_kb: u64,

    // Network monitor
    pub network_monitor_enabled: bool,
    pub network_show_wait_connections: bool,
    pub network_resolve_hosts: bool,

    // Stats
    pub stats_enabled: bool,
    /// Sampling interval for CPU/RAM/bandwidth snapshots (ms).
    pub stats_interval_ms: u64,
    /// How many samples kept for the live charts (window = interval * capacity).
    pub stats_history_len: usize,

    // UI
    pub start_minimized: bool,
    pub autostart: bool,
    pub close_to_tray: bool,
    /// Re-install the firewall filters automatically when the app starts.
    pub firewall_on_start: bool,
    pub theme: String,
    pub language: String,
    pub confirm_exit: bool,

    // Updates
    pub update_check_enabled: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            block_outbound: true,
            block_inbound: true,
            allow_loopback: true,
            allow_ipv6: true,
            use_stealth_mode: true,
            install_boottime_filters: true,
            allow_ip_forwarding: false,
            use_security_hardening: true,

            notifications_enabled: true,
            notifications_sound: true,
            notifications_timeout_sec: 60,
            notify_mode: NotifyMode::Toast,

            log_enabled: false,
            log_file: None,
            log_size_limit_kb: 1024,

            network_monitor_enabled: true,
            network_show_wait_connections: true,
            network_resolve_hosts: true,

            stats_enabled: true,
            stats_interval_ms: 1000,
            stats_history_len: 120,

            start_minimized: false,
            autostart: false,
            close_to_tray: true,
            firewall_on_start: false,
            theme: "dark".into(),
            language: "en".into(),
            confirm_exit: true,

            update_check_enabled: true,
        }
    }
}

impl Settings {
    pub fn load_or_default() -> Self {
        Self::load_from(&Self::settings_path()).unwrap_or_default()
    }

    /// Config file location: portable (next to binary) else app-data.
    pub fn settings_path() -> PathBuf {
        if let Ok(exe) = std::env::current_exe() {
            let dir = exe.parent().map(|p| p.to_path_buf());
            if let Some(dir) = dir {
                let portable = dir.join("xwall.json");
                if portable.exists() {
                    return portable;
                }
                // Do not create files next to an exe under Program Files.
                if !dir
                    .to_string_lossy()
                    .to_lowercase()
                    .contains("program files")
                {
                    return portable;
                }
            }
        }
        let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
        base.join("SecretArrow").join("XWall").join("xwall.json")
    }

    pub fn load_from(path: &std::path::Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let mut s: Settings = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        s.sanitize();
        Ok(s)
    }

    /// Clamp values that arrive out of range (hand-edited xwall.json or
    /// a UI that sends 0/NaN): history length and intervals must stay
    /// within sane bounds or the rings/loops misbehave or abort on
    /// allocation.
    pub fn sanitize(&mut self) {
        self.stats_interval_ms = self.stats_interval_ms.clamp(250, 60_000);
        self.stats_history_len = self.stats_history_len.clamp(16, 4096);
        if self.log_size_limit_kb == 0 {
            self.log_size_limit_kb = 1024;
        }
    }

    /// Atomic save: write to a sibling temp file, then rename over the
    /// target, so a crash mid-write cannot truncate the settings.
    pub fn save(&self) -> Result<(), String> {
        let path = Self::settings_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane() {
        let s = Settings::default();
        assert!(s.block_outbound && s.block_inbound);
        assert!(s.allow_loopback && s.allow_ipv6);
        assert_eq!(s.stats_interval_ms, 1000);
        assert_eq!(s.stats_history_len, 120);
        assert_eq!(s.theme, "dark");
    }

    #[test]
    fn roundtrip_json() {
        let s = Settings::default();
        let json = serde_json::to_string(&s).unwrap();
        let back: Settings = serde_json::from_str(&json).unwrap();
        assert_eq!(back.notifications_timeout_sec, s.notifications_timeout_sec);
        assert_eq!(back.theme, s.theme);
    }
}
