import { useEffect, useState } from "react";
import type { Settings } from "../types";
import { getSettings, saveSettings } from "../api";

export function SettingsPage({ onAction }: { onAction: (msg: string, kind?: "ok" | "danger") => void }) {
  const [s, setS] = useState<Settings | null>(null);
  useEffect(() => { getSettings().then(setS).catch(() => setS(defaults())); }, []);
  if (!s) return <div className="empty">Loading…</div>;

  const upd = (patch: Partial<Settings>) => setS({ ...s, ...patch });

  const Toggle = ({ label, value, onChange, hint }: { label: string; value: boolean; onChange: (v: boolean) => void; hint?: string }) => (
    <div className="setting-row">
      <div>
        <div className="label">{label}</div>
        {hint && <div className="hint">{hint}</div>}
      </div>
      <div className={`toggle ${value ? "on" : ""}`} onClick={() => onChange(!value)} />
    </div>
  );

  return (
    <div>
      <div className="settings-section">
        <h3>Filtering</h3>
        <Toggle label="Block outbound (default deny)" value={s.block_outbound} onChange={(v) => upd({ block_outbound: v })} />
        <Toggle label="Block inbound (default deny)" value={s.block_inbound} onChange={(v) => upd({ block_inbound: v })} />
        <Toggle label="Allow loopback" value={s.allow_loopback} onChange={(v) => upd({ allow_loopback: v })} />
        <Toggle label="Allow IPv6 essentials" value={s.allow_ipv6} onChange={(v) => upd({ allow_ipv6: v })} />
        <Toggle label="Stealth mode" hint="Anti port-scan: silent drops" value={s.use_stealth_mode} onChange={(v) => upd({ use_stealth_mode: v })} />
        <Toggle label="Boot-time filters" hint="Enforced before the filter engine starts" value={s.install_boottime_filters} onChange={(v) => upd({ install_boottime_filters: v })} />
        <Toggle label="Security hardening" hint="Protect filters with a restrictive DACL" value={s.use_security_hardening} onChange={(v) => upd({ use_security_hardening: v })} />
      </div>

      <div className="settings-section">
        <h3>Notifications</h3>
        <Toggle label="Enable notifications" value={s.notifications_enabled} onChange={(v) => upd({ notifications_enabled: v })} />
        <Toggle label="Play sound" value={s.notifications_sound} onChange={(v) => upd({ notifications_sound: v })} />
        <div className="setting-row">
          <div className="label">Timeout (seconds)</div>
          <input type="number" value={s.notifications_timeout_sec} onChange={(e) => upd({ notifications_timeout_sec: Number(e.target.value) })} />
        </div>
      </div>

      <div className="settings-section">
        <h3>Monitoring &amp; stats</h3>
        <Toggle label="Network monitor" value={s.network_monitor_enabled} onChange={(v) => upd({ network_monitor_enabled: v })} />
        <div className="setting-row">
          <div>
            <div className="label">Sample interval (ms)</div>
            <div className="hint">How often CPU/RAM/network counters refresh</div>
          </div>
          <input type="number" value={s.stats_interval_ms} onChange={(e) => upd({ stats_interval_ms: Number(e.target.value) })} />
        </div>
        <div className="setting-row">
          <div>
            <div className="label">Chart history length</div>
            <div className="hint">Number of samples kept for live charts</div>
          </div>
          <input type="number" value={s.stats_history_len} onChange={(e) => upd({ stats_history_len: Number(e.target.value) })} />
        </div>
      </div>

      <div className="settings-section">
        <h3>Logging</h3>
        <Toggle label="Log events to file (CSV)" value={s.log_enabled} onChange={(v) => upd({ log_enabled: v })} />
        <div className="setting-row">
          <div className="label">Log file</div>
          <input type="text" className="mono" style={{ width: 320 }} value={s.log_file ?? ""} onChange={(e) => upd({ log_file: e.target.value })} />
        </div>
      </div>

      <div className="settings-section">
        <h3>Application</h3>
        <Toggle label="Start minimized" value={s.start_minimized} onChange={(v) => upd({ start_minimized: v })} />
        <Toggle label="Close to tray" value={s.close_to_tray} onChange={(v) => upd({ close_to_tray: v })} />
        <Toggle label="Confirm exit" value={s.confirm_exit} onChange={(v) => upd({ confirm_exit: v })} />
      </div>

      <button className="btn primary" onClick={() => {
        saveSettings(s).then(() => onAction("Settings saved", "ok"));
      }}>Save settings</button>
    </div>
  );
}

function defaults(): Settings {
  return {
    block_outbound: true, block_inbound: true, allow_loopback: true, allow_ipv6: true,
    use_stealth_mode: true, install_boottime_filters: true, allow_ip_forwarding: false,
    use_security_hardening: true,
    notifications_enabled: true, notifications_sound: true, notifications_timeout_sec: 60,
    notify_mode: "toast",
    log_enabled: false, log_file: null, log_size_limit_kb: 1024,
    network_monitor_enabled: true, network_show_wait_connections: true, network_resolve_hosts: true,
    stats_enabled: true, stats_interval_ms: 1000, stats_history_len: 120,
    start_minimized: false, autostart: false, close_to_tray: true,
    theme: "dark", language: "en", confirm_exit: true, update_check_enabled: true,
  };
}
