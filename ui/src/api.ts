import { invoke } from "@tauri-apps/api/core";
import type { AppStatus, DashboardSnapshot, Rule, Settings } from "./types";

export async function getDashboard(): Promise<DashboardSnapshot> {
  return invoke("get_dashboard");
}

export async function getStatus(): Promise<AppStatus> {
  return invoke("get_status");
}

export async function tick(): Promise<DashboardSnapshot> {
  return invoke("tick");
}

export async function setFiltering(enabled: boolean): Promise<string> {
  return invoke("set_filtering", { enabled });
}

export async function setAppEnabled(appId: string, enabled: boolean): Promise<void> {
  return invoke("set_app_enabled", { appId, enabled });
}

export async function quickBlock(appId: string): Promise<void> {
  return invoke("quick_block", { appId });
}

export async function getSettings(): Promise<Settings> {
  return invoke("get_settings");
}

export async function saveSettings(settings: Settings): Promise<void> {
  return invoke("save_settings", { settings });
}

export async function getRules(): Promise<Rule[]> {
  return invoke("get_rules");
}

export async function upsertRule(rule: Rule): Promise<void> {
  return invoke("upsert_rule", { rule });
}

export async function deleteRule(name: string): Promise<void> {
  return invoke("delete_rule", { name });
}

export async function setAutostart(enabled: boolean): Promise<void> {
  return invoke("set_autostart", { enabled });
}

export async function exportData(kind: string, format: string): Promise<string> {
  return invoke("export_data", { kind, format });
}

export async function restartElevated(): Promise<void> {
  return invoke("restart_elevated");
}

/// Fallback bridge when running in a plain browser (no Tauri backend):
/// serves deterministic demo data so the UI is fully usable in dev.
const demoSnapshot = (): DashboardSnapshot => ({
  install_state: "enabled",
  apps: [
    { id: "c:\\tools\\browser.exe", name: "browser.exe", kind: "regular", enabled: true, silent: false, undeletable: false, timer_until: null, cpu_percent: 12.4, memory_bytes: 524 * 1024 * 1024, net_rate_in: 84000, net_rate_out: 12000, net_bytes_in: 9 * 1e9, net_bytes_out: 1.2 * 1e9, connections: 24, disk_read_rate: 0, disk_write_rate: 0, comment: "" },
    { id: "c:\\tools\\sync.exe", name: "sync.exe", kind: "regular", enabled: true, silent: false, undeletable: false, timer_until: null, cpu_percent: 3.1, memory_bytes: 128 * 1024 * 1024, net_rate_in: 210000, net_rate_out: 95000, net_bytes_in: 12 * 1e9, net_bytes_out: 8 * 1e9, connections: 8, disk_read_rate: 0, disk_write_rate: 0, comment: "" },
    { id: "c:\\tools\\update.exe", name: "update.exe", kind: "regular", enabled: false, silent: true, undeletable: false, timer_until: null, cpu_percent: 0.4, memory_bytes: 32 * 1024 * 1024, net_rate_in: 0, net_rate_out: 0, net_bytes_in: 4 * 1e7, net_bytes_out: 2 * 1e6, connections: 0, disk_read_rate: 0, disk_write_rate: 0, comment: "" },
  ],
  connections: [
    { local_addr: "192.168.1.10", local_port: 51234, remote_addr: "104.18.32.7", remote_port: 443, proto: "tcp", state: "established", pid: 101, app_id: "c:\\tools\\browser.exe", bytes_in: 9e6, bytes_out: 1e6, rate_in: 84000, rate_out: 12000, first_seen: 0 },
    { local_addr: "192.168.1.10", local_port: 51236, remote_addr: "8.8.8.8", remote_port: 53, proto: "udp", state: "bound", pid: 102, app_id: "c:\\tools\\sync.exe", bytes_in: 2000, bytes_out: 900, rate_in: 400, rate_out: 200, first_seen: 0 },
  ],
  events: [
    { seq: 1, ts: Date.now() - 4000, app_id: "c:\\tools\\update.exe", app_name: "update.exe", local_addr: "192.168.1.10", local_port: 49999, remote_addr: "13.107.4.50", remote_port: 443, proto: "tcp", allowed: false, filter_name: "#102", layer: "ALE_AUTH_CONNECT_V4", inbound: false },
    { seq: 2, ts: Date.now() - 9000, app_id: "c:\\tools\\sync.exe", app_name: "sync.exe", local_addr: "192.168.1.10", local_port: 51230, remote_addr: "162.125.6.1", remote_port: 443, proto: "tcp", allowed: true, filter_name: "#55", layer: "ALE_AUTH_CONNECT_V4", inbound: false },
  ],
  charts: genDemoCharts(),
  sys: { ts_ms: Date.now(), cpu_percent: 22.6, mem_used: 9.7 * 1e9, mem_total: 16 * 1e9, bytes_in_rate: 294000, bytes_out_rate: 107200 },
});

function genDemoCharts(): { cpu: [number, number][]; mem: [number, number][]; net_in: [number, number][]; net_out: [number, number][] } {
  const cpu: [number, number][] = [];
  const mem: [number, number][] = [];
  const net_in: [number, number][] = [];
  const net_out: [number, number][] = [];
  const t0 = Date.now() - 120 * 1000;
  for (let i = 0; i < 120; i++) {
    const t = t0 + i * 1000;
    cpu.push([t, 18 + 14 * Math.sin(i / 7) + 6 * Math.sin(i / 2.3)]);
    mem.push([t, 55 + 4 * Math.sin(i / 11)]);
    net_in.push([t, 120000 + 90000 * Math.max(0, Math.sin(i / 9))]);
    net_out.push([t, 18000 + 9000 * Math.max(0, Math.sin(i / 9 + 2))]);
  }
  return { cpu, mem, net_in, net_out };
}

let browserFallback = false;
export function setBrowserFallback(on: boolean) {
  browserFallback = on;
}

export const api = new Proxy({} as Record<string, (...args: unknown[]) => Promise<unknown>>, {
  get(_t, prop) {
    if (prop === "demo") return () => Promise.resolve(demoSnapshot());
    return undefined;
  },
});

export function isBrowserFallback(): boolean {
  return browserFallback;
}

export function demoDashboard(): DashboardSnapshot {
  return demoSnapshot();
}
