export interface AppRow {
  id: string;
  name: string;
  kind: string;
  enabled: boolean;
  silent: boolean;
  undeletable: boolean;
  timer_until: number | null;
  cpu_percent: number;
  memory_bytes: number;
  net_rate_in: number;
  net_rate_out: number;
  net_bytes_in: number;
  net_bytes_out: number;
  connections: number;
  disk_read_rate: number;
  disk_write_rate: number;
  comment: string;
}

export interface ConnectionInfo {
  local_addr: string;
  local_port: number;
  remote_addr: string;
  remote_port: number;
  proto: "tcp" | "udp";
  state: string;
  pid: number;
  app_id: string;
  bytes_in: number;
  bytes_out: number;
  rate_in: number;
  rate_out: number;
  first_seen: number;
}

export interface EventLogEntry {
  seq: number;
  ts: number;
  app_id: string;
  app_name: string;
  local_addr: string;
  local_port: number;
  remote_addr: string;
  remote_port: number;
  proto: "tcp" | "udp";
  allowed: boolean;
  filter_name: string;
  layer: string;
  inbound: boolean;
}

export interface SysSnapshot {
  ts_ms: number;
  cpu_percent: number;
  mem_used: number;
  mem_total: number;
  bytes_in_rate: number;
  bytes_out_rate: number;
}

export interface ChartSeries {
  cpu: [number, number][];
  mem: [number, number][];
  net_in: [number, number][];
  net_out: [number, number][];
}

export interface DashboardSnapshot {
  install_state: string;
  apps: AppRow[];
  connections: ConnectionInfo[];
  events: EventLogEntry[];
  charts: ChartSeries;
  sys: SysSnapshot;
}

export interface Rule {
  name: string;
  rule_remote: string;
  rule_local: string;
  direction: "outbound" | "inbound" | "any";
  address_family: "v4" | "v6" | "any";
  protocol: number;
  action: "allow" | "block";
  weight: number | null;
  apps: string[];
  enabled: boolean;
  kind: "system" | "user" | "blocklist";
  parse_error: string | null;
  readonly: boolean;
}

export interface Settings {
  block_outbound: boolean;
  block_inbound: boolean;
  allow_loopback: boolean;
  allow_ipv6: boolean;
  use_stealth_mode: boolean;
  install_boottime_filters: boolean;
  allow_ip_forwarding: boolean;
  use_security_hardening: boolean;
  notifications_enabled: boolean;
  notifications_sound: boolean;
  notifications_timeout_sec: number;
  notify_mode: "toast" | "quiet";
  log_enabled: boolean;
  log_file: string | null;
  log_size_limit_kb: number;
  network_monitor_enabled: boolean;
  network_show_wait_connections: boolean;
  network_resolve_hosts: boolean;
  stats_enabled: boolean;
  stats_interval_ms: number;
  stats_history_len: number;
  start_minimized: boolean;
  autostart: boolean;
  close_to_tray: boolean;
  firewall_on_start: boolean;
  theme: string;
  language: string;
  confirm_exit: boolean;
  update_check_enabled: boolean;
}

export interface AppStatus {
  install_state: string;
  filter_count: number;
  elevated: boolean;
  live_engine: boolean;
  profile_path: string;
  settings_path: string;
  last_error: string;
}
