import { useMemo } from "react";
import type { DashboardSnapshot } from "../types";
import { LiveLineChart, TopBarChart } from "../charts";

const fmtBytes = (b: number): string => {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let n = b;
  let u = 0;
  while (n >= 1024 && u < units.length - 1) { n /= 1024; u++; }
  return `${n.toFixed(1)} ${units[u]}`;
};
const fmtRate = (b: number): string => `${fmtBytes(b)}/s`;

export function fmtTime(ts: number): string {
  const d = new Date(ts);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function DashboardPage({ snap }: { snap: DashboardSnapshot }) {
  const topCpu = useMemo(
    () => [...snap.apps].sort((a, b) => b.cpu_percent - a.cpu_percent).slice(0, 8)
      .map((a) => ({ name: a.name, value: a.cpu_percent })),
    [snap.apps],
  );
  const topMem = useMemo(
    () => [...snap.apps].sort((a, b) => b.memory_bytes - a.memory_bytes).slice(0, 8)
      .map((a) => ({ name: a.name, value: a.memory_bytes })),
    [snap.apps],
  );
  const topNet = useMemo(
    () => [...snap.apps].sort((a, b) => (b.net_rate_in + b.net_rate_out) - (a.net_rate_in + a.net_rate_out)).slice(0, 8)
      .map((a) => ({ name: a.name, value: a.net_rate_in + a.net_rate_out })),
    [snap.apps],
  );

  const lastNetIn = snap.charts.net_in.at(-1)?.[1] ?? 0;
  const lastNetOut = snap.charts.net_out.at(-1)?.[1] ?? 0;
  const lastCpu = snap.charts.cpu.at(-1)?.[1] ?? 0;
  const lastMem = snap.charts.mem.at(-1)?.[1] ?? 0;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <div className="grid cols-4">
        <div className="stat-card">
          <div className="stat-label">Firewall</div>
          <div className="stat-value" style={{ color: snap.install_state === "disabled" ? "#f87171" : "#34d399" }}>
            {snap.install_state === "disabled" ? "OFF" : "ON"}
          </div>
          <div className="stat-sub">{snap.install_state}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">CPU</div>
          <div className="stat-value">{lastCpu.toFixed(1)}%</div>
          <div className="stat-sub">live</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Memory</div>
          <div className="stat-value">{lastMem.toFixed(1)}%</div>
          <div className="stat-sub">{fmtBytes(snap.sys.mem_used)} / {fmtBytes(snap.sys.mem_total)}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Network</div>
          <div className="stat-value" style={{ fontSize: 18 }}>↓ {fmtRate(lastNetIn)}</div>
          <div className="stat-sub">↑ {fmtRate(lastNetOut)}</div>
        </div>
      </div>

      <div className="grid cols-2">
        <LiveLineChart
          title="CPU (%)"
          unit="%"
          max={100}
          height={180}
          series={[{ name: "CPU", data: snap.charts.cpu, color: "#22d3ee", area: true }]}
        />
        <LiveLineChart
          title="Memory (%)"
          unit="%"
          max={100}
          height={180}
          series={[{ name: "MEM", data: snap.charts.mem, color: "#818cf8", area: true }]}
        />
      </div>

      <div className="grid cols-2">
        <LiveLineChart
          title="Download rate"
          height={180}
          series={[{ name: "Down", data: snap.charts.net_in, color: "#34d399", area: true }]}
        />
        <LiveLineChart
          title="Upload rate"
          height={180}
          series={[{ name: "Up", data: snap.charts.net_out, color: "#fbbf24", area: true }]}
        />
      </div>

      <div className="grid cols-3">
        <TopBarChart title="Top apps by CPU" data={topCpu} height={240} color="#22d3ee" formatter={(v) => `${v.toFixed(1)}%`} />
        <TopBarChart title="Top apps by memory" data={topMem} height={240} color="#818cf8" formatter={fmtBytes} />
        <TopBarChart title="Top apps by bandwidth" data={topNet} height={240} color="#34d399" formatter={fmtRate} />
      </div>
    </div>
  );
}

export const fmt = { fmtBytes, fmtRate };
