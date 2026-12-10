import { useMemo, useState } from "react";
import type { DashboardSnapshot } from "../types";
import { fmtTime } from "./Dashboard";

export function EventsPage({ snap }: { snap: DashboardSnapshot }) {
  const [filter, setFilter] = useState<"all" | "blocked" | "allowed">("all");
  const events = useMemo(() => {
    // Sort by seq (monotonic backend counter): mixed arrival vs event
    // timestamps must not shuffle rows between refreshes.
    const list = [...snap.events].sort((a, b) => b.seq - a.seq);
    if (filter === "blocked") return list.filter((e) => !e.allowed);
    if (filter === "allowed") return list.filter((e) => e.allowed);
    return list;
  }, [snap.events, filter]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
        {(["all", "blocked", "allowed"] as const).map((f) => (
          <button key={f} className={`btn small ${filter === f ? "primary" : ""}`} onClick={() => setFilter(f)}>
            {f}
          </button>
        ))}
        <span className="faint" style={{ fontSize: 11 }}>{events.length} events</span>
      </div>
      <div className="table-wrap"><div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Time</th><th>App</th><th>Direction</th><th>Remote</th><th>Proto</th>
              <th>Decision</th><th>Filter</th><th>Layer</th>
            </tr>
          </thead>
          <tbody>
            {events.map((e) => (
              <tr key={e.seq}>
                <td className="mono dim">{fmtTime(e.ts)}</td>
                <td title={e.app_id}>{e.app_name || e.app_id.split("\\").pop()}</td>
                <td className="dim">{e.inbound ? "in" : "out"}</td>
                <td className="mono">{e.remote_addr}:{e.remote_port}</td>
                <td><span className={`badge ${e.proto}`}>{e.proto.toUpperCase()}</span></td>
                <td>
                  {e.allowed
                    ? <span className="badge ok">allowed</span>
                    : <span className="badge blocked">blocked</span>}
                </td>
                <td className="mono dim">{e.filter_name}</td>
                <td className="faint" style={{ fontSize: 10 }}>{e.layer}</td>
              </tr>
            ))}
            {events.length === 0 && <tr><td colSpan={8} className="empty">No events yet</td></tr>}
          </tbody>
        </table>
      </div></div>
    </div>
  );
}
