import { useMemo, useState } from "react";
import type { DashboardSnapshot } from "../types";
import { quickBlock } from "../api";

export function ConnectionsPage({ snap, onAction }: { snap: DashboardSnapshot; onAction: (msg: string, kind?: "ok" | "danger") => void }) {
  const [search, setSearch] = useState("");
  const conns = useMemo(
    () => snap.connections.filter((c) =>
      `${c.app_id} ${c.remote_addr}:${c.remote_port} ${c.local_addr}`.toLowerCase().includes(search.toLowerCase()),
    ),
    [snap.connections, search],
  );

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
        <input
          type="text"
          className="searchbox"
          placeholder="Search address / app…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <span className="faint" style={{ fontSize: 11 }}>{conns.length} sockets</span>
      </div>
      <div className="table-wrap"><div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>App</th><th>Proto</th><th>Local</th><th>Remote</th><th>State</th>
              <th className="right">↓ Rate</th><th className="right">↑ Rate</th><th className="right">PID</th><th>Action</th>
            </tr>
          </thead>
          <tbody>
            {conns.map((c) => (
              <tr key={`${c.proto}-${c.local_addr}:${c.local_port}-${c.remote_addr}:${c.remote_port}-${c.pid}-${c.first_seen}`}>
                <td title={c.app_id}>{c.app_id.split("\\").pop() || c.app_id}</td>
                <td><span className={`badge ${c.proto}`}>{c.proto.toUpperCase()}</span></td>
                <td className="mono">{c.local_addr}:{c.local_port}</td>
                <td className="mono">{c.remote_addr}:{c.remote_port}</td>
                <td className="dim">{c.state}</td>
                <td className="right">{(c.rate_in / 1024).toFixed(1)} KiB/s</td>
                <td className="right">{(c.rate_out / 1024).toFixed(1)} KiB/s</td>
                <td className="right">{c.pid}</td>
                <td>
                  {c.app_id ? (
                    <button className="btn small danger" onClick={() => {
                      quickBlock(c.app_id).then(() => onAction(`Quick blocked ${c.app_id.split("\\").pop()}`, "danger"))
                        .catch((e) => onAction(`Failed: ${String(e)}`, "danger"));
                    }}>Block app</button>
                  ) : <span className="faint">—</span>}
                </td>
              </tr>
            ))}
            {conns.length === 0 && <tr><td colSpan={9} className="empty">No connections</td></tr>}
          </tbody>
        </table>
      </div></div>
    </div>
  );
}
