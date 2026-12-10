import { useMemo, useState } from "react";
import type { DashboardSnapshot } from "../types";
import { fmt } from "./Dashboard";
import { quickBlock, setAppEnabled } from "../api";

export function AppsPage({ snap, onAction }: { snap: DashboardSnapshot; onAction: (msg: string, kind?: "ok" | "danger") => void }) {
  const [search, setSearch] = useState("");
  const [sortKey, setSortKey] = useState<"cpu" | "mem" | "net" | "name">("cpu");

  const apps = useMemo(() => {
    let list = snap.apps.filter((a) =>
      a.name.toLowerCase().includes(search.toLowerCase()),
    );
    list = [...list].sort((a, b) => {
      switch (sortKey) {
        case "cpu": return b.cpu_percent - a.cpu_percent;
        case "mem": return b.memory_bytes - a.memory_bytes;
        case "net": return (b.net_rate_in + b.net_rate_out) - (a.net_rate_in + a.net_rate_out);
        default: return a.name.localeCompare(b.name);
      }
    });
    return list;
  }, [snap.apps, search, sortKey]);

  const toggle = async (id: string, enabled: boolean, name: string) => {
    try {
      await setAppEnabled(id, enabled);
      onAction(`${enabled ? "Allowed" : "Blocked"} ${name}`, enabled ? "ok" : "danger");
    } catch (e) {
      onAction(`Failed: ${String(e)}`, "danger");
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
        <input
          type="text"
          className="searchbox"
          placeholder="Search apps…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select value={sortKey} onChange={(e) => setSortKey(e.target.value as typeof sortKey)}>
          <option value="cpu">Sort: CPU</option>
          <option value="mem">Sort: memory</option>
          <option value="net">Sort: bandwidth</option>
          <option value="name">Sort: name</option>
        </select>
      </div>
      <div className="table-wrap"><div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Name</th><th>Status</th><th className="right">CPU</th><th className="right">Memory</th>
              <th className="right">↓ Rate</th><th className="right">↑ Rate</th><th className="right">↓ Total</th>
              <th className="right">↑ Total</th><th className="right">Sockets</th><th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {apps.map((a) => (
              <tr key={a.id}>
                <td>
                  <div>{a.name}</div>
                  <div className="faint" style={{ fontSize: 10 }}>{a.id}</div>
                </td>
                <td>
                  {a.enabled
                    ? <span className="badge ok">allowed</span>
                    : <span className="badge blocked">blocked</span>}
                </td>
                <td className="right">{a.cpu_percent.toFixed(1)}%</td>
                <td className="right">{fmt.fmtBytes(a.memory_bytes)}</td>
                <td className="right">{fmt.fmtRate(a.net_rate_in)}</td>
                <td className="right">{fmt.fmtRate(a.net_rate_out)}</td>
                <td className="right">{fmt.fmtBytes(a.net_bytes_in)}</td>
                <td className="right">{fmt.fmtBytes(a.net_bytes_out)}</td>
                <td className="right">{a.connections}</td>
                <td>
                  <div style={{ display: "flex", gap: 6 }}>
                    {a.enabled ? (
                      <button className="btn small danger" onClick={() => toggle(a.id, false, a.name)}>Block</button>
                    ) : (
                      <button className="btn small" onClick={() => toggle(a.id, true, a.name)}>Allow</button>
                    )}
                    <button className="btn small danger" onClick={() => {
                      quickBlock(a.id).then(() => onAction(`Quick blocked ${a.name}`, "danger"))
                      .catch((e) => onAction(`Failed: ${String(e)}`, "danger"));
                    }}>⚡</button>
                  </div>
                </td>
              </tr>
            ))}
            {apps.length === 0 && <tr><td colSpan={10} className="empty">No apps</td></tr>}
          </tbody>
        </table>
      </div></div>
    </div>
  );
}
