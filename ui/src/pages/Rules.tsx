import { useEffect, useMemo, useState } from "react";
import type { Rule } from "../types";
import { deleteRule, getRules, upsertRule } from "../api";

export function RulesPage({ onAction }: { onAction: (msg: string, kind?: "ok" | "danger") => void }) {
  const [rules, setRules] = useState<Rule[]>([]);
  const [editing, setEditing] = useState<Rule | null>(null);

  const reload = () => getRules().then(setRules).catch(() => setRules([]));
  useEffect(() => { reload(); }, []);

  const grouped = useMemo(() => ({
    system: rules.filter((r) => r.kind === "system"),
    user: rules.filter((r) => r.kind === "user"),
    blocklist: rules.filter((r) => r.kind === "blocklist"),
  }), [rules]);

  const renderGroup = (title: string, list: Rule[]) => (
    <div className="settings-section">
      <h3>{title} ({list.length})</h3>
      <div className="table-scroll">
        <table>
          <thead>
            <tr><th>Name</th><th>Rule</th><th>Direction</th><th>Proto</th><th>Action</th><th>State</th><th>Actions</th></tr>
          </thead>
          <tbody>
            {list.map((r) => (
              <tr key={r.name}>
                <td>{r.name}{r.parse_error && <div className="faint" style={{ color: "#fbbf24", fontSize: 10 }}>⚠ {r.parse_error}</div>}</td>
                <td className="mono">{r.rule_remote || r.rule_local || "-"}</td>
                <td className="dim">{r.direction}</td>
                <td className="dim">{r.protocol === 0 ? "any" : r.protocol === 6 ? "TCP" : r.protocol === 17 ? "UDP" : r.protocol}</td>
                <td>{r.action === "block" ? <span className="badge blocked">block</span> : <span className="badge ok">allow</span>}</td>
                <td>{r.enabled ? <span className="badge ok">on</span> : <span className="badge dim">off</span>}</td>
                <td>
                  <div style={{ display: "flex", gap: 6 }}>
                    <button className="btn small" onClick={() => {
                      upsertRule({ ...r, enabled: !r.enabled }).then(() => {
                        onAction(`${r.enabled ? "Disabled" : "Enabled"} rule ${r.name}`);
                        reload();
                      }).catch((e) => onAction(`Failed: ${String(e)}`, "danger"));
                    }}>{r.enabled ? "Disable" : "Enable"}</button>
                    {!r.readonly && (
                      <>
                        <button className="btn small" onClick={() => setEditing({ ...r })}>Edit</button>
                        <button className="btn small danger" onClick={() => {
                          deleteRule(r.name).then(() => { onAction(`Deleted rule ${r.name}`); reload(); })
                          .catch((e) => onAction(`Failed: ${String(e)}`, "danger"));
                        }}>Delete</button>
                      </>
                    )}
                  </div>
                </td>
              </tr>
            ))}
            {list.length === 0 && <tr><td colSpan={7} className="empty">No rules</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 12 }}>
        <span className="dim">Firewall rules layered by weight: system → user → blocklist</span>
        <button className="btn primary" onClick={() => setEditing(newRule())}>+ New rule</button>
      </div>
      {editing && (
        <div className="settings-section">
          <h3>{editing.readonly ? "View" : "Edit"} rule</h3>
          <div style={{ display: "grid", gap: 10, gridTemplateColumns: "1fr 1fr" }}>
            <div className="setting-row"><span className="label">Name</span>
              <input type="text" value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} />
            </div>
            <div className="setting-row"><span className="label">Direction</span>
              <select value={editing.direction} onChange={(e) => setEditing({ ...editing, direction: e.target.value as Rule["direction"] })}>
                <option value="any">any</option><option value="outbound">outbound</option><option value="inbound">inbound</option>
              </select>
            </div>
            <div className="setting-row"><span className="label">Remote rule</span>
              <input type="text" className="mono" placeholder="93.184.216.0/24;443;10.0.0.1-10.0.0.5"
                value={editing.rule_remote} onChange={(e) => setEditing({ ...editing, rule_remote: e.target.value })} />
            </div>
            <div className="setting-row"><span className="label">Protocol</span>
              <select value={editing.protocol} onChange={(e) => setEditing({ ...editing, protocol: Number(e.target.value) })}>
                <option value={0}>any</option><option value={6}>TCP</option><option value={17}>UDP</option>
              </select>
            </div>
            <div className="setting-row"><span className="label">Action</span>
              <select value={editing.action} onChange={(e) => setEditing({ ...editing, action: e.target.value as Rule["action"] })}>
                <option value="allow">allow</option><option value="block">block</option>
              </select>
            </div>
            <div className="setting-row"><span className="label">Enabled</span>
              <div className={`toggle ${editing.enabled ? "on" : ""}`} onClick={() => setEditing({ ...editing, enabled: !editing.enabled })} />
            </div>
          </div>
          <div style={{ display: "flex", gap: 8, marginTop: 12 }}>
            <button className="btn primary" onClick={() => {
              if (!editing.name.trim()) { onAction("Rule name is required", "danger"); return; }
              upsertRule(editing).then(() => { onAction(`Saved rule ${editing.name}`); setEditing(null); reload(); })
                .catch((e) => onAction(`Failed: ${String(e)}`, "danger"));
            }}>Save</button>
            <button className="btn" onClick={() => setEditing(null)}>Cancel</button>
          </div>
        </div>
      )}
      {renderGroup("System rules", grouped.system)}
      {renderGroup("User rules", grouped.user)}
      {renderGroup("Blocklist rules", grouped.blocklist)}
    </div>
  );
}

function newRule(): Rule {
  return {
    name: "",
    rule_remote: "",
    rule_local: "",
    direction: "any",
    address_family: "any",
    protocol: 0,
    action: "allow",
    weight: null,
    apps: [],
    enabled: true,
    kind: "user",
    parse_error: null,
    readonly: false,
  };
}
