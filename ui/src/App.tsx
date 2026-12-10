import { useCallback, useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import type { AppStatus, DashboardSnapshot } from "./types";
import { getDashboard, getStatus, setFiltering, tick, restartElevated, demoDashboard, isBrowserFallback, setBrowserFallback } from "./api";
import { DashboardPage } from "./pages/Dashboard";
import { AppsPage } from "./pages/Apps";
import { ConnectionsPage } from "./pages/Connections";
import { EventsPage } from "./pages/Events";
import { RulesPage } from "./pages/Rules";
import { SettingsPage } from "./pages/Settings";

type Page = "dashboard" | "apps" | "connections" | "events" | "rules" | "settings";
type Toast = { id: number; msg: string; kind: "ok" | "danger" | "info" };

const NAV: { id: Page; label: string; icon: string }[] = [
  { id: "dashboard", label: "Dashboard", icon: "▦" },
  { id: "apps", label: "Apps", icon: "▤" },
  { id: "connections", label: "Connections", icon: "⇄" },
  { id: "events", label: "Events", icon: "◔" },
  { id: "rules", label: "Rules", icon: "⚖" },
  { id: "settings", label: "Settings", icon: "⚙" },
];

export default function App() {
  const [page, setPage] = useState<Page>("dashboard");
  const [snap, setSnap] = useState<DashboardSnapshot | null>(null);
  const [status, setStatus] = useState<AppStatus | null>(null);
  const [connected, setConnected] = useState(false);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const toastSeq = useRef(0);

  const pushToast = useCallback((msg: string, kind: Toast["kind"] = "info") => {
    const id = ++toastSeq.current;
    setToasts((t) => [...t, { id, msg, kind }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 3200);
  }, []);

  const onAction = pushToast;

  const refreshStatus = useCallback(() => {
    getStatus().then(setStatus).catch(() => {});
  }, []);

  // Detect Tauri availability; fall back to demo data in a plain browser.
  // Note: the set-state calls below run synchronously in the effect
  // body; they are one-shot initialisation writes (browser-mode flag +
  // first demo frame), not reactive cascades, so the lint rule is
  // relaxed here deliberately.
  // eslint-disable-next-line react-hooks/set-state-in-effect
  useEffect(() => {
    const tauri = (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    const hasTauri = !!tauri;
    setBrowserFallback(!hasTauri);
    if (!hasTauri) {
      // Browser dev mode: render demo data on a live timer.
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setSnap(demoDashboard());
      const iv = setInterval(() => setSnap(demoDashboard()), 1000);
      return () => clearInterval(iv);
    }
    getDashboard().then((s) => { setSnap(s); setConnected(true); }).catch((e) => {
      // A real backend failure must not be masked by fake "live" demo
      // data in Tauri mode.
      pushToast(`Backend unavailable: ${String(e)}`, "danger");
      setSnap(demoDashboard());
    });
    refreshStatus();
    // Listener cleanup races the pending listen() promises: unlisten is
    // still undefined when cleanup runs. Track disposal so the late
    // resolution unregisters immediately instead of leaking.
    let disposed = false;
    let unlisten: (() => void) | undefined;
    let unlistenState: (() => void) | undefined;
    let unlistenError: (() => void) | undefined;
    const keep = (u: () => void) => { if (disposed) { u(); } };
    // The background loop already ran svc.tick() before emitting this
    // event; calling tick() here would sample everything twice per
    // interval (halved CPU-delta windows, doubled process-scan cost).
    // A read-only snapshot pull is all the UI needs.
    listen("dashboard://tick", () => {
      getDashboard().then(setSnap).catch(() => {});
    }).then((u) => { keep(u); unlisten = u; });
    listen("install_state_changed", () => {
      getDashboard().then(setSnap).catch(() => {});
      refreshStatus();
    }).then((u) => { keep(u); unlistenState = u; });
    listen("xwall://error", (e) => {
      pushToast(`Engine: ${String(e.payload)}`, "danger");
    }).then((u) => { keep(u); unlistenError = u; });
    return () => {
      disposed = true;
      unlisten?.();
      unlistenState?.();
      unlistenError?.();
    };
  }, [pushToast, refreshStatus]);

  const toggleFirewall = async () => {
    const enabled = snap?.install_state === "disabled";
    try {
      await setFiltering(enabled);
      pushToast(enabled ? "Firewall enabled" : "Firewall disabled", enabled ? "ok" : "danger");
      tick().then(setSnap).catch(() => {});
      refreshStatus();
    } catch (e) {
      pushToast(`Failed: ${String(e)}`, "danger");
    }
  };

  if (!snap) return <div className="empty" style={{ height: "100vh" }}>Loading…</div>;

  const titles: Record<Page, string> = {
    dashboard: "Dashboard",
    apps: "Apps",
    connections: "Connections",
    events: "Events",
    rules: "Rules",
    settings: "Settings",
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-logo">X</div>
          <div>
            <div className="brand-name">XWall</div>
            <div className="brand-sub">Firewall &amp; Resource Monitor</div>
          </div>
        </div>
        {NAV.map((n) => (
          <div
            key={n.id}
            className={`nav-item ${page === n.id ? "active" : ""}`}
            onClick={() => setPage(n.id)}
          >
            <span className="nav-ico">{n.icon}</span>
            {n.label}
          </div>
        ))}
        <div className="sidebar-footer">
          <span className={`state-dot ${snap.install_state === "disabled" ? "off" : "on"}`} />
          {snap.install_state === "disabled" ? "Firewall off" : "Firewall on"}
          {isBrowserFallback()
            ? <span className="faint">· browser demo</span>
            : <span className="faint">· {status?.live_engine === false ? "simulated" : connected ? "live" : "connecting"}</span>}
        </div>
      </aside>

      <main className="main">
        <div className="topbar">
          <span className="topbar-title">{titles[page]}</span>
          <span className="topbar-spacer" />
          <button
            className={`btn ${snap.install_state === "disabled" ? "primary" : "danger"}`}
            onClick={toggleFirewall}
          >
            {snap.install_state === "disabled" ? "Enable firewall" : "Disable firewall"}
          </button>
        </div>
        {status && (!status.elevated || status.last_error) && (
          <div className="banner-warn">
            <span>
              {!status.elevated
                ? "XWall is not running as administrator — the firewall engine is disabled."
                : `Engine error: ${status.last_error}`}
            </span>
            {!status.elevated && (
              <button className="btn small danger" onClick={() => {
                restartElevated().catch((e) => pushToast(`Restart failed: ${String(e)}`, "danger"));
              }}>Restart as admin</button>
            )}
          </div>
        )}
        <div className="content">
          {page === "dashboard" && <DashboardPage snap={snap} />}
          {page === "apps" && <AppsPage snap={snap} onAction={onAction} />}
          {page === "connections" && <ConnectionsPage snap={snap} onAction={onAction} />}
          {page === "events" && <EventsPage snap={snap} />}
          {page === "rules" && <RulesPage onAction={onAction} />}
          {page === "settings" && <SettingsPage onAction={onAction} />}
        </div>
      </main>

      <div className="toast-stack">
        {toasts.map((t) => (
          <div key={t.id} className={`toast ${t.kind}`}>
            <span>{t.msg}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
