# XWall

**Simple firewall application** for Windows — a Rust + Tauri rebuild of
[henrypp/simplewall](https://github.com/henrypp/simplewall), with a modern
web UI and live per-app resource statistics.

> **Status: v0.1.0 (alpha).** The domain layer, rule engine, monitoring
> pipeline and UI are complete and fully tested; the Windows Filtering
> Platform (WFP) binding is present and compiles but has not yet been
> exercised on a live Windows machine — treat v0.1.0 as a preview build
> (see [Roadmap](#roadmap)). Data can be inspected on the real tables via
> the simulator used in dev/CI.

## What it does

- **Default-deny firewall** (Windows Filtering Platform): every outbound
  and inbound connection is blocked unless the app is explicitly allowed
  — the same model as simplewall.
- **Live per-app resource monitor**: which apps eat CPU, RAM, and network
  bandwidth, with live charts (CPU %, memory %, download/upload rate) and
  top-consumer rankings.
- **Connections view**: live TCP/UDP socket table with rates and states.
- **Events feed**: allowed/blocked decisions from the WFP net-event
  subscription.
- **Rules engine**: simplewall-compatible rule strings
  (`IP`, `IP:port`, `a-b` ranges, CIDR, ports, `*`), layered by weight
  (system → user → blocklist).
- **Quick actions**: allow/block any app in one click, app timers.
- **Portable**: no installer required; settings and profile live next to
  the binary (or in `%LOCALAPPDATA%`).

## UI tour

| Page | What you see |
| --- | --- |
| Dashboard | 4 stat cards, CPU/memory/net charts (ECharts), top apps by CPU / memory / bandwidth |
| Apps | per-app allow/block status + CPU%, RAM, network rates/totals, socket counts, quick-block |
| Connections | live TCP/UDP table: local/remote endpoint, state, rates, PID, quick-block per row |
| Events | WFP decisions: time, app, direction, remote endpoint, allowed/blocked, filter id |
| Rules | system / user / blocklist rule groups; editor with rule-string validation |
| Settings | filtering, notifications, sampling interval, chart history, logging, autostart |

## Repository layout

```
crates/xwall-core      domain: rules parser, apps db, settings, profile, stats, history
crates/xwall-engine    WFP binding (Windows) + deterministic simulator (Linux/CI)
crates/xwall-monitor    per-app CPU/RAM/disk/network sampling + aggregation
src-tauri              Tauri shell: commands, background loop, tray
ui/                    React + Vite + ECharts frontend
.github/workflows/     CI (lint+test) and release pipeline
```

## Building

Requirements: Rust stable (MSVC target), Node 18+.

```bash
# UI
cd ui && npm install && npm run build

# App (Windows)
cd ../src-tauri && cargo build --release
```

The release binary is produced by CI (see below) — no local packaging
needed.

## CI/CD

- **`ci.yml`** — on every push/PR: `cargo fmt --check`, `clippy -D
  warnings` (Linux build), unit tests for all crates (the engine
  simulator covers the domain logic on Linux), `tsc --noEmit`, plus a
  Windows-target `cargo check` of the full workspace to keep the
  windows-sys bindings compiling.
- **`autofix.yml`** — if `cargo fmt` or eslint fixes apply, the job
  commits them back to the branch (no human action needed).
- **`release.yml`** — pushing a tag `v*` builds the standalone binary on
  `windows-latest` (NSIS installer + portable ZIP) and publishes them to
  the GitHub release. Drafts are created by tag push; publishing happens
  automatically on the release job.

## Testing

The whole domain layer is platform-independent; the engine exposes a
deterministic simulator on non-Windows platforms with the same public
API, so unit tests cover:

- rule-string parsing (IPv4/IPv6, CIDR, ranges, ports, `*`) and matching,
- weight ladder precedence,
- profile save/load/merge round-trips,
- settings persistence,
- rate computation, EMA smoothing, ring-buffer history,
- app timers expiry, top-N aggregations,
- service lifecycle (install → allow app → quick-block → uninstall),
- dashboard snapshot shape.

E2E self-test (`cargo test -p xwall --test e2e`) drives the service
lifecycle end-to-end with the simulator.

## Roadmap to v0.2

- [ ] Live-fire WFP validation on Windows (app-id blob conditions on
      all four ALE layers, real net-event subscription normalization).
- [ ] Notification center (toast queue driven by blocked events) with
      allow/block actions.
- [ ] Auto rules (publisher/path-pattern) as in simplewall.
- [ ] Security hardening of filters (DACL) and boot-time filters.
- [ ] UDP per-socket byte accounting (AFD ETW session).
- [ ] Locale (EN/ID).

## License

GPL-3.0-only — same license as simplewall. See [LICENSE](LICENSE).

## Credits

- [henrypp/simplewall](https://github.com/henrypp/simplewall) — the
  original application this project rebuilds; its architecture documents
  the WFP choreography (provider/sublayer/weight ladder, security
  hardening, connection table, EStats rates).
- [Tauri](https://tauri.app), [ECharts](https://echarts.apache.org),
  [sysinfo](https://github.com/GuillaumeGomez/sysinfo).
