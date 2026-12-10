# XWall

**Simple firewall application** for Windows — a Rust + Tauri rebuild of
[henrypp/simplewall](https://github.com/henrypp/simplewall), with a modern
web UI and live per-app resource statistics.

> **Status: v0.1.7.** The Windows path is now fully wired end-to-end:
> the app ships with a `requireAdministrator` manifest, so the WFP engine
> can install real default-deny + permit filters, per-app blocks, rule
> conditions, and the live net-event feed. Monitoring reads real
> per-process CPU/RAM and real per-connection TCP byte counters
> (GetPerTcpConnectionEStats; UDP byte accounting lands in v0.2).
> Non-Windows builds run the deterministic simulator (dev/CI only).
> The full version history lives in `CHANGELOG.md`.

## What's new in v0.1.7 (third-round audit: 10 parallel auditors)

- **Byte totals fixed (critical)**: app "Total" columns accumulated the
  whole cumulative level every tick — now only the per-tick delta.
- **No more blanket filters**: apps with an unresolvable exe are skipped
  with an error instead of silently installing an all-process
  allow/block.
- **Atomic filter rebuilds** (WFP transaction) and **exit teardown on
  every path** (window close with `close_to_tray = false` no longer
  leaves default-deny running).
- **Events**: allow records enabled (keyword + subscription flags),
  IPv4 addresses no longer octet-reversed, app names in the file log.
- **IP ranges → exact `FWP_MATCH_RANGE`** (the old covering prefix
  missed the top of most ranges; v6 ranges now parse at all).
- **CSV**: RFC 4180 quoting + UTF-8 BOM (Excel-safe non-ASCII names).
- **Windows test job in CI**, `--locked --all-targets` everywhere,
  frontend `beforeBuildCommand` fixed to `../ui` (the release pipeline
  could not build the UI at all), CPU% from sysinfo's windowed value,
  timer expiry no longer re-fires every second, simulator pins the
  Windows 4-filter semantics.

## What's new in v0.1.6 (second-round audit fixes)

- **Fixed the port encoding handed to the EStats API** (`to_mib_port`): ports were whole-dword byteswapped (port 0), so per-socket TCP byte counters could never work; roundtrip test added.
- **Fixed the table row base offset**: rows start at offset 8 (4-byte header + alignment padding), not 4 — every parsed row was shifted by 4 bytes (garbage states/addresses).
- **Fixed the pinned row sizes** to the real ABI (160/192/160/176) — the previous pins would fail a Windows test build outright.
- **Fixed the tray Quit handler that never compiled on Windows** (`Arc` has no `lock()`): teardown now actually runs before exit.
- Event timestamps now use the event's FILETIME (real classification time), not arrival time; disk rates are per-second; app totals (`bytes_in_total/out`) are finally written; CSV/log fields are quoted; the per-tick `app_id.leak()` was replaced with owned keys; PowerShell elevation passes the path via env var instead of an injectable string.

## What's new in v0.1.5 (independent-audit fixes)

- **Fixed the session-flag bug**: the engine opened a DYNAMIC WFP session, so every filter would be silently deleted when the app exited or crashed — the opposite of crash-safe. Sessions are now non-dynamic; persistence is owned by our purge-on-start + explicit teardown on quit.
- **Fixed the connection-table parser**: it requested OWNER_PID table classes but parsed rows with wrong hand-counted strides (garbage PIDs, zeroed traffic). Rows are now read through the real MIB_*ROW_OWNER_MODULE types with size_of-driven strides, plus an ABI-size pinning test.
- **Fixed scoped-rule blanket filters**: a rule with only v6 parts scoped to an app no longer installs an app-only (blanket) filter on v4 layers; family-mismatched layers are skipped, in both the Windows engine and the simulator (parity test updates included).
- **Fixed disk rates**: sysinfo disk counters are cumulative — now diffed per pass instead of dividing the lifetime total by the interval.
- Quit now tears down filters before exit; swallowed engine errors now surface in the UI status; missing @2x icon entry removed.

## What's new in v0.1.4

- **Fixed per-app filters on all four ALE layers**: the previous build
  reused one filter key across layers, so only the first layer installed
  and allow/block errored — every filter now gets its own key per layer,
  tracked the moment it is added.
- **Fixed incremental rule updates**: editing/deleting a rule now really
  deletes its old filters (the previous build tracked placeholder keys,
  so stale rule filters survived until the next full re-apply).
- Partial-failure safety: a mid-way filter-add failure leaves a
  consistent, removable state.
- Hermetic service tests (temp profile dirs) plus layout-pinning tests
  that assert the exact filter set after full rebuilds, rule edits and
  deletes.

## What's new in v0.1.3

- **Firewall actually filters**: default-deny on inbound/outbound layers,
  app-id-blob-scoped permits/blocks, loopback permit, and rule strings
  compiled into real WFP conditions (address/mask, port range, protocol)
  with the simplewall weight ladder.
- **Crash-safe engine lifecycle**: unique filter keys per layer, stale
  filters from a previous run are purged on install, uninstall enumerates
  the whole sublayer so nothing leaks, persistent installs are re-detected
  on startup.
- **Real stats**: per-process CPU% from a persistent sampler (no more
  always-zero CPU), per-app RAM, and per-socket download/upload rates from
  TCP EStats counters. The Apps list auto-populates from running
  processes.
- **Admin enforcement**: embedded manifest requests elevation; the UI
  shows a banner + "Restart as admin" fallback and a full engine status
  panel.
- **Tray**: menu (show / toggle firewall / start with Windows / quit),
  close-to-tray, start minimized, autostart via the HKCU Run key.
- **Export**: connections/events/apps as CSV or JSON into your Downloads
  folder.
- Rule edits, deletes and setting changes re-apply to the engine
  immediately; profile persistence keeps only user decisions.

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

- **`ci.yml`** — on every push/PR: `cargo fmt --check`, workspace-wide
  `clippy -D warnings` and unit tests on Linux (the engine simulator
  covers the domain logic), `tsc --noEmit` + vite build, a cross-target
  `cargo check --all-targets` against `x86_64-pc-windows-msvc` (keeps
  the windows-sys bindings AND their `#[cfg(test)]` code type-checked),
  and a windows-latest test job that executes the ABI pins for real.
  All cargo steps run `--locked`.
- **`autofix.yml`** — on CI failure it runs `cargo fmt` and commits any
  changes back to the branch (Rust formatting only; the eslint script
  in `ui/package.json` is currently a placeholder without plugins).
- **`release.yml`** — pushing a tag `v*` builds the standalone binary on
  `windows-latest` (NSIS installer + portable ZIP) and publishes them
  immediately to the GitHub release (`releaseDraft: false`).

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

E2E self-test (`cargo test -p xwall-app --test e2e`) drives the service
lifecycle end-to-end with the simulator.

## Roadmap to v0.2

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
