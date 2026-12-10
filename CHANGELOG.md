# Changelog

## 0.1.7 (2026-12-10, third-round audit: 10 parallel auditors)

Blocking / correctness:

- **Fixed quadratic byte-total inflation (CRITICAL)**: app "Total"
  columns added the whole cumulative per-socket level every tick; totals
  now accumulate only the per-tick delta (a browser holding 2 GiB used
  to display ~7 TiB within the hour; u64 would saturate in ~2 weeks).
- **Fixed empty app-id blobs producing blanket machine-wide filters
  (BLOCKER)**: an app whose exe could not be resolved (deleted/locked)
  silently got a condition-free allow/block at the top of the ladder.
  Both engines now refuse empty blobs; `set_app_enabled` rolls its DB
  change back and surfaces the error instead.
- **Filter rebuilds now run inside a WFP transaction**: a mid-rebuild
  failure aborts back to a clean slate instead of leaving default-deny
  live with the permits missing (machine-wide outage).
- **Fixed IPv4 event addresses being octet-reversed** in the Events log
  (host-order u32 was byteswapped before `Ipv4Addr::from`).
- **Allow events finally arrive**: the engine keyword
  (`FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS` + CLASSIFY_ALLOW) is now
  set at install and the subscription requests allow records — the
  "allowed" tab is no longer permanently empty.
- **IP ranges compile to exact `FWP_MATCH_RANGE` conditions**: the old
  single covering prefix dropped the top of ~77% of ranges (and
  over-covered below the start); IPv6 ranges no longer collapse to a
  single /128 host. v6 range syntax (`2001:db8::1-2001:db8::9`) is
  parseable at all now.
- **Exit teardown covers every path**: closing the window with
  `close_to_tray = false` used to exit without removing the WFP filters
  (default-deny left running with no app). A `RunEvent::Exit` handler
  now tears down filters for all exits; the elevated relaunch spawns
  after the single-instance slot is freed (no more "click twice").
- **`uninstall()` no longer double-closes the engine handle** (take()
  instead of read), and uninstall failures are surfaced.

Engine / conntable:

- Condition building is now two-phase (values stored first, pointers
  taken last) — the old single-slot blob holder and Vec-push pointer
  pattern could dangle memory inside `FwpmFilterAdd0`.
- v6 link-local connections keep their scope ids in the EStats row
  rebuild (byte counters no longer read 0 for fe80:: peers); EStats
  enabling is restricted to states 3..=11 (no futile syscalls for
  LISTEN/Closed); `first_seen` is converted FILETIME → unix ms.
- `refresh()` retains stats keys via a HashSet (was O(enabled x rows)
  with a key rebuild per comparison) and dt is clamped.
- The net-event watcher is idempotent, unsubscribes on the session it
  subscribed with, and implements Drop (no dangling callback context).

Core / service:

- Parser: reversed ranges are rejected, CIDR prefix lengths validated
  (/33 or /129 were silently dead rules), user weight overrides are
  clamped into the sublayer ladder (0x08..0x0F; a 0xFF override could
  outrank the loopback permit).
- Profile: saved user rules replace stale same-name copies, dedupe no
  longer collides with builtin names (shared WFP owner keys), saves are
  atomic (temp + rename), parse errors are recomputed on load.
- Settings: atomic save + clamped on load; profile writes build the
  document under the locks and write after dropping them.
- Timer expiry clears `timer_until` in the same pass (expired timers
  used to re-fire every second forever: engine churn + disk write per
  second per timer).
- CPU% uses sysinfo's windowed `cpu_usage()` directly (differencing two
  windowed values read steady processes as 0%); the sampler prunes
  exited pids; connections keep their app attribution when a pid exits
  between the two scans.
- The event log receives the RESOLVED rows (app names filled) — the
  file's app column was always empty before. CSV export/log fields are
  RFC 4180-quoted (commas in app names shifted every column), with a
  UTF-8 BOM so Excel decodes non-ASCII names; exports clone under the
  locks and format outside.

Simulator / tests:

- Simulator parity: app filters install one entry per layer (4), empty
  blobs are refused, all-layers-skipped rules return Ok(0) — Linux
  tests now pin the Windows semantics they could not see before.
- New regression tests: byte-total delta, CSV quoting, FILETIME
  conversion, buffer bounds; `rows_of` buffer test fixed to the real
  offset-8 layout.

CI / build:

- Release: `beforeBuildCommand` now runs with `cwd: ../ui` — the tag
  pipeline could not build the frontend at all (npm never found
  package.json).
- Cargo.lock is committed at 0.1.7; CI clippy/test/check run `--locked`
  and `--all-targets` (Windows-gated tests are finally type-checked);
  a windows-latest test job executes the ABI pins for real; clippy covers
  the whole workspace including the Tauri shell.
- CSP enabled for the webview; tray label derives from live install
  state; tray toggle runs engine work off the main thread; the UI no
  longer double-ticks per interval (the event handler pulls a read-only
  snapshot instead of re-invoking `tick`), and its listener cleanup
  handles the promise race (StrictMode-safe).

## 0.1.6 (2026-12-09)

- Fixed the EStats port encoding (`to_mib_port`): ports were
  whole-dword byteswapped (port 0), so per-socket TCP byte counters
  could never work; roundtrip test added.
- Fixed the table row base offset (8, not 4) and the pinned row sizes
  to the real ABI (160/192/160/176).
- Fixed the tray Quit handler that never compiled on Windows; teardown
  now actually runs before exit.
- Event timestamps use the event's FILETIME; disk rates are
  per-second; app totals are written; the per-tick `app_id.leak()` was
  replaced with owned keys; PowerShell elevation passes the path via
  env var.
- (The "CSV fields are quoted" note of 0.1.6 was inaccurate — quoting
  landed in 0.1.7.)

## 0.1.5 (2026-12-09)

- Fixed the dynamic-session bug (filters vanished on exit); sessions
  are non-dynamic, persistence owned by purge-on-start + teardown.
- Fixed the connection-table parser (OWNER_PID classes parsed with
  wrong strides → garbage PIDs/traffic); rows now use the real
  MIB_*ROW_OWNER_MODULE types with size_of-driven strides + ABI pins.
- Fixed scoped-rule blanket filters on family-mismatched layers.
- Fixed disk rates (cumulative counters now diffed per pass).
- Quit tears down filters; swallowed engine errors surface in the UI.

## 0.1.4 (2026-12-09)

- Fixed per-app filters on all four ALE layers (one key per layer).
- Fixed incremental rule updates (real deletion of old filters).
- Hermetic service tests + filter-layout pinning tests.

## 0.1.3 (2026-12-09)

- Firewall actually filters (default-deny, app permits/blocks,
  loopback permit, rule conditions with the simplewall weight ladder).
- Crash-safe engine lifecycle; real per-connection TCP byte counters;
  admin manifest + banner; tray; exports.

## 0.1.2 (2026-12-09)

- Engine telemetry: net-event feed, per-app live stats, charts.

## 0.1.1 (2026-12-09)

- Windows bindings hardened; demo data; browser dev fallback.

## 0.1.0 (2026-12-09)

Initial alpha release: domain layer, WFP binding + simulator, monitor,
Tauri shell, React UI.
