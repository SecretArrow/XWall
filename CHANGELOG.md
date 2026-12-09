# Changelog

## 0.1.0 (2026-12-09)

Initial alpha release.

- Domain layer: simplewall-compatible rule-string parser (IPv4/IPv6,
  CIDR, ranges, ports, `*`), weight ladder, app database, profile
  persistence, settings, ring-buffer chart history, stats math.
- Firewall engine: WFP binding (provider/sublayer/filters via
  windows-sys) on Windows, deterministic simulator elsewhere; install /
  uninstall lifecycle, per-app and per-rule filters with tracked GUIDs.
- Monitor: per-app CPU / memory / network sampling and aggregation,
  top-consumer rankings.
- Tauri shell: commands for dashboard, filtering, app allow/block,
  quick-block, rules CRUD, settings; background tick loop emits
  `dashboard://tick`.
- UI: React + ECharts dashboard (CPU/mem/net live charts, top-apps by
  CPU / RAM / bandwidth), Apps / Connections / Events / Rules / Settings
  pages, toasts, quick-block everywhere.
- CI/CD: GitHub Actions CI (fmt, clippy, tests on Linux with the
  simulator, Windows-target check, UI typecheck+build, windows-latest
  Tauri build), autofix workflow, tag-driven release workflow with NSIS
  installer + portable ZIP.
