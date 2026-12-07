# Changelog

All notable changes to Wiretok are documented in this file.

## [0.3.0] - 2026-12-07

### Added
- **Optional Desktop App & Tray (`src-rust/src-tauri`):** Lightweight Windows Tauri v2 desktop wrapper (`Wiretok.exe`, `4.64 MB`) with single-instance focus, system tray controls (`Open Dashboard`, `Toggle Floating HUD`, `Pause / Resume Sync`, `Sync Now`, `Quit`), Windows Job Object server lifecycle management, and a transparent always-on-top Floating HUD (`pill`, `strip`, and `card` modes).
- **Parallel Cold Scanner (`src-rust/wiretok-scan`):** Optional multi-threaded Rust JSONL pre-scanner (`wiretok-scan.exe`, `0.32 MB`) with automatic fallback to pure Node.js when not compiled.
- **Five New Passive Harness Collectors (`src/collectors/extra-harnesses.mjs`):** Read-only incremental collectors for Cherry Studio, Cursor, GitHub Copilot CLI, SillyTavern, and Hermes Agent, with zero credential reads and configurable folder paths.
- **Passive Tier & Quota Signal Extraction (`src/collectors/passive-intel.mjs`):** Reads non-secret local configuration and stream rate-limit fields (plan type, service tier, 5h/7d remaining quota windows, configured compaction limits) without touching OAuth credentials or API keys.
- **3-Segment Context Breakdown & Compaction ETA:** Tracks instructions/system tokens, conversation tokens, and free headroom separately, detects `CHECKPOINT` compactions (`compaction_count`, `last_compaction_summary_tokens`), and estimates remaining turns until compaction (`turns_until_compaction_eta`).
- **Cross-Harness Auto-Compact Budgets & Native Config Sync:** Added per-harness/wildcard `compact_targets` budgets, live dry-run tester (`POST /api/settings/compact-preview`), native config snippet generation + backup-safe apply (`GET /api/settings/compact-snippets`, `POST /api/settings/compact-apply` for Codex, Claude Code, and OpenCode), and opt-in official Antigravity `PreInvocation`/`PostInvocation` plugin hook policy (`off` by default, `notify`, `gate`, `auto_inject`, with subagent skip and cooldown dedup).
- **Side-by-Side Account Comparison (`/api/accounts/compare`):** Compares accounts and router slots across API list value, actual paid cost, list value multiplier, 5h rolling burn rate, and remaining quota windows.
- **One-Click Forensics Presets:** Added `cutoff`, `token_accounting`, `thinking_signature`, and `full_suite` active probe presets in `POST /api/forensics/probe`.
- **Database Maintenance & Control APIs:** Added `pause`, `resume`, `dedup [--dry-run]`, `backup`, and `purge --probes` CLI commands alongside Settings controls for per-source toggles, auto-backed-up maintenance, WAL checkpoint + `VACUUM`, and sanitized JSON/CSV export.
- **Dark & Light Themes + `zh-CN` Localization:** Modular ES module UI (`ui/modules/*`) with `Dark`, `Light`, and `System` theme switching, collapsible sidebar, `Ctrl+K` command palette, real-time `/api/stream` SSE updates, and full `en`, `tr`, and `zh-CN` UI translations.

### Changed
- **Antigravity Context Window Default:** Set default effective context window for `antigravity*` harnesses to `524288` (`512K`) with empirical calibration from observed `CHECKPOINT` peaks and user overrides.
- **Antigravity Model Precedence:** Prioritized `PLANNER_RESPONSE.model` directly from transcript logs ahead of hook/settings fallbacks.
- **Smart Windows Launchers:** Updated `Wiretok Baslat.cmd` to launch `Wiretok.exe` when present (falling back cleanly to Node.js `bin/launch.mjs` + `agy-node.cmd`) and hardened `Wiretok Durdur.cmd` to stop desktop and standalone server processes without self-terminating.
- **Plugin & Skill Metadata:** Bumped `plugins/wiretok/plugin.json`, `plugins/wiretok/sidecars/panel/sidecar.json`, and `plugins/wiretok/skills/wiretok/SKILL.md` to `0.3.0`.

### Fixed
- **OmniRoute Double Ingestion & Probe Noise:** Correlated `call_logs` and `usage_history` rows to eliminate duplicate OmniRoute entries and tagged `connection-test` / 0-token health checks with `is_probe = 1` (hidden from default KPIs).
- **OpenCode Forked/Cloned Session Duplicates:** Added deterministic `dedup_sig` deduplication across cloned and forked OpenCode sessions while preserving unique turns.
- **Codex `tok/s` Duration Spike:** Anchored Codex turn duration to real turn start (`user_message`, `task_started`, or `agent_reasoning` start) instead of the `7-9ms` `agent_message -> token_count` gap, and clamped outlier `tok/s` readings across collectors.

## [0.2.1] - 2026-11-21

### Added
- **Initial Public Release:** Local-first dashboard (`127.0.0.1:19840`) and CLI (`bin/wiretok.mjs`) built on Node 22+ `node:sqlite` with zero npm runtime dependencies.
- **Dual-Layer Cost Accounting:** Separates `API List Value` from `Actual Paid` (`subscription fees + metered API spend`) and computes `List Value Multiplier`, keeping subscription comparisons distinct from profit claims.
- **371-Day Activity Heatmap & Floating Mini-HUD:** Interactive `15W | 6M | 1Y` heatmap (`Tokens`, `Cost`, `Requests`, `Cache %`) plus `/?view=hud` Picture-in-Picture capsule.
- **Antigravity 2.0 Plugin & LAN QR Mode:** Native sidecar panel, lifecycle capture hooks, and opt-in 6-digit PIN-protected read-only mobile LAN access.
- **Multi-Protocol SSE Forensics & `:19841` Tee Proxy:** Local pass-through proxy and wire-level inspection for `/v1/responses`, `/v1/messages`, `/v1/chat/completions`, and Gemini streams.
- **Docs & Preview Assets:** Added `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, OpenGraph banner, dashboard/HUD previews, and 9-second walkthrough demo GIF/MP4.

## [0.2.0] - 2026-11-19

### Added
- **SQLite WAL Core & Pricing Engine:** Initialized `node:sqlite` schema, model pricing sync (`OpenRouter`, `LMSpeed`, `TokenPricing`), USD/TRY FX sync, and default privacy masking.
- **Read-Only Telemetry Collectors:** Implemented incremental parsers for Antigravity 2.0, OpenCode (`v1` and `v2` part-level timing), Claude Code, Codex CLI, OmniRoute, and 9Router.
- **Security Hardening:** Added `net.BlockList` SSRF checks, prototype-pollution guards (`isSafeObjectKey`), Host-header validation, and non-secret column allowlists.
