# Changelog

All notable changes to Wiretok are documented in this file.

## [0.5.0] - 2026-12-22

### Added
- **Model check:** Judges every stored answer by the form of its ID, the model asked for and the model on record, per tool, account, provider and model. It says when a route changes and when there is no evidence. Nothing is sent. `GET /api/identity`.
- **Warnings:** Quota, another model, cost jumps and failing agents as lines on Overview, each kind with its own switch, each line can be hidden. `GET /api/warnings`, `POST /api/warnings/hide`.

### Changed
- **Much less work:** The dashboard answers from totals per quarter hour that the database keeps up to date, instead of reading every request again. Pages ask only when something changed, unchanged answers come back as `304`, and hidden desktop windows are really put to sleep.
- The first start after the update builds these totals once in the background. The database grows by about a tenth.
- The daily budget and low quota settings now lead to a warning. Before, they were saved without effect.
- While the totals are first being built, the dashboard answers more slowly from the full log, and the model check and warnings say they are still being prepared. Collectors can keep writing.

### Fixed
- **Masked addresses:** With masking on, no answer of the local API, no export and no command line output contains an e-mail address any more, also not inside a quota ID, a session name or a key. API keys, logins, the user name in paths, and the login and query of web addresses are removed as well, however they are spelled. What only might be an address or a key is hidden too.
- **Stored captures and paired phones:** With masking on, a stored capture leaves with its measurements, verdict and evidence only. A paired phone gets the fields that its pages show, without endpoint addresses and stored request details.
- **Masked exports hold no free text:** Titles, names that you typed, stored details and error texts are left empty, and the format stays the same. The page still shows titles, cleaned as well as possible, so that you recognise a session.
- Two people whose masked addresses look the same stay apart in every list, warning and export (`p***n@`, `p***n~2@`), and a filter by a masked name finds the right one, also on a paired phone. An edit is refused when a masked name does not say clearly which account is meant.
- **Saving the account form keeps your budgets and your fee:** The form sent empty budgets and stored the word "null" as a name when the label was empty. It now sends only what you changed, and a privacy switch in another tab no longer changes which account it saves.
- The ID of a model that is named by a path or a web address no longer holds the user name or a key. Stored ones are repaired once.
- **Windows app:** Its pages may only call the commands they use and drag the mini window.
- An open page catches up as soon as its window becomes visible again or the connection returns.
- **Mini window in the Windows app:** Its buttons for opening, resizing, closing and going back to the dashboard work. The app had refused these commands from its own page.

## [0.4.0] - 2026-12-07

### Added
- **Native Rust Lifecycle Hook (`src-rust/wiretok-hook`):** Optional zero-tokio Windows binary (`wiretok-hook.exe`, `277 KB`, `p50` ~`7.9ms` direct, ~`2.7x` faster under `cmd /c` than Node startup) handling all 6 official Antigravity hook events (`SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `PostInvocation`, `Stop`) with automatic fallback to `plugins/wiretok/hooks/capture.mjs`. Captures `toolName`, `toolCallId`, and `toolError` boolean only (never reads or logs tool arguments) and keeps full `compact-policy.json` parity (`off` by default).
- **Event-Driven File Watcher (`src/server/watcher.mjs`):** Non-recursive `fs.watch` on deduplicated harness parent directories with basename allowlists, self-DB write exclusion, `500ms` debounce (`2000ms` max wait), adaptive idle backoff (`3s -> 15s -> 60s -> 120s` when no SSE clients are connected), and automatic polling fallback. Configurable under Settings (`watch_mode`: `auto` or `poll`).
- **In-Place Historical Timing Backfill & BOM Doctor (`bin/wiretok.mjs`):** Added `backfill-timing [--dry-run] [--source <name>]` (idempotent UPDATE-only recomputation with automatic SQLite backup, never inserts or deletes rows) and `doctor [--fix]` to detect and atomically strip UTF-8 BOMs across plugin/config JSON files, verify hook log freshness, and inspect compiled Rust binaries.
- **Granular Timing Columns & Percentile Overview Metrics:** Added `queue_wait_ms`, `added_wait_ms`, `reasoning_duration_ms`, and `tool_duration_ms` columns in `requests`, constant-memory SQL percentiles (`p50`/`p95` `TTFT`, `tok/s`, latency, `measured_speed_pct`, `avg_queue_wait_ms`, `p50_reasoning_ms`) on `/api/overview`, and a horizontal phase breakdown bar + `speed_confidence` badge (`measured`, `estimated`, `unavailable`) in the Request inspector drawer.
- **SSE Lab v2 (`src/forensics/*` & `ui/modules/views/forensics*.js`):**
  - **Phase Waterfall, ITL Jitter & Fake-Stream Detection:** Every capture now records per-frame timing (`timeline`, capped at `400` scrubbed frames), phase `waterfall` (`connect`, `wait`, `TTFR`, `reasoning`, `TTFA`, `decode`, `total`), inter-token latency (`itl` `p50`/`p95`/`max`/`cv` + stalls `>= 2000ms`), and `streaming_integrity` (`REAL_STREAM`, `BURSTY_STREAM`, `BUFFERED_FAKE_STREAM`, `SINGLE_SHOT`, `UNKNOWN`).
  - **Model Test Suites (Expected vs. Actual):** Added 7 built-in tests (`cutoff_identity`, `reasoning_math`, `strict_json`, `turkish_diacritics`, `tool_schema`, `cache_repeat`, `buffer_stream`) plus custom saved tests (`POST /api/forensics/tests`) supporting `contains`, `exact`, bounded `regex`, `json_keys`, `not_contains`, `cache_repeat`, `stream_integrity`, and `tool_call` evaluators with side-by-side Expected vs. Actual result cards.
  - **A/B Endpoint Duel (`POST /api/forensics/duel`):** Runs paired `1..5` turn comparisons between two endpoints and highlights per-metric winners (`TTFT`, `TTFA`, `TPOT`, `tok/s`, `ITL p50/p95`, stream integrity, signature, authenticity score, verdict) alongside dual phase waterfalls.
  - **Zero-Secret Endpoint Profiles & Redacted Export:** Save reusable endpoint profiles (`GET/POST/DELETE /api/forensics/profiles`, strictly stripping API keys/tokens/headers) with automatic local OmniRoute detection, download scrubbed JSON/Markdown forensic report cards (`GET /api/forensics/export/:id?format=json|md`), stream live loopback-only `forensics_chunk` and `tee_capture` SSE events, and copy Tee Proxy routing snippets (`GET /api/tee/snippets`) for Codex, Claude Code, OpenCode, Cherry Studio, and SillyTavern.

### Changed
- **Smaller Release Binaries (Fat LTO):** Reduced Windows Tauri v2 `Wiretok.exe` from `4.64 MB` to `4.22 MB` and `wiretok-scan.exe` from `320 KB` to `290 KB`.
- **Expanded Localization & Maintenance Layout:** Added full `en`, `tr`, and `zh-CN` coverage for all timing and SSE Lab features (`806` keys across 3 locales with automated key/placeholder parity and icon verification in `npm test`) and arranged the 9 maintenance actions in a symmetric `3x3` desktop grid.

### Fixed
- **Antigravity Transcript Timing Coverage:** Recognized Antigravity 2.0 `GENERIC` tool-return steps alongside `TOOL_RESPONSE` and paired `PreToolUse`/`PostToolUse` intervals with merged non-overlapping `tool_duration_ms`, preventing closed invocation timing leaks.
- **Sleep/Wake TTFT Outliers:** Excluded and sanitized abnormal `TTFT` values above `180,000 ms` (`MAX_SANE_TTFT_MS`) so laptop sleep gaps no longer distort overview averages and speed readings.
- **OmniRoute, Cherry Studio & Codex Timing Fields:** Subtracted `queue_wait_ms`/`added_wait_ms` from OmniRoute duration/TTFT, extracted `reasoning_duration_ms` and `response_id` across OmniRoute/OpenCode/Codex, and captured Cherry Studio `time_thinking_ms` as measured speed.
- **SillyTavern Branched Chat Duplicates:** Added deterministic `dedup_sig` across branched/checkpoint `.jsonl` copies without reading message prose (`mes`).
- **Cross-Source Identity Guard:** Rejected heuristic cross-source merging when both client and proxy rows carry distinct non-empty `response_id` values, and linked exact `response_id` matches 1:1.
- **UTF-8 BOM Resilience:** Stripped leading UTF-8 BOM bytes safely in JSON/JSONL readers and added a tracked-file NO-BOM regression gate in `npm test`.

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
