<div align="center">

![Wiretok v0.4](./docs/assets/og-banner.webp)

# Wiretok

**Local token, 512K context window, cache hit, accurate timing, cost, and SSE wire telemetry across your AI coding tools, running on 127.0.0.1 with zero credential reads.**

[![Node.js >= 22](https://img.shields.io/badge/node-%3E%3D22-2ea043?style=flat-square)](https://nodejs.org/)
[![Zero Dependencies](https://img.shields.io/badge/runtime%20deps-0-1f6feb?style=flat-square)](#why-zero-dependencies)
[![Desktop Tauri v2](https://img.shields.io/badge/desktop-4.22%20MB-00c896?style=flat-square)](#windows-desktop-app--rust-tools)
[![100% Local](https://img.shields.io/badge/telemetry-100%25%20local-00c896?style=flat-square)](#zero-tos--local-first-security)
[![License: MIT](https://img.shields.io/badge/license-MIT-8b949e?style=flat-square)](./LICENSE)

[Quickstart](#60-second-quickstart) · [Supported Tools](#supported-tools) · [Auto-Compact Budgets](#cross-harness-auto-compact-budgets) · [Privacy & Zero-ToS](#zero-tos--local-first-security) · [Roadmap](#known-limitations--roadmap)

</div>

---

If you switch between **Antigravity 2.0**, **OpenCode**, **Claude Code**, **Codex CLI**, **Grok Build (formerly Cursor)**, **Cherry Studio**, and local routers like **OmniRoute**, your usage is split across incompatible SQLite files and JSONL logs. You rarely spot a silent cache miss burning `$0.40` on one turn, or a session crossing compaction range until throughput drops or a quota window locks.

**Wiretok** runs locally on `127.0.0.1`, reads those logs and databases read-only, and tracks context occupancy, cache efficiency, API list value versus actual spend, per-request outliers, quota windows, and wire-level SSE behavior in one place.

No cloud sync. No binary patches. Zero npm runtime packages.

<p align="center">
  <img src="./docs/assets/wiretok-demo.gif" alt="Wiretok v0.3 walkthrough showing 512K context bar, dark and light themes, floating HUD, and local telemetry features" width="100%" />
  <br />
  <sub>Walkthrough: 512K 3-segment context bar, dark and light themes, and floating HUD (<a href="./docs/assets/wiretok-demo.mp4">MP4 with audio</a>).</sub>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/dashboard-preview-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/dashboard-preview-light.webp" />
    <img src="./docs/assets/dashboard-preview.webp" alt="Wiretok v0.3 overview dashboard showing 512K 3-segment context window, auto-compact target marker, 6-column KPIs, 10 live harnesses, and 371-day activity heatmap" width="100%" />
  </picture>
  <br />
  <sub>Adaptive overview (<a href="./docs/assets/dashboard-preview-dark.webp">Dark theme</a> · <a href="./docs/assets/dashboard-preview-light.webp">Light theme</a>): 512K context breakdown, compaction ETA, rolling 5h burn, and 371-day heatmap.</sub>
</p>

<p align="center">
  <img src="./docs/assets/mini-hud-preview.webp" alt="Wiretok Floating HUD showing Micro Pill (236x36) and Expanded Card (332x289) modes with 512K context bar and /compact shortcut" width="640" />
  <br />
  <sub>Floating HUD (<code>/hud.html</code> or Tauri always-on-top window): Micro Pill (<code>236x36</code>), Compact Strip (<code>340x52</code>), and Expanded Card (<code>332x289</code>).</sub>
</p>

---

## What Changed in v0.4

- **Accurate Zero-CPU Timing & Outlier Guards:** Tracks Antigravity `GENERIC` tool-return steps plus `PreToolUse`/`PostToolUse` non-overlapping `tool_duration_ms`, separates `queue_wait_ms`, `added_wait_ms`, and `reasoning_duration_ms` across OmniRoute/OpenCode/Cherry Studio, drops sleep/wake `TTFT` outliers above `180s`, deduplicates branched SillyTavern chats, and links exact `response_id` pairs 1:1 while rejecting conflicting IDs.
- **Event-Driven Watcher (`fs.watch`) & Backfill:** Replaces fixed polling with debounced non-recursive directory watching and adaptive idle backoff (`3s -> 15s -> 60s -> 120s` when no UI clients are attached). Includes idempotent UPDATE-only `backfill-timing` (with automatic SQLite backup) and `doctor [--fix]` for UTF-8 BOM detection/repair.
- **Native Rust Hook (`wiretok-hook.exe`, `277 KB`):** Optional zero-tokio lifecycle hook covering all 6 Antigravity hook events (`p50` ~`7.9ms` direct) with automatic fallback to `capture.mjs`, zero tool-argument logging, and compact-policy parity (`Off` by default).
- **SSE Lab v2 (Waterfall, ITL, Model Tests & A/B Duel):** Adds per-frame `timeline` inspection, phase `waterfall` (`connect`/`wait`/`TTFR`/`reasoning`/`TTFA`/`decode`), inter-token latency (`ITL`) jitter charts with `>= 2s` stall markers, buffered fake-stream detection, 7 built-in + custom **Model Tests** (Expected vs. Actual cards), paired **A/B Endpoint Duel** (`1..5` runs), zero-secret saved profiles, redacted JSON/Markdown export, live loopback-only stream preview, and Tee Proxy routing snippets.
- **Full Localization & Lighter Binaries:** English by default, with Turkish and Chinese available in Settings (automated parity + icon completeness check in `npm test`), symmetric `3x3` Maintenance grid, and fat-LTO Windows binaries (`Wiretok.exe` `4.22 MB`, `wiretok-scan.exe` `290 KB`, `wiretok-hook.exe` `277 KB`).

### Reading the dashboard

- Select a session in **Overview** to pin its readings. An override in **Models** or **Settings → Context & Alerts** takes precedence over the tool’s reported limit. Without either, Wiretok falls back to calibration, harness defaults or the catalog. Antigravity uses checkpoint calibration or its 512K default unless overridden. An unknown limit shows the token count without a percentage.
- Session list cost uses the model’s API rates. Metered cost uses reported charges when available, otherwise an estimate. Fixed subscription fees belong to period totals, not individual sessions. For new requests, missing quotes show as unknown or partial. Upgrading does not recalculate historical estimates or token counts.
- Cached input and reasoning are counted once. Cache share is reads divided by all input, including cache writes. The activity calendar groups requests by the browser’s local date.

## Highlights from v0.3

- **512K 3-Segment Context & Compaction ETA:** Breaks context into `Instructions & tools`, `Conversation`, and `Free` headroom, defaults `antigravity*` to `512K` (`524,288` tokens) to match the native UI, parses `CHECKPOINT` compactions, and estimates remaining turns until compaction.
- **Cross-Harness Auto-Compact Budgets:** Configure token limits per harness or wildcard (`*`, `antigravity:gemini-*`, `codex:*`), test draft rules with a live dry-run tester, apply native config snippets with `.bak-wiretok` backups, or enable the opt-in Antigravity `PreInvocation`/`PostInvocation` plugin hook (`Off` by default).
- **10+ Passive Harnesses & Zero-OAuth Tier Signals:** Read-only collectors for Cherry Studio, Grok Build (Cursor), GitHub Copilot CLI, SillyTavern (numeric/model metadata only, zero message prose), and Hermes Agent, plus non-secret local plan and `5h`/`7d` quota extraction.
- **Dual Themes & Maintenance:** `Dark`, `Light`, and `System` themes, `Ctrl+K` command palette, live `/api/stream` SSE updates, side-by-side account comparison, pause/resume controls, and backup-first database cleanup.

---

## Supported Tools

| Tool / Harness | Collection Method | What Is Tracked |
| :--- | :--- | :--- |
| **Antigravity 2.0 / IDE / CLI** | Official plugin lifecycle hooks (`SessionStart`, `PreInvocation`, `PostInvocation`, `Stop`) + local logs | Active vs. idle/killed sessions, `PLANNER_RESPONSE` model IDs, `CHECKPOINT` compactions, `512K` context occupancy, swarm trees |
| **OpenCode** | Local SQLite (`opencode.db`, dual v1 + v2 schema) | Per-message tokens, cache hits, compaction turns, forked session dedup, part-level `TTFT` and tool-pause-excluded `tok/s` |
| **Claude Code** | Passive local session logs (read-only) | Input/output tokens, `5m`/`1h` cache write tiers, non-secret settings signals |
| **OpenAI Codex CLI** | Passive local session files (read-only) | Turn-anchored `tok/s`, reasoning tokens, context occupancy, stream `5h`/`7d` rate-limit snapshots |
| **OmniRoute** | Local SQLite (strict non-secret column allowlist) + optional loopback usage | Correlated `call_logs`, probe tagging, provider costs, routing slots, `5h`/`7d` quotas |
| **9Router** | Local `/api/ingest` event receiver | Usage telemetry and per-request cost attribution |
| **Cherry Studio** | Local SQLite (`cherrystudio.sqlite`, read-only) | Usage records and session titles (zero provider keys read) |
| **Grok Build (formerly Cursor)** | Local `state.vscdb` (`cursorDiskKV`, read-only) | Composer and bubble numeric token metadata (zero auth tokens read) |
| **GitHub Copilot CLI** | Local `~/.copilot/session-state/*/events.jsonl` | Session metadata, model usage, and turn counts |
| **SillyTavern** | Local `chats/**/*.jsonl` metadata only | `extra.token_count`, `gen_started`/`gen_finished`, model/API fields (never reads message prose `mes` or `secrets.json`) |
| **Hermes Agent** | Local `~/.hermes/state.db` and `sessions/*.jsonl` | Per-session token deltas and model cost tracking (never reads `.env` or keys) |
| **Any OpenAI / Anthropic Client** | Optional local Tee Proxy (`http://127.0.0.1:19841/v1`) | Live streaming `TTFT`, `TPOT`, `tok/s`, and wire-level SSE fingerprints |

---

## Cross-Harness Auto-Compact Budgets

Under **Settings -> Context & Alerts**, you can define target token budgets (such as `400K` for `antigravity:gemini-*` or `750K` global) and preview how rules match before changing anything:

- **Dry-Run Rule Tester:** Simulate any harness, model, token count, and subagent flag against unsaved rules to see the matched rule, percentage, and action (`POST /api/settings/compact-preview`).
- **Native Config Snippets:** Generate official compaction settings for Codex (`~/.codex/config.toml`), Claude Code (`~/.claude/settings.json`), OpenCode (`opencode.json`), and Antigravity SDK, with confirmation-gated `Apply (.bak)` writes that back up existing files to `.bak-wiretok`.
- **Antigravity Plugin Hook Policy (Opt-In, Default `Off`):** When explicitly enabled, `plugins/wiretok/hooks/capture.mjs` checks `compact-policy.json` in under 1ms on `PreInvocation` / `PostInvocation`, skipping nested subagents and cooldown windows:
  - `Off` (default): passes through untouched.
  - `Inline Notice (0-tok)`: shows a zero-token banner inside chat when over budget.
  - `Budget Gate (Pause)`: pauses execution before crossing the target while letting `/compact` through.
  - `Auto /compact (Exp.)`: injects `/compact` once per checkpoint after cooldown.

---

## 60-Second Quickstart

### Prerequisites
- **Node.js `>= 22.0.0`** (uses built-in `node:sqlite`, zero `node-gyp`, zero `npm install` needed).

### Run from Source

```bash
git clone https://github.com/phosphorhouse/wiretok.git
cd wiretok

# Optional: run the offline verification suite
npm test

# 1. Discover local tools and run the initial read-only sync
node --no-warnings bin/wiretok.mjs init

# 2. Start the local dashboard on http://127.0.0.1:19840
node --no-warnings bin/wiretok.mjs web --port 19840
```

### Windows 1-Click Launchers
Double-click **`Wiretok Baslat.cmd`** to start Wiretok. If `Wiretok.exe` is present in the root folder or `bin/`, it launches the desktop app directly; otherwise it falls back to `bin/launch.mjs` with Node.js 22+ (or Antigravity's bundled `agy-node.cmd`). Stop standalone servers and the desktop wrapper anytime with **`Wiretok Durdur.cmd`**.

### Windows Desktop App & Rust Tools
Optional Rust source lives under [`src-rust/`](./src-rust/Cargo.toml) (`build-windows.ps1` compiles release binaries with MSVC x64):

- **`Wiretok.exe` (`4.22 MB`):** Tauri v2 desktop window + system tray (`Open Dashboard`, `Toggle Floating HUD`, `Micro Pill` / `Compact Strip` / `Expanded Card`, `Pause / Resume Sync`, `Sync Now`, `Quit`) with Windows Job Object server cleanup and single-instance focus.
- **`wiretok-scan.exe` (`290 KB`):** Multi-threaded cold JSONL scanner used automatically when present under `bin/`, falling back transparently to pure Node.js otherwise.
- **`wiretok-hook.exe` (`277 KB`):** Zero-tokio lifecycle hook binary (`SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `PostInvocation`, `Stop`) falling back cleanly to `plugins/wiretok/hooks/capture.mjs` when absent.

### Antigravity 2.0 Global Plugin (Update-Proof)

Register `plugins/` in `~/.gemini/config/plugins.json`:

```json
{
  "entries": [
    { "path": "C:/path/to/wiretok/plugins" }
  ]
}
```

Antigravity loads the lifecycle hooks, agent skill, and **Wiretok** aux-pane sidecar automatically without touching any IDE installation file.

---

## Zero-ToS & Local-First Security

Wiretok is built to monitor commercial subscriptions and API accounts with zero ban risk and zero credential reads:

- **Zero binary or `.asar` patching:** Never modifies IDE binaries, `builtin/` assets, or app bundles.
- **Zero credential reads:** Explicitly blocks reading `oauth_creds.json`, `.credentials.json`, `auth.json`, `secrets.json`, `.env*`, browser cookies, or router secret columns (`access_token`, `refresh_token`, `api_key`, `id_token`).
- **No traffic MITM on official desktop apps:** Never intercepts internal IDE traffic.
- **Privacy mask ON by default:** Blurs session titles, OS user paths (`C:\Users\<user>\...`), and account identifiers (`a***e@example.com`), and strips secrets from sanitized exports.
- **Loopback-only by default:** Binds strictly to `127.0.0.1` with Host/Origin checks on mutating routes. Opt-in Mobile LAN mode requires a 6-digit CSPRNG PIN (`timingSafeEqual`, 5-attempt `429` lockout), `HttpOnly; SameSite=Strict` cookies, and permanently locks write/proxy/config endpoints to loopback.
- **Isolated data directory:** Runtime SQLite, backups, and JSONL logs live under `~/.wiretok/`, outside the repository.

See [SECURITY.md](./SECURITY.md) for SSRF `net.BlockList` rules, path canonicalization (`realpathSync`), and header scrubbing details.

---

## Why Zero Dependencies?

The core runtime uses native Node 22+ APIs (`node:sqlite`, `node:http`, `node:crypto`, `node:net`) and modular ES2022 browser code (`ui/modules/*`) with zero `.innerHTML` sinks. Nothing to compile for the core tracker, small attack surface, and sub-second startup.

---

## Known Limitations & Roadmap

- **Passive `tok/s` and `TTFT` boundaries:** Harnesses that only persist aggregate turn timestamps (instead of per-chunk or first-token timestamps) cannot yield true `TTFT`, and Wiretok marks uncertain speeds as unavailable rather than guessing. Live captures through `:19841` Tee Proxy, SSE Lab probes, and OpenCode part-level streams provide measured timings.
- **Desktop wrapper platform scope:** The Node.js CLI and web dashboard work across Windows, macOS, and Linux, while the optional Tauri v2 tray/HUD binary (`src-rust/`) currently targets Windows x64 (`WebView2`). macOS and Linux desktop packaging is planned.
- **Additional locales and collectors:** PRs for new harness collectors and translations in [`ui/i18n.js`](./ui/i18n.js) are welcome; see [CONTRIBUTING.md](./CONTRIBUTING.md) and [CHANGELOG.md](./CHANGELOG.md).

---

## CLI Quick Reference

```bash
node --no-warnings bin/wiretok.mjs status --era live     # Summary tokens, cache hit %, list vs. estimated spend
node --no-warnings bin/wiretok.mjs live                  # Active 3-segment context, 512K headroom & compaction ETA
node --no-warnings bin/wiretok.mjs accounts --era all    # Per-account usage, quotas & plan comparison
node --no-warnings bin/wiretok.mjs sync --all            # Incremental sync across all local harnesses
node --no-warnings bin/wiretok.mjs pause                 # Pause background collection (resume with `resume`)
node --no-warnings bin/wiretok.mjs dedup --dry-run       # Preview duplicate/probe/speed cleanup
node --no-warnings bin/wiretok.mjs backfill-timing --dry-run # Preview UPDATE-only timing backfill
node --no-warnings bin/wiretok.mjs doctor --fix          # Check & strip UTF-8 BOMs, verify hooks/binaries
node --no-warnings bin/wiretok.mjs backup                # Write a consistent SQLite snapshot to ~/.wiretok/backups/
node --no-warnings bin/wiretok.mjs purge --probes        # Remove connection-test / 0-token probe noise
node --no-warnings bin/wiretok.mjs web --port 19840      # Launch local dashboard (add --lan for PIN QR)
```

---

<details>
<summary><b>Türkçe Özet</b></summary>

**Wiretok**, Antigravity 2.0, OpenCode, Claude Code, Codex CLI, OmniRoute, 9Router, Cherry Studio, Grok Build (eski Cursor), GitHub Copilot CLI, SillyTavern ve Hermes Agent kullanımlarınızı tamamen yerel olarak (`127.0.0.1`) izleyen sıfır bağımlılıklı bağlam penceresi, token, önbellek, hız ve maliyet konsoludur. Hiçbir OAuth/API anahtarını okumaz, uygulama ikililerine dokunmaz ve yasaklanma riski oluşturmaz.

`v0.4` sürümüyle birlikte Antigravity `GENERIC` araç dönüşleri ve `PreToolUse`/`PostToolUse` zamanlaması, `180 sn` üstü uyku TTFT uç değer temizliği, `OmniRoute`/`Cherry Studio` bekleme ve akıl yürütme süre ayrımı, `SillyTavern` dal kopyası tekilleştirme, olay tabanlı `fs.watch` izleyici, yedekli `backfill-timing` ve `doctor --fix` (UTF-8 BOM kontrolü), `277 KB` yerel Rust `wiretok-hook.exe` kancası ve gelişmiş SSE Lab v2 (aşama waterfall, ITL gecikme grafiği, sahte akış tespiti, Beklenen/Alınan model testleri, A/B düello, anahtarsız profil kaydı, temizlenmiş JSON/Markdown dışa aktarım) eklendi. `Wiretok.exe` `4.22 MB` boyutundadır. Arayüz varsayılan olarak İngilizce açılır. Ayarlardan Türkçe veya Çince seçebilirsiniz (`auto-compact` varsayılan olarak kapalıdır).

**Genel Bakış** ekranında bir oturum seçerek değerlerini sabitleyin. **Modeller** veya **Ayarlar** bölümünde belirlediğiniz sınır, aracın bildirdiği sınırdan önceliklidir. İkisi de yoksa kalibrasyon, araç varsayılanı veya model kataloğu kullanılır. Antigravity için özel bir sınır yoksa kalibrasyon veya 512K varsayılanı kullanılır. Sınır bilinmiyorsa yüzde gösterilmez.

Oturumun liste tutarı API tarifesine göre hesaplanır. Kullanım tutarı için varsa sağlayıcının bildirdiği ücret, yoksa tahmin kullanılır. Sabit abonelik ücretleri yalnızca dönem toplamına eklenir. Yeni isteklerde eksik fiyatlar bilinmeyen veya kısmi tutar olarak gösterilir. Güncelleme eski tahminleri veya token sayılarını yeniden hesaplamaz. Önbelleğe alınan girdi ve akıl yürütme tokenları bir kez sayılır. Önbellek oranı, okunan tokenların yazmalar dahil tüm girdiye oranıdır. Takvim tarayıcının yerel saat dilimini kullanır.

</details>

---

MIT Licensed. See [LICENSE](./LICENSE).
