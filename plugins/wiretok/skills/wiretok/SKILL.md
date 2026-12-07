---
name: wiretok
description: >-
  Query live AI token usage, cache hit efficiency, 3-segment context window
  occupancy (512K Antigravity default), compaction ETA, per-request USD/TRY cost,
  subscription list-value multiplier, account quotas, TTFT/TPOT speed telemetry,
  and multi-protocol SSE model fingerprint forensics across Antigravity 2.0,
  OmniRoute, 9Router, Claude Code, Codex, OpenCode, Cherry Studio, Cursor,
  GitHub Copilot CLI, SillyTavern, and Hermes Agent.
---

# Wiretok Skill (`v0.4`)

Wiretok tracks passive, update-proof telemetry in `~/.wiretok/wiretok.sqlite` across Antigravity 2.0, Antigravity IDE/CLI, OmniRoute, 9Router, Claude Code, Codex CLI, OpenCode, Cherry Studio, Cursor, GitHub Copilot CLI, SillyTavern, Hermes Agent, and raw SSE captures.

Resolve the CLI cleanly using global `wiretok` or relative to `$PLUGIN_ROOT`:

```bash
WT="node --no-warnings \"$PLUGIN_ROOT/../../bin/wiretok.mjs\""
# or if installed globally: wiretok <subcommand> --json
```

## Hook Telemetry

On Windows, the plugin uses `wiretok-hook.exe` when available and falls back to the Node.js hook otherwise. `PreToolUse` and `PostToolUse` record timestamps and tool call IDs for timing without logging tool arguments or raw errors.

## Quick CLI Commands (Always pass `--json` for structured facts)

- **Overall summary (`live` since milestone or `all` history):**
  `wiretok status --era live --json` · `wiretok status --era all --json`
- **Today's spend, tokens & speed:**
  `wiretok today --json`
- **Per-account breakdown & side-by-side comparison (tokens, cache hit %, API list value, plan/fee, multiplier, 5h/7d quotas):**
  `wiretok accounts --era all --json`
- **Live active context pressure (`instructions_tokens`, `conversation_tokens`, `free_tokens`, `turns_until_compaction_eta`, `512K` default for Antigravity, `/compact` warnings, live `tok/s`):**
  `wiretok live --json`
- **Model catalog & live pricing:**
  `wiretok models --json`
- **Most expensive or slowest recent requests:**
  `wiretok requests --limit 25 --sort api_list_cost_usd --dir desc --json`
- **Sessions & Swarm cost trees:**
  `wiretok sessions --limit 20 --json`
- **Incremental sync across all local sources:**
  `wiretok sync --all --json`
- **Backfill timing from existing data (`--dry-run` previews changes):**
  `wiretok backfill-timing [--dry-run] [--source <name>] --json`
- **Check for UTF-8 BOMs and hook health (`--fix` applies repairs):**
  `wiretok doctor [--fix] --json`
- **Pause or resume background collection:**
  `wiretok pause --json` · `wiretok resume --json`
- **Database maintenance (preview dedup, run dedup, create backup, purge probe noise):**
  `wiretok dedup --dry-run --json` · `wiretok dedup --json` · `wiretok backup --json` · `wiretok purge --probes --json`
- **Quotas / first-time init / web dashboard (`127.0.0.1:19840`, optional `--lan` QR):**
  `wiretok quota --list --json` · `wiretok init --json` · `wiretok web --port 19840`
- **Re-tag history to an account:**
  `wiretok retag --account <id> [--from ISO] [--to ISO] [--workspace path] --json`
- **SSE fingerprint inspection or live endpoint probe (key read from env var, never stored):**
  `wiretok inspect-sse <file> --mode auto --json`
  `wiretok probe --url <base> --mode <responses|messages|chat_completions> --model <m> --key-env <ENV_VAR> [--preset cutoff|token_accounting|thinking_signature|full_suite] --json`

## Answering User Questions

1. **Spend / Token / Account questions:** Run `wiretok sync --all --json` (if stale) then `wiretok accounts --era all --json` or `wiretok status --era all --json`. Always report USD (`$`) and TRY (`₺` via `fxUsdTry`), **`API Liste Ederi`** (`api_list_cost_usd`), **`Gerçek Ödenen`** (`billed_cost_usd` / `effective_paid_usd`), and **`Liste Ederi Çarpanı`** (`list_value_multiplier`). **Never** frame or label subscription value comparisons as profit or net gain.
2. **Context pressure / `/compact` checks:** Run `wiretok live --json` and report `utilization_pct`, `instructions_tokens`, `conversation_tokens`, `free_tokens`, `effective_context_window` (`524288` default for Antigravity), `turns_until_compaction_eta`, `compaction_count`, and `latest_tok_per_sec` / `latest_ttft_ms`. Also remind users of the **Floating HUD** (`/hud.html` or desktop tray toggle) or Sidecar `[Wiretok](sidecar://wiretok/panel/)`.
3. **Model authenticity / SSE forensics:** Run `wiretok inspect-sse <path> --json` or `wiretok probe ... --json` (including built-in presets `cutoff`, `token_accounting`, `thinking_signature`, `full_suite`) and separate text self-reports from wire-level evidence (`resp_` IDs, `usage.attribution`, Anthropic `signature`, `system_fingerprint`, `TTFT`/`TPOT`/`tok/s`).
