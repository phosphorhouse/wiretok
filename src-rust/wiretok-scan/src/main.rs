use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_MODEL_LEN: usize = 96;
const MAX_LINE_BYTES: usize = 8 * 1024 * 1024; // 8 MiB safety cap per line

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanMode {
    Antigravity,
    Codex,
    Jsonl,
}

impl ScanMode {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "antigravity" | "agy" => Some(Self::Antigravity),
            "codex" => Some(Self::Codex),
            "jsonl" | "claude-code" | "claude" | "copilot-cli" | "copilot" | "sillytavern"
            | "hermes" => Some(Self::Jsonl),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Codex => "codex",
            Self::Jsonl => "jsonl",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct FileScanRecord {
    path: String,
    mode: String,
    byte_size: u64,
    mtime_ms: u64,
    line_count: u64,
    usage_records: u64,
    checkpoint_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_checkpoint_step: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_checkpoint_summary_tokens: Option<u64>,
    max_context_tokens: u64,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    reasoning_tokens: u64,
    models: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_timestamp: Option<String>,
}

#[derive(Debug)]
struct CliArgs {
    mode: ScanMode,
    root: Option<PathBuf>,
    since_mtime: Option<u64>,
    max_files: Option<usize>,
    json_output: bool,
    self_test: bool,
    show_help: bool,
    show_version: bool,
}

fn parse_args<I: IntoIterator<Item = String>>(iter: I) -> Result<CliArgs, String> {
    let mut args = iter.into_iter();
    let mut mode = ScanMode::Jsonl;
    let mut root: Option<PathBuf> = None;
    let mut since_mtime: Option<u64> = None;
    let mut max_files: Option<usize> = None;
    let mut json_output = false;
    let mut self_test = false;
    let mut show_help = false;
    let mut show_version = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => show_help = true,
            "-V" | "--version" => show_version = true,
            "--json" => json_output = true,
            "--self-test" => self_test = true,
            "--mode" => {
                let v = args
                    .next()
                    .ok_or_else(|| "Missing value for --mode".to_string())?;
                mode = ScanMode::parse(&v)
                    .ok_or_else(|| format!("Unsupported --mode '{v}' (expected antigravity|codex|jsonl)"))?;
            }
            "--root" => {
                let v = args
                    .next()
                    .ok_or_else(|| "Missing value for --root".to_string())?;
                root = Some(PathBuf::from(v));
            }
            "--since-mtime" => {
                let v = args
                    .next()
                    .ok_or_else(|| "Missing value for --since-mtime".to_string())?;
                let parsed = v
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid integer for --since-mtime: '{v}'"))?;
                since_mtime = Some(parsed);
            }
            "--max-files" => {
                let v = args
                    .next()
                    .ok_or_else(|| "Missing value for --max-files".to_string())?;
                let parsed = v
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid integer for --max-files: '{v}'"))?;
                max_files = Some(parsed);
            }
            other => {
                return Err(format!("Unknown argument: {other}"));
            }
        }
    }

    Ok(CliArgs {
        mode,
        root,
        since_mtime,
        max_files,
        json_output,
        self_test,
        show_help,
        show_version,
    })
}

fn print_help() {
    println!(
        "wiretok-scan {VERSION}\n\
         Usage:\n  \
           wiretok-scan --mode <antigravity|codex|jsonl> --root <dir> [--since-mtime <ms>] [--max-files <n>] [--json]\n  \
           wiretok-scan --self-test\n\n\
         Options:\n  \
           --mode <mode>        Parser profile: antigravity, codex, or jsonl (default: jsonl)\n  \
           --root <dir>         Directory to scan recursively (no symlinks followed)\n  \
           --since-mtime <ms>   Skip files modified strictly before this Unix epoch ms\n  \
           --max-files <n>      Optional cap on number of scanned files\n  \
           --json               Emit compact NDJSON records (default)\n  \
           --self-test          Run deterministic parser & secret-exclusion verification\n  \
           -V, --version        Print version\n  \
           -h, --help           Print help"
    );
}

/// Strictly block secret, credential, environment, key, and non-JSONL files.
fn is_blocked_file(path: &Path) -> bool {
    let Some(file_name_os) = path.file_name() else {
        return true;
    };
    let name = file_name_os.to_string_lossy().to_ascii_lowercase();

    const EXACT_BLOCKED: &[&str] = &[
        "oauth_creds.json",
        ".credentials.json",
        "credentials.json",
        "auth.json",
        "secrets.json",
        "secret.json",
        ".env",
        "cookies.json",
        "tokens.json",
        "token.json",
        "id_rsa",
        "id_ed25519",
    ];
    if EXACT_BLOCKED.contains(&name.as_str()) {
        return true;
    }
    if name.starts_with(".env.") || name.ends_with(".env") {
        return true;
    }

    const SUBSTR_BLOCKED: &[&str] = &[
        "oauth_creds",
        "credential",
        "secret",
        "apikey",
        "api_key",
        "cookie",
        "auth.json",
        ".pem",
        ".key",
        ".p12",
        ".pfx",
    ];
    for pat in SUBSTR_BLOCKED {
        if name.contains(pat) {
            return true;
        }
    }

    // Check every directory component for sensitive folders
    for comp in path.components() {
        let seg = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        if seg == ".git" || seg == "node_modules" || seg == "secrets" || seg == ".ssh" {
            return true;
        }
    }

    // Strict extension allowlist: only JSONL / NDJSON transcript files
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    !(ext == "jsonl" || ext == "ndjson")
}

fn sanitize_model_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "<synthetic>" || trimmed.len() > MAX_MODEL_LEN {
        return None;
    }
    if trimmed.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '-' | '_' | '.' | '/' | ':' | '@' | ' ' | '(' | ')')
    }) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn sanitize_timestamp(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 8 || trimmed.len() > 64 {
        return None;
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '.' | '+' | 'T' | 'Z' | ' '))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn json_u64(val: Option<&Value>) -> u64 {
    match val {
        Some(Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_i64().filter(|&x| x >= 0).map(|x| x as u64))
            .or_else(|| n.as_f64().filter(|&x| x.is_finite() && x >= 0.0).map(|x| x as u64))
            .unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    }
}

fn system_time_to_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Default)]
struct ScanAcc {
    line_count: u64,
    usage_records: u64,
    checkpoint_count: u64,
    last_checkpoint_step: Option<u64>,
    last_checkpoint_summary_tokens: Option<u64>,
    max_context_tokens: u64,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    reasoning_tokens: u64,
    models: BTreeSet<String>,
    last_timestamp: Option<String>,
    // Track cumulative Codex total_token_usage when last_token_usage is absent
    prev_codex_in: u64,
    prev_codex_cached: u64,
    prev_codex_out: u64,
    prev_codex_reason: u64,
}

impl ScanAcc {
    fn record_model(&mut self, val: Option<&Value>) {
        if let Some(s) = val.and_then(Value::as_str).and_then(sanitize_model_id) {
            self.models.insert(s);
        }
    }

    fn record_timestamp(&mut self, val: Option<&Value>) {
        if let Some(s) = val.and_then(Value::as_str).and_then(sanitize_timestamp) {
            self.last_timestamp = Some(s);
        }
    }

    fn process_antigravity_line(&mut self, line: &str) {
        if !(line.contains("PLANNER_RESPONSE")
            || line.contains("CHECKPOINT")
            || line.contains("input_tokens")
            || line.contains("output_tokens"))
        {
            return;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            return;
        };
        let Some(obj) = v.as_object() else {
            return;
        };
        self.record_timestamp(obj.get("timestamp").or_else(|| obj.get("created_at")));
        self.record_model(obj.get("model"));

        let kind = obj.get("type").and_then(Value::as_str).unwrap_or("");
        if kind == "CHECKPOINT" {
            self.checkpoint_count = self.checkpoint_count.saturating_add(1);
            if let Some(step) = obj.get("step").or_else(|| obj.get("step_index")) {
                let s = json_u64(Some(step));
                if s > 0 {
                    self.last_checkpoint_step = Some(s);
                }
            }
            let summary_out = json_u64(obj.get("output_tokens"));
            if summary_out > 0 {
                self.last_checkpoint_summary_tokens = Some(summary_out);
            }
            let in_tok = json_u64(obj.get("input_tokens"));
            let cache_read = json_u64(
                obj.get("cache_read_tokens")
                    .or_else(|| obj.get("cache_read_input_tokens")),
            );
            let ctx = in_tok.saturating_add(cache_read);
            if ctx > self.max_context_tokens {
                self.max_context_tokens = ctx;
            }
            return;
        }

        let in_tok = json_u64(obj.get("input_tokens"));
        let out_tok = json_u64(obj.get("output_tokens"));
        let cache_read = json_u64(
            obj.get("cache_read_tokens")
                .or_else(|| obj.get("cache_read_input_tokens")),
        );
        let cache_write = json_u64(
            obj.get("cache_write_tokens")
                .or_else(|| obj.get("cache_creation_input_tokens")),
        );
        let reasoning = json_u64(
            obj.get("reasoning_tokens")
                .or_else(|| obj.get("thinking_tokens")),
        );

        if kind == "PLANNER_RESPONSE" || in_tok > 0 || out_tok > 0 || cache_read > 0 {
            self.usage_records = self.usage_records.saturating_add(1);
            self.input_tokens = self.input_tokens.saturating_add(in_tok);
            self.output_tokens = self.output_tokens.saturating_add(out_tok);
            self.cache_read_tokens = self.cache_read_tokens.saturating_add(cache_read);
            self.cache_write_tokens = self.cache_write_tokens.saturating_add(cache_write);
            self.reasoning_tokens = self.reasoning_tokens.saturating_add(reasoning);
            let ctx = in_tok.saturating_add(cache_read);
            if ctx > self.max_context_tokens {
                self.max_context_tokens = ctx;
            }
        }
    }

    fn process_codex_line(&mut self, line: &str) {
        if !(line.contains("token_count")
            || line.contains("turn_context")
            || line.contains("session_meta")
            || line.contains("\"usage\""))
        {
            return;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            return;
        };
        let Some(obj) = v.as_object() else {
            return;
        };
        self.record_timestamp(obj.get("timestamp"));
        self.record_model(obj.get("model"));

        let payload = obj.get("payload").and_then(Value::as_object);
        if let Some(p) = payload {
            self.record_model(p.get("model"));
            let ptype = p.get("type").and_then(Value::as_str).unwrap_or("");
            if ptype == "token_count" {
                if let Some(info) = p.get("info").and_then(Value::as_object) {
                    if let Some(last) = info.get("last_token_usage").and_then(Value::as_object) {
                        let raw_in = json_u64(last.get("input_tokens"));
                        let cached = json_u64(last.get("cached_input_tokens"));
                        let uncached_in = raw_in.saturating_sub(cached);
                        let raw_out = json_u64(last.get("output_tokens"));
                        let reason = json_u64(last.get("reasoning_output_tokens"));
                        let out_tok = raw_out.saturating_sub(reason);
                        self.usage_records = self.usage_records.saturating_add(1);
                        self.input_tokens = self.input_tokens.saturating_add(uncached_in);
                        self.cache_read_tokens = self.cache_read_tokens.saturating_add(cached);
                        self.output_tokens = self.output_tokens.saturating_add(out_tok);
                        self.reasoning_tokens = self.reasoning_tokens.saturating_add(reason);
                        if raw_in > self.max_context_tokens {
                            self.max_context_tokens = raw_in;
                        }
                    } else if let Some(tot) =
                        info.get("total_token_usage").and_then(Value::as_object)
                    {
                        let t_in = json_u64(tot.get("input_tokens"));
                        let t_cached = json_u64(tot.get("cached_input_tokens"));
                        let t_out = json_u64(tot.get("output_tokens"));
                        let t_reason = json_u64(tot.get("reasoning_output_tokens"));

                        let d_in = t_in.saturating_sub(self.prev_codex_in);
                        let d_cached = t_cached.saturating_sub(self.prev_codex_cached);
                        let d_out = t_out.saturating_sub(self.prev_codex_out);
                        let d_reason = t_reason.saturating_sub(self.prev_codex_reason);

                        self.prev_codex_in = t_in;
                        self.prev_codex_cached = t_cached;
                        self.prev_codex_out = t_out;
                        self.prev_codex_reason = t_reason;

                        if d_in > 0 || d_out > 0 || d_cached > 0 {
                            self.usage_records = self.usage_records.saturating_add(1);
                            self.input_tokens =
                                self.input_tokens.saturating_add(d_in.saturating_sub(d_cached));
                            self.cache_read_tokens =
                                self.cache_read_tokens.saturating_add(d_cached);
                            self.output_tokens = self
                                .output_tokens
                                .saturating_add(d_out.saturating_sub(d_reason));
                            self.reasoning_tokens =
                                self.reasoning_tokens.saturating_add(d_reason);
                            if d_in > self.max_context_tokens {
                                self.max_context_tokens = d_in;
                            }
                        }
                    }
                }
            }
        }
    }

    fn process_jsonl_line(&mut self, line: &str) {
        if !(line.contains("usage")
            || line.contains("token_count")
            || line.contains("input_tokens")
            || line.contains("prompt_tokens")
            || line.contains("output_tokens")
            || line.contains("completion_tokens"))
        {
            return;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            return;
        };
        let Some(obj) = v.as_object() else {
            return;
        };
        self.record_timestamp(
            obj.get("timestamp")
                .or_else(|| obj.get("send_date"))
                .or_else(|| obj.get("created_at")),
        );
        self.record_model(obj.get("model"));

        // Claude Code shape: { type: "assistant", message: { model, usage: {...} } }
        if let Some(msg) = obj.get("message").and_then(Value::as_object) {
            self.record_model(msg.get("model"));
            if let Some(u) = msg.get("usage").and_then(Value::as_object) {
                self.consume_usage_object(u);
                return;
            }
        }

        // SillyTavern shape: { extra: { token_count, model, api }, ... } (NEVER read `mes`)
        if let Some(extra) = obj.get("extra").and_then(Value::as_object) {
            self.record_model(extra.get("model"));
            let tc = json_u64(extra.get("token_count"));
            if tc > 0 {
                self.usage_records = self.usage_records.saturating_add(1);
                let is_user = obj.get("is_user").and_then(Value::as_bool).unwrap_or(false);
                if is_user {
                    self.input_tokens = self.input_tokens.saturating_add(tc);
                } else {
                    self.output_tokens = self.output_tokens.saturating_add(tc);
                }
                return;
            }
        }

        // Nested usage object (OpenAI / Copilot / generic)
        if let Some(u) = obj
            .get("usage")
            .or_else(|| obj.get("data").and_then(|d| d.get("usage")))
            .and_then(Value::as_object)
        {
            self.consume_usage_object(u);
            return;
        }

        // Flat usage fields
        let in_tok = json_u64(obj.get("input_tokens").or_else(|| obj.get("prompt_tokens")));
        let out_tok = json_u64(
            obj.get("output_tokens")
                .or_else(|| obj.get("completion_tokens")),
        );
        if in_tok > 0 || out_tok > 0 {
            self.consume_usage_object(obj);
        }
    }

    fn consume_usage_object(&mut self, u: &serde_json::Map<String, Value>) {
        let in_tok = json_u64(u.get("input_tokens").or_else(|| u.get("prompt_tokens")));
        let out_tok = json_u64(u.get("output_tokens").or_else(|| u.get("completion_tokens")));
        let cache_read = json_u64(
            u.get("cache_read_input_tokens")
                .or_else(|| u.get("cache_read_tokens"))
                .or_else(|| u.get("cached_tokens"))
                .or_else(|| {
                    u.get("prompt_tokens_details")
                        .and_then(|d| d.get("cached_tokens"))
                }),
        );
        let cache_write = json_u64(
            u.get("cache_creation_input_tokens")
                .or_else(|| u.get("cache_write_tokens")),
        );
        let reasoning = json_u64(
            u.get("reasoning_tokens")
                .or_else(|| u.get("thinking_tokens"))
                .or_else(|| {
                    u.get("completion_tokens_details")
                        .and_then(|d| d.get("reasoning_tokens"))
                }),
        );

        if in_tok == 0 && out_tok == 0 && cache_read == 0 && cache_write == 0 && reasoning == 0 {
            return;
        }
        self.usage_records = self.usage_records.saturating_add(1);
        self.input_tokens = self.input_tokens.saturating_add(in_tok);
        self.output_tokens = self.output_tokens.saturating_add(out_tok);
        self.cache_read_tokens = self.cache_read_tokens.saturating_add(cache_read);
        self.cache_write_tokens = self.cache_write_tokens.saturating_add(cache_write);
        self.reasoning_tokens = self.reasoning_tokens.saturating_add(reasoning);
        let ctx = in_tok.saturating_add(cache_read);
        if ctx > self.max_context_tokens {
            self.max_context_tokens = ctx;
        }
    }
}

fn scan_file(path: &Path, mode: ScanMode, byte_size: u64, mtime_ms: u64) -> Option<FileScanRecord> {
    if is_blocked_file(path) {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut buf = Vec::with_capacity(4096);
    let mut acc = ScanAcc::default();

    loop {
        buf.clear();
        let n = match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        acc.line_count = acc.line_count.saturating_add(1);
        if n > MAX_LINE_BYTES {
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('{') {
            continue;
        }
        match mode {
            ScanMode::Antigravity => acc.process_antigravity_line(trimmed),
            ScanMode::Codex => acc.process_codex_line(trimmed),
            ScanMode::Jsonl => acc.process_jsonl_line(trimmed),
        }
    }

    Some(FileScanRecord {
        path: path.to_string_lossy().into_owned(),
        mode: mode.as_str().to_string(),
        byte_size,
        mtime_ms,
        line_count: acc.line_count,
        usage_records: acc.usage_records,
        checkpoint_count: acc.checkpoint_count,
        last_checkpoint_step: acc.last_checkpoint_step,
        last_checkpoint_summary_tokens: acc.last_checkpoint_summary_tokens,
        max_context_tokens: acc.max_context_tokens,
        input_tokens: acc.input_tokens,
        output_tokens: acc.output_tokens,
        cache_read_tokens: acc.cache_read_tokens,
        cache_write_tokens: acc.cache_write_tokens,
        reasoning_tokens: acc.reasoning_tokens,
        models: acc.models.into_iter().collect(),
        last_timestamp: acc.last_timestamp,
    })
}

fn collect_candidates(
    root: &Path,
    since_mtime: Option<u64>,
    max_files: Option<usize>,
) -> Vec<(PathBuf, u64, u64)> {
    let mut files = Vec::new();
    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if is_blocked_file(path) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let mtime_ms = meta.modified().map(system_time_to_ms).unwrap_or(0);
        if let Some(threshold) = since_mtime {
            if mtime_ms < threshold {
                continue;
            }
        }
        files.push((path.to_path_buf(), meta.len(), mtime_ms));
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    if let Some(cap) = max_files {
        files.truncate(cap);
    }
    files
}

fn scan_directory(
    root: &Path,
    mode: ScanMode,
    since_mtime: Option<u64>,
    max_files: Option<usize>,
) -> Result<Vec<FileScanRecord>, String> {
    let canonical = fs::canonicalize(root)
        .map_err(|e| format!("Failed to access root directory '{}': {e}", root.display()))?;
    if !canonical.is_dir() {
        return Err(format!("Root path is not a directory: '{}'", canonical.display()));
    }
    let candidates = collect_candidates(&canonical, since_mtime, max_files);
    let mut results: Vec<FileScanRecord> = candidates
        .par_iter()
        .filter_map(|(path, size, mtime)| scan_file(path, mode, *size, *mtime))
        .collect();
    results.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(results)
}

fn run_self_test() -> Result<(), String> {
    let tmp = env::temp_dir().join(format!(
        "wiretok-scan-selftest-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).map_err(|e| format!("create_dir_all failed: {e}"))?;

    let result = (|| -> Result<(), String> {
        // 1. Secret files MUST be ignored even if placed inside the root
        fs::write(tmp.join("oauth_creds.json"), r#"{"token":"secret-never-read"}"#)
            .map_err(|e| e.to_string())?;
        fs::write(tmp.join(".credentials.json"), r#"{"api_key":"secret-never-read"}"#)
            .map_err(|e| e.to_string())?;
        fs::write(tmp.join("auth.json"), r#"{"bearer":"secret-never-read"}"#)
            .map_err(|e| e.to_string())?;
        fs::write(tmp.join("secrets.json"), r#"{"key":"secret-never-read"}"#)
            .map_err(|e| e.to_string())?;
        fs::write(tmp.join(".env"), "API_KEY=secret\n").map_err(|e| e.to_string())?;
        fs::write(tmp.join("credentials_dump.jsonl"), r#"{"input_tokens":999}"#)
            .map_err(|e| e.to_string())?;

        // 2. Valid Antigravity transcript with PLANNER_RESPONSE + CHECKPOINT
        let agy_log = concat!(
            r#"{"type":"USER_MESSAGE","text":"private prose never emitted"}"#, "\n",
            r#"{"type":"PLANNER_RESPONSE","model":"model-alpha","input_tokens":1200,"cache_read_tokens":4800,"output_tokens":320,"timestamp":"2026-12-01T10:00:00Z"}"#, "\n",
            r#"{"type":"CHECKPOINT","step":42,"input_tokens":50000,"cache_read_tokens":460000,"output_tokens":8672,"timestamp":"2026-12-01T10:05:00Z"}"#, "\n"
        );
        fs::write(tmp.join("transcript.jsonl"), agy_log).map_err(|e| e.to_string())?;

        let records = scan_directory(&tmp, ScanMode::Antigravity, None, None)?;
        if records.len() != 1 {
            return Err(format!("Expected exactly 1 scanned file, got {}", records.len()));
        }
        let rec = &records[0];
        if rec.usage_records != 1
            || rec.checkpoint_count != 1
            || rec.last_checkpoint_step != Some(42)
            || rec.last_checkpoint_summary_tokens != Some(8672)
            || rec.max_context_tokens != 510_000
            || rec.input_tokens != 1200
            || rec.cache_read_tokens != 4800
            || rec.output_tokens != 320
            || rec.models != vec!["model-alpha".to_string()]
        {
            return Err(format!("Unexpected Antigravity scan record: {rec:?}"));
        }

        // Verify serialized JSON contains zero prose or secret strings
        let serialized = serde_json::to_string(rec).map_err(|e| e.to_string())?;
        if serialized.contains("private prose") || serialized.contains("secret-never-read") {
            return Err("Serialized output leaked forbidden content".to_string());
        }
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp);
    result
}

fn main() -> ExitCode {
    let cli = match parse_args(env::args().skip(1)) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    if cli.show_help {
        print_help();
        return ExitCode::SUCCESS;
    }
    if cli.show_version {
        println!("wiretok-scan {VERSION}");
        return ExitCode::SUCCESS;
    }
    if cli.self_test {
        return match run_self_test() {
            Ok(()) => {
                println!(r#"{{"ok":true,"self_test":"passed","version":"{VERSION}"}}"#);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("self-test failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    let Some(root) = cli.root else {
        eprintln!("error: --root <dir> is required (or pass --self-test)");
        return ExitCode::from(2);
    };

    let _ = cli.json_output; // NDJSON is always emitted deterministically
    match scan_directory(&root, cli.mode, cli.since_mtime, cli.max_files) {
        Ok(records) => {
            let stdout = io::stdout();
            let mut out = BufWriter::new(stdout.lock());
            for rec in records {
                if let Ok(line) = serde_json::to_string(&rec) {
                    if writeln!(out, "{line}").is_err() {
                        break;
                    }
                }
            }
            let _ = out.flush();
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_secret_and_non_jsonl_files() {
        assert!(is_blocked_file(Path::new("oauth_creds.json")));
        assert!(is_blocked_file(Path::new("C:\\foo\\.credentials.json")));
        assert!(is_blocked_file(Path::new("auth.json")));
        assert!(is_blocked_file(Path::new("secrets.json")));
        assert!(is_blocked_file(Path::new(".env")));
        assert!(is_blocked_file(Path::new(".env.local")));
        assert!(is_blocked_file(Path::new("credentials.jsonl")));
        assert!(is_blocked_file(Path::new("secret_notes.jsonl")));
        assert!(is_blocked_file(Path::new("storage.sqlite")));
        assert!(!is_blocked_file(Path::new("transcript.jsonl")));
        assert!(!is_blocked_file(Path::new("events.ndjson")));
    }

    #[test]
    fn parses_antigravity_usage_and_checkpoints() {
        let mut acc = ScanAcc::default();
        acc.process_antigravity_line(
            r#"{"type":"PLANNER_RESPONSE","model":"m-fast","input_tokens":2000,"cache_read_tokens":18000,"output_tokens":450,"timestamp":"2026-12-01T12:00:00Z"}"#,
        );
        acc.process_antigravity_line(
            r#"{"type":"CHECKPOINT","step":19,"input_tokens":12000,"cache_read_tokens":498000,"output_tokens":8100}"#,
        );
        assert_eq!(acc.usage_records, 1);
        assert_eq!(acc.checkpoint_count, 1);
        assert_eq!(acc.last_checkpoint_step, Some(19));
        assert_eq!(acc.last_checkpoint_summary_tokens, Some(8100));
        assert_eq!(acc.max_context_tokens, 510_000);
        assert_eq!(acc.input_tokens, 2000);
        assert_eq!(acc.cache_read_tokens, 18_000);
        assert_eq!(acc.output_tokens, 450);
        assert!(acc.models.contains("m-fast"));
    }

    #[test]
    fn parses_codex_last_and_total_token_usage() {
        let mut acc = ScanAcc::default();
        acc.process_codex_line(
            r#"{"timestamp":"2026-12-01T12:01:00Z","payload":{"type":"turn_context","model":"m-code"}}"#,
        );
        acc.process_codex_line(
            r#"{"timestamp":"2026-12-01T12:01:05Z","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":10000,"cached_input_tokens":8000,"output_tokens":600,"reasoning_output_tokens":200}}}}"#,
        );
        assert_eq!(acc.usage_records, 1);
        assert_eq!(acc.input_tokens, 2000);
        assert_eq!(acc.cache_read_tokens, 8000);
        assert_eq!(acc.output_tokens, 400);
        assert_eq!(acc.reasoning_tokens, 200);
        assert_eq!(acc.max_context_tokens, 10_000);
        assert!(acc.models.contains("m-code"));
    }

    #[test]
    fn parses_jsonl_sillytavern_without_reading_prose() {
        let mut acc = ScanAcc::default();
        acc.process_jsonl_line(
            r#"{"name":"Char","is_user":false,"mes":"secret story prose","send_date":"2026-12-01 12:00:00","extra":{"token_count":312,"model":"local-8b"}}"#,
        );
        assert_eq!(acc.usage_records, 1);
        assert_eq!(acc.output_tokens, 312);
        assert!(acc.models.contains("local-8b"));
    }

    #[test]
    fn self_test_succeeds() {
        assert!(run_self_test().is_ok());
    }
}
