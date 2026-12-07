use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const STDIN_LIMIT: usize = 256 * 1024;
const STDIN_TIMEOUT: Duration = Duration::from_millis(500);
const STATE_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const EMPTY: &str = "{}\n";
const ALLOW: &str = "{\"decision\":\"allow\"}\n";

fn parse_json(raw: &str) -> serde_json::Result<Value> {
    serde_json::from_str(raw.strip_prefix('\u{feff}').unwrap_or(raw))
}

fn parse_object(bytes: &[u8]) -> Option<Value> {
    let text = std::str::from_utf8(bytes).ok()?;
    let trimmed = js_trim(text);
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return None;
    }
    if let Ok(payload) = parse_json(trimmed) {
        return Some(payload);
    }

    // A valid object with ignored overlarge numbers or deeply nested arguments may not fit
    // Value. Recover only the routing field, so it cannot trigger any compact policy.
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Routing {
        hook_event_name: String,
    }
    let routing: Routing = serde_json::from_str(trimmed).ok()?;
    if !matches!(
        routing.hook_event_name.as_str(),
        "PreToolUse" | "PostToolUse" | "Stop"
    ) {
        return None;
    }
    let mut payload = serde_json::Map::new();
    payload.insert(
        "hookEventName".to_owned(),
        Value::from(routing.hook_event_name),
    );
    Some(Value::Object(payload))
}

fn receive_payload(chunks: Receiver<Vec<u8>>, deadline: Instant) -> Option<Value> {
    let mut input = Vec::new();
    while let Ok(chunk) = chunks.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        let available = STDIN_LIMIT - input.len();
        input.extend_from_slice(&chunk[..chunk.len().min(available)]);
        if let Some(payload) = parse_object(&input) {
            return Some(payload);
        }
        if input.len() == STDIN_LIMIT || Instant::now() >= deadline {
            break;
        }
    }
    None
}

fn read_payload() -> Option<Value> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return None;
    }
    let deadline = Instant::now() + STDIN_TIMEOUT;
    let (tx, rx) = mpsc::channel();
    // Dropping the receiver is enough: a parent can keep its pipe open after sending JSON.
    std::thread::Builder::new()
        .spawn(move || {
            let mut stdin = stdin.lock();
            let mut chunk = [0; 8192];
            let mut remaining = STDIN_LIMIT;
            while remaining > 0 {
                let limit = remaining.min(chunk.len());
                match stdin.read(&mut chunk[..limit]) {
                    Ok(0) => break,
                    Ok(count) => {
                        remaining -= count;
                        if tx.send(chunk[..count].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
        .ok()?;
    receive_payload(rx, deadline)
}

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn home_dir() -> Option<PathBuf> {
    env_path("USERPROFILE").or_else(|| env_path("HOME"))
}

fn read_json(path: &Path) -> Option<Value> {
    parse_json(&fs::read_to_string(path).ok()?).ok()
}

fn active_account() -> Option<String> {
    if std::env::var_os("WIRETOK_USE_GEMINI_CLI_EMAIL").as_deref() != Some(OsStr::new("1")) {
        return None;
    }
    let accounts = read_json(&home_dir()?.join(".gemini/google_accounts.json"))?;
    accounts["active"]
        .as_str()
        .map(str::trim)
        .filter(|active| !active.is_empty())
        .map(str::to_owned)
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn utc_timestamp(ts_ms: u64) -> String {
    let seconds = ts_ms / 1000;
    // Convert days since the Unix epoch to a Gregorian date using 400-year eras.
    let days = (seconds / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = era * 400 + year_of_era + i64::from(month <= 2);
    let (hour, minute, second) = (seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
    let millisecond = ts_ms % 1000;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millisecond:03}Z")
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Event<'a> {
    ts: String,
    ts_ms: u64,
    hook_event_name: &'a str,
    conversation_id: &'a str,
    workspace_paths: &'a [Value],
    cwd: &'a str,
    transcript_path: &'a str,
    model_name: &'a str,
    step_idx: Option<i64>,
    invocation_num: Option<i64>,
    initial_num_steps: Option<i64>,
    execution_num: Option<i64>,
    termination_reason: Option<&'a str>,
    tool_name: Option<&'a str>,
    tool_call_id: Option<&'a str>,
    tool_error: bool,
    active_account: Option<&'a str>,
}

fn event_number(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_f64().map(|number| number as i64))
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|n| n != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

impl<'a> Event<'a> {
    fn new(payload: &'a Value, active_account: Option<&'a str>, now: u64) -> Self {
        let hook_event_name = payload["hookEventName"].as_str().unwrap_or_default();
        let tool_call = if matches!(hook_event_name, "PreToolUse" | "PostToolUse") {
            &payload["toolCall"]
        } else {
            &Value::Null
        };
        Self {
            ts: utc_timestamp(now),
            ts_ms: now,
            hook_event_name,
            conversation_id: payload["conversationId"].as_str().unwrap_or_default(),
            workspace_paths: payload["workspacePaths"]
                .as_array()
                .map_or(&[], Vec::as_slice),
            cwd: payload["cwd"].as_str().unwrap_or_default(),
            transcript_path: payload["transcriptPath"].as_str().unwrap_or_default(),
            model_name: payload["modelName"].as_str().unwrap_or_default(),
            step_idx: event_number(&payload["stepIdx"]),
            invocation_num: event_number(&payload["invocationNum"]),
            initial_num_steps: event_number(&payload["initialNumSteps"]),
            execution_num: event_number(&payload["executionNum"]),
            termination_reason: payload["terminationReason"].as_str(),
            tool_name: tool_call["name"].as_str(),
            tool_call_id: tool_call["id"].as_str(),
            tool_error: truthy(&payload["error"]),
            active_account,
        }
    }
}

fn append_line(path: &Path, value: &impl Serialize) -> io::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(&line)
}

#[derive(Default)]
struct TranscriptContext {
    planner_step: Option<f64>,
    context_tokens: f64,
    model: String,
    checkpoint_step: Option<f64>,
}

fn js_trim(text: &str) -> &str {
    text.trim_matches(|ch: char| ch == '\u{feff}' || (ch.is_whitespace() && ch != '\u{0085}'))
}

// Policy and transcript fields historically use JavaScript Number() conversion.
fn as_number(value: &Value) -> Option<f64> {
    fn parse(text: &str) -> Option<f64> {
        let text = js_trim(text);
        if text.is_empty() {
            return Some(0.0);
        }
        if let Some(prefix) = text.get(..2) {
            let radix = match prefix {
                "0x" | "0X" => 16,
                "0o" | "0O" => 8,
                "0b" | "0B" => 2,
                _ => 0,
            };
            if radix != 0 {
                let digits = &text[2..];
                if digits.is_empty() {
                    return None;
                }
                return digits.chars().try_fold(0.0, |value, digit| {
                    Some(value * f64::from(radix) + f64::from(digit.to_digit(radix)?))
                });
            }
        }
        let (sign, unsigned) = match text.as_bytes().first() {
            Some(b'-') => ("-", &text[1..]),
            Some(b'+') => ("", &text[1..]),
            _ => ("", text),
        };
        // Normalize JS's decimal shorthand to a JSON number (e.g. +01. -> 1.0).
        if !unsigned
            .as_bytes()
            .first()
            .is_some_and(|c| c.is_ascii_digit() || *c == b'.')
        {
            return None;
        }
        let integer_len = unsigned.bytes().take_while(u8::is_ascii_digit).count();
        let integer = unsigned[..integer_len].trim_start_matches('0');
        let rest = &unsigned[integer_len..];
        let insert_zero = rest.strip_prefix('.').is_some_and(|after| {
            after
                .as_bytes()
                .first()
                .is_none_or(|c| matches!(c, b'e' | b'E'))
        });
        if integer_len == 0 && (rest == "." || insert_zero) {
            return None;
        }
        let integer = if integer.is_empty() { "0" } else { integer };
        let decimal = if insert_zero {
            format!("{sign}{integer}.0{}", &rest[1..])
        } else {
            format!("{sign}{integer}{rest}")
        };
        parse_json(&decimal).ok()?.as_f64()
    }

    match value {
        Value::Bool(flag) => Some(f64::from(u8::from(*flag))),
        Value::Null => Some(0.0),
        Value::String(text) => parse(text),
        Value::Array(values) => match values.as_slice() {
            [] | [Value::Null] => Some(0.0),
            [Value::Number(n)] => n.as_f64(),
            [Value::String(text)] => parse(text),
            [inner @ Value::Array(_)] => as_number(inner),
            _ => None,
        },
        _ => value.as_f64(),
    }
    .filter(|n| n.is_finite())
}

fn parse_transcript(text: &str) -> TranscriptContext {
    let mut tail = TranscriptContext::default();
    for line in text.lines() {
        if !line.contains("\"PLANNER_RESPONSE\"") && !line.contains("\"CHECKPOINT\"") {
            continue;
        }
        let Ok(obj) = parse_json(line) else { continue };
        let step = obj.get("step_index").and_then(as_number);
        match obj["type"].as_str() {
            Some("CHECKPOINT") => {
                tail.checkpoint_step =
                    Some(step.unwrap_or_else(|| tail.checkpoint_step.unwrap_or(-1.0) + 1.0));
            }
            Some("PLANNER_RESPONSE") => {
                let tokens = as_number(&obj["input_tokens"]).unwrap_or_default()
                    + as_number(&obj["cache_read_tokens"]).unwrap_or_default();
                if tokens.is_finite() && tokens > 0.0 {
                    tail.planner_step = step;
                    tail.context_tokens = tokens;
                    if let Some(model) =
                        obj["model"].as_str().map(js_trim).filter(|s| !s.is_empty())
                    {
                        model.clone_into(&mut tail.model);
                    }
                }
            }
            _ => {}
        }
    }
    tail
}

fn strip_windows_prefix(path: &str) -> std::borrow::Cow<'_, str> {
    if path
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"\\?\UNC\"))
    {
        return format!(r"\\{}", &path[8..]).into();
    }
    path.strip_prefix(r"\\?\").unwrap_or(path).into()
}

fn read_transcript(path: &str) -> Option<(PathBuf, TranscriptContext)> {
    let path = js_trim(path);
    if path.is_empty() {
        return None;
    }
    let canonical = fs::canonicalize(strip_windows_prefix(path).as_ref()).ok()?;
    let name = canonical.file_name()?.to_string_lossy();
    if !name
        .get(name.len().checked_sub(6)?..)?
        .eq_ignore_ascii_case(".jsonl")
    {
        return None;
    }
    let metadata = canonical.metadata().ok()?;
    if !metadata.is_file() || metadata.len() == 0 {
        return None;
    }
    let mut file = File::open(&canonical).ok()?;
    let size = file.metadata().ok()?.len();
    let mut buffer = Vec::new();
    let mut tail = TranscriptContext::default();
    for limit in [64 * 1024, 256 * 1024, 1024 * 1024] {
        let offset = size.saturating_sub(limit);
        file.seek(SeekFrom::Start(offset)).ok()?;
        buffer.resize((size - offset) as usize, 0);
        file.read_exact(&mut buffer).ok()?;
        let start = if offset > 0 {
            buffer
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(0, |index| index + 1)
        } else {
            0
        };
        tail = parse_transcript(&String::from_utf8_lossy(&buffer[start..]));
        if tail.context_tokens > 0.0 || tail.checkpoint_step.is_some() || offset == 0 {
            break;
        }
    }
    Some((canonical, tail))
}

fn members_list_subagent(path: &Path, conversation_id: &str) -> bool {
    fn matches(member: &Value, conversation_id: &str) -> bool {
        member["conversation_id"].as_str() == Some(conversation_id)
            && !member["role"]
                .as_str()
                .unwrap_or_default()
                .eq_ignore_ascii_case("coordinator")
    }
    let Some(data) = read_json(path) else {
        return false;
    };
    match &data["members"] {
        Value::Object(members) => members
            .values()
            .any(|member| matches(member, conversation_id)),
        Value::Array(members) => members
            .iter()
            .any(|member| matches(member, conversation_id)),
        _ => false,
    }
}

fn is_subagent(payload: &Value, conv_id: &str, transcript: &Path) -> bool {
    if ["isSubagent", "is_subagent"]
        .iter()
        .any(|key| payload[key].as_bool() == Some(true))
        || ["parentConversationId", "parent_conversation_id"]
            .iter()
            .any(|key| {
                payload[key]
                    .as_str()
                    .is_some_and(|id| !js_trim(id).is_empty())
            })
    {
        return true;
    }
    if conv_id.is_empty() {
        return false;
    }
    let Some(system) = transcript.parent().and_then(Path::parent) else {
        return false;
    };
    if members_list_subagent(&system.join("swarm/members.json"), conv_id) {
        return true;
    }
    let Some(brain) = system.parent().and_then(Path::parent) else {
        return false;
    };
    if !brain
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("brain"))
    {
        return false;
    }
    fs::read_dir(brain)
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| {
            entry.file_name() != OsStr::new(conv_id)
                && entry.file_type().is_ok_and(|kind| kind.is_dir())
                && members_list_subagent(
                    &entry.path().join(".system_generated/swarm/members.json"),
                    conv_id,
                )
        })
}

fn normalize_model_slug(raw: &str) -> String {
    const EFFORTS: [&str; 6] = ["xhigh", "high", "medium", "low", "minimal", "max"];
    let model = js_trim(raw)
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut slug = String::new();
    let mut chars = model.chars();
    while let Some(c) = chars.next() {
        if c == '(' {
            let rest = chars.as_str();
            if let Some(after) = EFFORTS
                .iter()
                .find_map(|effort| rest.strip_prefix(effort)?.strip_prefix(')'))
            {
                chars = after.chars();
                continue;
            }
        }
        // These are the only non-ASCII lowercase mappings with an ASCII letter.
        let c = match c {
            '\u{0130}' => 'i',
            '\u{212a}' => 'k',
            _ => c,
        };
        if (c == '-' || c == '\u{feff}' || (c.is_whitespace() && c != '\u{0085}'))
            && !slug.is_empty()
            && !slug.ends_with('-')
        {
            slug.push('-');
        } else if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_') {
            slug.push(c);
        }
    }
    if slug.ends_with('-') {
        slug.pop();
    }
    for effort in EFFORTS {
        if let Some(stem) = slug
            .strip_suffix(effort)
            .and_then(|stem| stem.strip_suffix('-'))
        {
            slug.truncate(stem.len());
            break;
        }
    }
    slug
}

fn safe_key(key: &str) -> bool {
    !matches!(key, "" | "__proto__" | "constructor" | "prototype")
}

fn resolve_target<'a>(targets: &'a Value, model: &str) -> Option<(f64, &'a str)> {
    let mut best = None;
    let mut best_rank = (0, 0);
    let mut best_key = "";
    for (key, value) in targets.as_object()? {
        let raw_rule = js_trim(key);
        let mut rule = raw_rule.to_ascii_lowercase();
        if rule.contains('\u{212a}') {
            rule = rule.replace('\u{212a}', "k");
        }
        if !safe_key(&rule) {
            continue;
        }
        let Some(tokens) = as_number(value).filter(|n| *n > 0.0) else {
            continue;
        };
        let rank = if let Some(scoped) = rule.strip_prefix("antigravity:") {
            if scoped == "*" {
                (4, 0)
            } else if !model.is_empty() && scoped == model {
                (6, 0)
            } else if let Some(prefix) = scoped
                .strip_suffix('*')
                .filter(|p| !p.is_empty() && model.starts_with(p))
            {
                (5, prefix.len())
            } else {
                continue;
            }
        } else if rule == "*" {
            (1, 0)
        } else if !model.is_empty() && rule == model {
            (3, 0)
        } else if let Some(prefix) = rule
            .strip_suffix('*')
            .filter(|p| !p.contains(':') && model.starts_with(p))
        {
            (2, prefix.len())
        } else {
            continue;
        };
        // Case and whitespace can make different JSON keys normalize to the same rule.
        if rank > best_rank || (rank == best_rank && key.as_str() < best_key) {
            best_rank = rank;
            best_key = key;
            best = Some((tokens.round(), raw_rule));
        }
    }
    best
}

fn is_compact_command(input: &str) -> bool {
    let input = js_trim(input);
    input
        .get(..8)
        .is_some_and(|word| word.eq_ignore_ascii_case("/compact"))
        && !input
            .as_bytes()
            .get(8)
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn write_state(path: &Path, state: &Value, now: u64) -> io::Result<()> {
    let tmp = path.with_extension(format!("json.{}.{now}.tmp", std::process::id()));
    let bytes = serde_json::to_vec(state)?;
    let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let written = file.write_all(&bytes);
    drop(file);
    let result = written.and_then(|()| {
        for _ in 0..3 {
            match fs::rename(&tmp, path) {
                Ok(()) => return Ok(()),
                Err(e) if cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                    continue
                }
                Err(_) => break,
            }
        }
        fs::copy(&tmp, path).map(|_| ())
    });
    let _ = fs::remove_file(tmp);
    result
}

fn claim_cooldown(
    data: &Path,
    conv_id: &str,
    checkpoint: f64,
    now: u64,
    cooldown_ms: f64,
) -> Option<()> {
    // Lock a separate file so replacing the state does not release another process's lock.
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(data.join("compact-state.lock"))
        .ok()?;
    lock.try_lock().ok()?;
    let state_path = data.join("compact-state.json");
    let mut state = match read_json(&state_path) {
        Some(Value::Object(entries)) => entries,
        _ => serde_json::Map::new(),
    };
    state.retain(|key, entry| {
        safe_key(key)
            && entry["lastFiredMs"]
                .as_f64()
                .is_some_and(|fired| now as f64 - fired <= STATE_TTL_MS as f64)
    });
    let key = if safe_key(conv_id) {
        conv_id
    } else {
        "default"
    };
    if state.get(key).is_some_and(|entry| {
        entry["lastCheckpointStep"].as_f64() == Some(checkpoint)
            && entry["lastFiredMs"]
                .as_f64()
                .is_some_and(|fired| (now as f64 - fired) < cooldown_ms)
    }) {
        return None;
    }
    let mut entry = serde_json::Map::new();
    entry.insert("lastCheckpointStep".to_owned(), Value::from(checkpoint));
    entry.insert("lastFiredMs".to_owned(), Value::from(now));
    state.insert(key.to_owned(), Value::Object(entry));
    write_state(&state_path, &Value::Object(state), now).ok()
}

fn format_tokens(tokens: f64) -> String {
    let (divisor, scale, suffix) = if tokens >= 1_000_000.0 {
        (1_000_000.0, 100.0, "M")
    } else if tokens >= 1000.0 {
        (1000.0, 10.0, "K")
    } else {
        return (tokens.round() as u64).to_string();
    };
    let units = tokens / divisor;
    let lower = (units * scale).floor();
    // JS toFixed rounds ties upward, using the actual value of the input double.
    let scaled = lower + f64::from(units.mul_add(scale, -lower - 0.5) >= 0.0);
    if scaled >= u64::MAX as f64 {
        return serde_json::Number::from_f64(scaled / scale)
            .map_or_else(String::new, |number| format!("{number}{suffix}"));
    }
    let (scaled, scale) = (scaled as u64, scale as u64);
    let (integer, fraction) = (scaled / scale, scaled % scale);
    if fraction == 0 {
        format!("{integer}{suffix}")
    } else if scale == 10 {
        format!("{integer}.{fraction}{suffix}")
    } else if fraction % 10 == 0 {
        format!("{integer}.{}{suffix}", fraction / 10)
    } else {
        format!("{integer}.{fraction:02}{suffix}")
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CompactAudit<'a> {
    ts: &'a str,
    ts_ms: u64,
    hook_event_name: &'static str,
    conversation_id: &'a str,
    model_name: &'a str,
    #[serde(rename = "compact_action")]
    action: &'a str,
    #[serde(rename = "used_tokens")]
    used_tokens: f64,
    #[serde(rename = "target_tokens")]
    target_tokens: f64,
    #[serde(rename = "matched_rule")]
    matched_rule: &'a str,
}

fn evaluate_policy(payload: &Value, event: &Event<'_>, data: &Path, log: &Path) -> Option<String> {
    let is_post = match event.hook_event_name {
        "PreInvocation" => false,
        "PostInvocation" => true,
        _ => return None,
    };
    let policy = read_json(&data.join("compact-policy.json"))?;
    let cfg = &policy["agy_compact_hook"];
    let mode = cfg["mode"]
        .as_str()
        .map(js_trim)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !matches!(mode.as_str(), "notify" | "gate" | "auto_inject") || (is_post && mode != "notify")
    {
        return None;
    }
    if !is_post
        && payload["lastUserInput"]
            .as_str()
            .is_some_and(is_compact_command)
    {
        return None;
    }
    let (path, tail) = read_transcript(event.transcript_path)?;
    if tail.context_tokens <= 0.0
        || tail
            .checkpoint_step
            .is_some_and(|cp| tail.planner_step.is_none_or(|step| cp > step))
        || (cfg["skip_subagents"].as_bool() != Some(false)
            && is_subagent(payload, event.conversation_id, &path))
    {
        return None;
    }
    let raw_model = if event.model_name.is_empty() {
        &tail.model
    } else {
        event.model_name
    };
    let model = normalize_model_slug(raw_model);
    let (target, rule) = resolve_target(&policy["compact_targets"], &model)?;
    if tail.context_tokens < target {
        return None;
    }
    let cooldown = cfg
        .get("cooldown_minutes")
        .and_then(as_number)
        .unwrap_or(10.0)
        .clamp(1.0, 1440.0);
    claim_cooldown(
        data,
        event.conversation_id,
        tail.checkpoint_step.unwrap_or(-1.0),
        event.ts_ms,
        cooldown * 60_000.0,
    )?;
    append_line(
        log,
        &CompactAudit {
            ts: &event.ts,
            ts_ms: event.ts_ms,
            hook_event_name: "CompactPolicyTrigger",
            conversation_id: event.conversation_id,
            model_name: event.model_name,
            action: if is_post { "notify_post" } else { &mode },
            used_tokens: tail.context_tokens,
            target_tokens: target,
            matched_rule: rule,
        },
    )
    .ok()?;
    if mode == "auto_inject" {
        return Some("{\"injectSteps\":[{\"userMessage\":\"/compact\"}]}\n".to_owned());
    }
    let used = format_tokens(tail.context_tokens);
    let target = format_tokens(target);
    let label = if model.is_empty() {
        "active-model"
    } else {
        &model
    };
    if mode == "gate" {
        let message = format!("Wiretok budget pause: context reached {used} / {target} ({label}). Send /compact to summarize and continue, or raise the limit in Wiretok Settings.");
        let encoded = serde_json::to_string(&message).ok()?;
        Some(format!("{{\"injectSteps\":[{{\"errorMessage\":{{\"userMessage\":{encoded}}}}}],\"terminationBehavior\":\"terminate\"}}\n"))
    } else {
        let message = format!("**Wiretok Context Budget:** `{used}` / `{target}` (`{label}`). Send `/compact` to compact now.");
        let encoded = serde_json::to_string(&message).ok()?;
        Some(format!("{{\"injectSteps\":[{{\"systemMessage\":{{\"systemMessage\":\"\",\"metadata\":{{\"user_markdown\":{encoded}}}}}}}]}}\n"))
    }
}

fn hook_output(payload: &Value, data: Option<&Path>, account: Option<&str>, now: u64) -> String {
    let event = Event::new(payload, account, now);
    let default = match event.hook_event_name {
        "PreToolUse" | "Stop" => ALLOW,
        _ => EMPTY,
    };
    if let Some(data) = data {
        let log = data.join("hook_events.jsonl");
        let logged = match append_line(&log, &event) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(data).and_then(|()| append_line(&log, &event))
            }
            result => result,
        };
        if logged.is_ok() {
            if let Some(output) = evaluate_policy(payload, &event, data, &log) {
                return output;
            }
        }
    }
    default.to_owned()
}

fn main() -> std::process::ExitCode {
    let arg = std::env::args_os().nth(1);
    let (output, exit) = match arg.as_deref().and_then(OsStr::to_str) {
        Some("-V" | "--version") => (format!("wiretok-hook {VERSION}\n"), std::process::ExitCode::SUCCESS),
        Some("-h" | "--help") => (
            "Usage: wiretok-hook [--self-test | --version | --help]\nReads a lifecycle event from stdin and writes the hook response to stdout.\n".to_owned(),
            std::process::ExitCode::SUCCESS,
        ),
        Some("--self-test") if self_test::run().is_some() => (
            format!("{{\"ok\":true,\"self_test\":\"passed\",\"version\":\"{VERSION}\"}}\n"),
            std::process::ExitCode::SUCCESS,
        ),
        Some("--self-test") => ("{\"ok\":false,\"self_test\":\"failed\"}\n".to_owned(), std::process::ExitCode::FAILURE),
        _ => {
            let payload = read_payload().unwrap_or_default();
            let data = env_path("WIRETOK_DATA_DIR").or_else(|| home_dir().map(|home| home.join(".wiretok")));
            (hook_output(&payload, data.as_deref(), active_account().as_deref(), epoch_ms()), std::process::ExitCode::SUCCESS)
        }
    };
    let _ = io::stdout().write_all(output.as_bytes());
    exit
}

mod self_test {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(super) const NOW: u64 = 1_796_653_355_123;
    const PLANNER: &str = "{\"type\":\"PLANNER_RESPONSE\",\"step_index\":4,\"input_tokens\":1000,\"cache_read_tokens\":250,\"model\":\"namespace/sample-4 (high)\"}\n";
    const NOTIFY: &str =
        "**Wiretok Context Budget:** `1.3K` / `1K` (`sample-4`). Send `/compact` to compact now.";
    const GATE: &str = "Wiretok budget pause: context reached 1.3K / 1K (sample-4). Send /compact to summarize and continue, or raise the limit in Wiretok Settings.";
    const INJECT: &str = "{\"injectSteps\":[{\"userMessage\":\"/compact\"}]}\n";

    pub(super) struct Sandbox {
        pub dir: PathBuf,
        pub transcript: PathBuf,
    }

    impl Sandbox {
        pub fn new() -> Option<Self> {
            static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "wiretok-hook-{}-{}-{}",
                std::process::id(),
                epoch_ms(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&dir).ok()?;
            let transcript = dir.join("brain/example/.system_generated/logs/transcript.JSONL");
            let sandbox = Self { dir, transcript };
            fs::create_dir_all(sandbox.transcript.parent()?).ok()?;
            fs::write(&sandbox.transcript, PLANNER).ok()?;
            Some(sandbox)
        }

        pub(super) fn policy(&self, mode: &str) -> Option<()> {
            let policy = format!("\u{feff}{{\"agy_compact_hook\":{{\"mode\":\"{mode}\"}},\"compact_targets\":{{\"antigravity:sample-*\":1000}}}}");
            fs::write(self.dir.join("compact-policy.json"), policy).ok()
        }

        pub(super) fn payload(&self, event: &str, conversation: &str) -> Value {
            let mut payload = serde_json::Map::new();
            payload.insert("hookEventName".to_owned(), Value::from(event));
            payload.insert("conversationId".to_owned(), Value::from(conversation));
            payload.insert(
                "transcriptPath".to_owned(),
                Value::from(self.transcript.to_string_lossy().into_owned()),
            );
            Value::Object(payload)
        }

        pub(super) fn invoke(&self, payload: &Value) -> String {
            hook_output(payload, Some(&self.dir), None, NOW)
        }

        fn log(&self) -> Option<String> {
            fs::read_to_string(self.dir.join("hook_events.jsonl")).ok()
        }

        fn extend_transcript(&self, line: &[u8]) -> Option<()> {
            OpenOptions::new()
                .append(true)
                .open(&self.transcript)
                .ok()?
                .write_all(line)
                .ok()
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    pub(super) fn lifecycle() -> Option<()> {
        let sandbox = Sandbox::new()?;
        sandbox.policy("gate")?;
        let events = [
            "SessionStart",
            "PreInvocation",
            "PreToolUse",
            "PostToolUse",
            "PostInvocation",
            "Stop",
        ];
        let expected = [EMPTY, EMPTY, ALLOW, EMPTY, EMPTY, ALLOW];
        for (event, expected) in events.into_iter().zip(expected) {
            let payload = format!(
                "\u{feff}{{\"hookEventName\":\"{event}\",\"stepIdx\":7,\"workspacePaths\":[\"project\"],\"toolCall\":{{\"name\":\"read\",\"id\":\"call-1\",\"args\":{{\"data\":\"private-arguments\"}}}},\"error\":\"private-error\",\"lastUserInput\":\"private-prompt\"}}",
            );
            let parsed = parse_object(payload.as_bytes())?;
            if sandbox.invoke(&parsed) != expected {
                return None;
            }
        }
        let log = sandbox.log()?;
        let mut lines = log.lines();
        for (i, name) in events.into_iter().enumerate() {
            let entry = parse_json(lines.next()?).ok()?;
            let (tool, call) = if i == 2 || i == 3 {
                (Some("read"), Some("call-1"))
            } else {
                (None, None)
            };
            if entry["hookEventName"] != name
                || entry["stepIdx"] != 7
                || entry["ts"] != "2026-12-07T14:22:35.123Z"
                || entry["tsMs"] != NOW
                || entry["workspacePaths"][0] != "project"
                || entry["conversationId"] != ""
                || !entry["activeAccount"].is_null()
                || !entry["executionNum"].is_null()
                || entry["toolName"].as_str() != tool
                || entry["toolCallId"].as_str() != call
                || entry["toolError"] != true
            {
                return None;
            }
        }
        (lines.next().is_none() && !log.contains("private-")).then_some(())
    }

    pub(super) fn modes() -> Option<()> {
        let sandbox = Sandbox::new()?;
        let notify = ["{\"injectSteps\":[{\"systemMessage\":{\"systemMessage\":\"\",\"metadata\":{\"user_markdown\":\"", NOTIFY, "\"}}}]}\n"].concat();
        let gate = [
            "{\"injectSteps\":[{\"errorMessage\":{\"userMessage\":\"",
            GATE,
            "\"}}],\"terminationBehavior\":\"terminate\"}\n",
        ]
        .concat();
        for (mode, expected) in [
            ("off", EMPTY),
            ("notify", &notify),
            ("gate", &gate),
            ("auto_inject", INJECT),
        ] {
            sandbox.policy(mode)?;
            let pre = sandbox.invoke(&sandbox.payload("PreInvocation", mode));
            let post = sandbox.invoke(&sandbox.payload("PostInvocation", &format!("{mode}-post")));
            let expected_post = if mode == "notify" {
                notify.as_str()
            } else {
                EMPTY
            };
            if pre != expected || post != expected_post {
                return None;
            }
        }
        let log = sandbox.log()?;
        let mut audit = log
            .lines()
            .filter_map(|line| parse_json(line).ok())
            .filter(|entry| entry["hookEventName"] == "CompactPolicyTrigger");
        for action in ["notify", "notify_post", "gate", "auto_inject"] {
            let entry = audit.next()?;
            if entry["compact_action"] != action
                || entry["used_tokens"].as_f64() != Some(1250.0)
                || entry["target_tokens"].as_f64() != Some(1000.0)
                || entry["matched_rule"] != "antigravity:sample-*"
            {
                return None;
            }
        }
        audit.next().is_none().then_some(())
    }

    pub(super) fn suppression() -> Option<()> {
        let sandbox = Sandbox::new()?;
        sandbox.policy("auto_inject")?;
        let mut payload = sandbox.payload("PreInvocation", "example");
        payload["lastUserInput"] = Value::from(" \t/CoMpAcT now");
        if sandbox.invoke(&payload) != EMPTY {
            return None;
        }
        payload["lastUserInput"] = Value::from("/compaction");
        if sandbox.invoke(&payload) != INJECT {
            return None;
        }
        for (key, value) in [
            ("isSubagent", Value::Bool(true)),
            ("is_subagent", Value::Bool(true)),
            ("parentConversationId", Value::from("parent")),
            ("parent_conversation_id", Value::from("parent")),
        ] {
            let mut worker = sandbox.payload("PreInvocation", "worker");
            worker[key] = value;
            if sandbox.invoke(&worker) != EMPTY {
                return None;
            }
        }
        let swarm = sandbox.dir.join("brain/other/.system_generated/swarm");
        fs::create_dir_all(&swarm).ok()?;
        let membership = "\u{feff}{\"members\":[{\"conversation_id\":\"worker\",\"role\":\"worker\"},{\"conversation_id\":\"leader\",\"role\":\"Coordinator\"}]}";
        fs::write(swarm.join("members.json"), membership).ok()?;
        if sandbox.invoke(&sandbox.payload("PreInvocation", "worker")) != EMPTY
            || sandbox.invoke(&sandbox.payload("PreInvocation", "leader")) == EMPTY
        {
            return None;
        }
        sandbox.extend_transcript(b"{\"type\":\"CHECKPOINT\",\"step_index\":5}\n")?;
        (sandbox.invoke(&sandbox.payload("PreInvocation", "checkpoint")) == EMPTY).then_some(())
    }

    pub(super) fn progressive_tail() -> Option<()> {
        let sandbox = Sandbox::new()?;
        sandbox.policy("notify")?;
        let mut padding = vec![b' '; 275 * 1024];
        padding.push(b'\n');
        sandbox.extend_transcript(&padding)?;
        let output = parse_json(&sandbox.invoke(&sandbox.payload("PreInvocation", "tail"))).ok()?;
        (output["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"] == NOTIFY)
            .then_some(())
    }

    pub(super) fn run() -> Option<()> {
        lifecycle()?;
        modes()?;
        suppression()?;
        progressive_tail()
    }
}

#[cfg(test)]
mod tests {
    use super::self_test::{Sandbox, NOW};
    use super::*;
    use serde_json::json;

    #[test]
    fn lifecycle_stdout_bom_and_telemetry_redaction() {
        assert_eq!(self_test::lifecycle(), Some(()));
    }

    #[test]
    fn compact_modes_and_post_invocation_audit() {
        assert_eq!(self_test::modes(), Some(()));
    }

    #[test]
    fn compact_command_checkpoints_and_subagents_are_suppressed() {
        assert_eq!(self_test::suppression(), Some(()));
    }

    #[test]
    fn tail_reaches_planner_response_beyond_two_windows() {
        assert_eq!(self_test::progressive_tail(), Some(()));
    }

    #[test]
    fn complete_json_resolves_while_sender_remains_open() {
        let (tx, rx) = mpsc::channel();
        tx.send(b"\xef\xbb".to_vec()).unwrap();
        tx.send(b"\xbf{\"hookEventName\":\"Stop\"".to_vec())
            .unwrap();
        tx.send(b"}\r\n".to_vec()).unwrap();
        let started = Instant::now();
        assert_eq!(
            receive_payload(rx, started + STDIN_TIMEOUT),
            Some(json!({ "hookEventName": "Stop" }))
        );
        assert!(started.elapsed() < STDIN_TIMEOUT);
        assert!(tx.send(Vec::new()).is_err());
    }

    #[test]
    fn bounded_input_and_malformed_json_fail_open() {
        let (tx, rx) = mpsc::channel();
        let mut too_long = vec![b' '; STDIN_LIMIT];
        too_long.extend_from_slice(b"{\"hookEventName\":\"Stop\"}");
        tx.send(too_long).unwrap();
        assert_eq!(receive_payload(rx, Instant::now() + STDIN_TIMEOUT), None);
        assert_eq!(parse_object(b"{\"hookEventName\":\"Stop\""), None);
        assert_eq!(hook_output(&Value::Null, None, None, NOW), EMPTY);
    }

    #[test]
    fn routing_remains_safe_when_ignored_fields_exceed_value_limits() {
        let stop = parse_object(b"{\"hookEventName\":\"Stop\",\"stepIdx\":1e400}").unwrap();
        assert_eq!(hook_output(&stop, None, None, NOW), ALLOW);
        let input = format!(
            "{{\"hookEventName\":\"PreToolUse\",\"toolCall\":{{\"args\":{}0{}}}}}",
            "[".repeat(150),
            "]".repeat(150)
        );
        let tool = parse_object(input.as_bytes()).unwrap();
        assert_eq!(hook_output(&tool, None, None, NOW), ALLOW);
        assert!(parse_object(b"{\"hookEventName\":\"Stop\",\"missing\":}").is_none());
    }

    #[test]
    fn exactly_dot_jsonl_is_a_valid_transcript_filename() {
        let sandbox = Sandbox::new().unwrap();
        let path = sandbox.dir.join(".jsonl");
        fs::copy(&sandbox.transcript, &path).unwrap();
        let (_, tail) = read_transcript(path.to_str().unwrap()).unwrap();
        assert_eq!(tail.context_tokens, 1250.0);
    }

    #[test]
    fn model_target_precedence_uses_scope_longest_prefix_and_sanitization() {
        let rules = [
            ("antigravity:sample-4", 6000),
            ("antigravity:sample-*", 5000),
            ("antigravity:s*", 4000),
            ("antigravity:*", 3000),
            ("sample-4", 2000),
            ("sample-*", 1500),
            ("s*", 1200),
            ("*", 1000),
        ];
        let mut targets = json!({"constructor":12, " __proto__ ":30, "PROTOTYPE":40, " ":100, "antigravity:unrelated*":30});
        let slug = normalize_model_slug(" NAMESPACE/Sample --- 4 ! (HIGH)-xhigh ");
        assert_eq!(slug, "sample-4");
        for (rule, tokens) in rules {
            targets[rule] = json!(tokens);
        }
        for (rule, tokens) in rules {
            assert_eq!(
                resolve_target(&targets, &slug),
                Some((f64::from(tokens), rule))
            );
            targets.as_object_mut().unwrap().remove(rule);
        }
        assert_eq!(resolve_target(&targets, "constructor"), None);
        assert_eq!(resolve_target(&targets, "__proto__"), None);
        assert_eq!(resolve_target(&targets, "prototype"), None);
        assert_eq!(resolve_target(&targets, ""), None);
        assert_eq!(
            resolve_target(&json!({"antigravity:*":-1,"*":"2e3"}), &slug),
            Some((2000.0, "*"))
        );
        assert_eq!(
            resolve_target(
                &json!({"antigravity:sample-4":2000,"antigravity:Sample-4":1000}),
                &slug
            ),
            Some((1000.0, "antigravity:Sample-4"))
        );
    }

    #[test]
    fn cooldown_survives_reads_is_checkpoint_scoped_and_prunes_expired_entries() {
        let sandbox = Sandbox::new().unwrap();
        let data = &sandbox.dir;
        let state_path = data.join("compact-state.json");
        fs::write(
            &state_path,
            format!(
                "\u{feff}{{\"old\":{{\"lastCheckpointStep\":0,\"lastFiredMs\":{}}}}}",
                NOW - STATE_TTL_MS - 1
            ),
        )
        .unwrap();
        assert_eq!(
            claim_cooldown(data, "example", 0.0, NOW, 60_000.0),
            Some(())
        );
        assert_eq!(
            claim_cooldown(data, "example", 0.0, NOW + 1, 60_000.0),
            None
        );
        assert_eq!(
            claim_cooldown(data, "other", 0.0, NOW + 1, 60_000.0),
            Some(())
        );
        assert_eq!(
            claim_cooldown(data, "example", 4.0, NOW + 1, 60_000.0),
            Some(())
        );
        assert_eq!(
            claim_cooldown(data, "example", 4.0, NOW + 60_001, 60_000.0),
            Some(())
        );
        let state = read_json(&state_path).unwrap();
        assert!(state.get("old").is_none());
        assert_eq!(state["example"]["lastCheckpointStep"].as_f64(), Some(4.0));
        assert_eq!(state["other"]["lastFiredMs"], NOW + 1);
        assert!(!fs::read_dir(data)
            .unwrap()
            .any(|entry| entry.unwrap().path().extension() == Some(OsStr::new("tmp"))));
    }

    #[test]
    fn concurrent_invocations_cannot_both_claim_the_same_cooldown() {
        let sandbox = Sandbox::new().unwrap();
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let claim = || {
                barrier.wait();
                claim_cooldown(&sandbox.dir, "example", 0.0, NOW, 60_000.0)
            };
            let first = scope.spawn(claim);
            let second = scope.spawn(claim);
            assert_ne!(first.join().unwrap(), second.join().unwrap());
        });
    }

    #[test]
    fn utc_timestamp_and_windows_prefixes() {
        assert_eq!(utc_timestamp(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(utc_timestamp(951_782_400_009), "2000-02-29T00:00:00.009Z");
        assert_eq!(
            strip_windows_prefix(r"\\?\C:\work\transcript.jsonl"),
            r"C:\work\transcript.jsonl"
        );
        assert_eq!(
            strip_windows_prefix(r"\\?\unc\host\share\transcript.jsonl"),
            r"\\host\share\transcript.jsonl"
        );
    }

    #[test]
    fn storage_failure_preserves_strict_output_and_does_not_gate() {
        let sandbox = Sandbox::new().unwrap();
        sandbox.policy("gate").unwrap();
        let payload = sandbox.payload("PreInvocation", "example");
        fs::create_dir(sandbox.dir.join("compact-state.json")).unwrap();
        assert_eq!(sandbox.invoke(&payload), EMPTY);
        assert_eq!(
            hook_output(
                &json!({"hookEventName":"Stop"}),
                Some(&sandbox.transcript),
                None,
                NOW
            ),
            ALLOW
        );
        assert_eq!(
            hook_output(
                &json!({"hookEventName":"PreToolUse"}),
                Some(&sandbox.transcript),
                None,
                NOW
            ),
            ALLOW
        );
        assert_eq!(
            hook_output(
                &json!({"hookEventName":"PostToolUse"}),
                Some(&sandbox.transcript),
                None,
                NOW
            ),
            EMPTY
        );
    }
}
