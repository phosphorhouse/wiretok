use serde::{Deserialize, Serialize};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub const DEFAULT_PORT: u16 = 19840;
const HEALTH_POLL_INTERVAL: Duration = Duration::from_millis(150);
const STARTUP_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_TIMEOUT: Duration = Duration::from_millis(1500);
const HEALTH_TIMEOUT: Duration = Duration::from_millis(600);
const MIN_NODE_MAJOR: u32 = 22;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthSnapshot {
    pub ok: bool,
    pub service: Option<String>,
    pub version: Option<String>,
    #[serde(rename = "syncPaused", default)]
    pub sync_paused: bool,
    #[serde(rename = "collectionPaused", default)]
    pub collection_paused: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct StartupStatus {
    pub ready: bool,
    pub managed_server: bool,
    pub url: String,
    pub hud_url: String,
    pub title: Option<String>,
    pub hint: Option<String>,
    pub error: Option<String>,
}

impl StartupStatus {
    pub fn pending(port: u16) -> Self {
        Self {
            ready: false,
            managed_server: false,
            url: loopback_url(port, "/"),
            hud_url: loopback_url(port, "/hud.html"),
            title: None,
            hint: None,
            error: None,
        }
    }

    pub fn ready(port: u16, managed_server: bool) -> Self {
        Self {
            ready: true,
            managed_server,
            url: loopback_url(port, "/"),
            hud_url: loopback_url(port, "/hud.html"),
            title: None,
            hint: None,
            error: None,
        }
    }

    pub fn failed(port: u16, title: impl Into<String>, hint: impl Into<String>, error: impl Into<String>) -> Self {
        Self {
            ready: false,
            managed_server: false,
            url: loopback_url(port, "/"),
            hud_url: loopback_url(port, "/hud.html"),
            title: Some(title.into()),
            hint: Some(hint.into()),
            error: Some(error.into()),
        }
    }
}

pub fn configured_port() -> u16 {
    env::var("WIRETOK_PORT")
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p >= 1024)
        .unwrap_or(DEFAULT_PORT)
}

pub fn loopback_url(port: u16, path: &str) -> String {
    let clean = if path.starts_with('/') { path } else { "/" };
    format!("http://127.0.0.1:{port}{clean}")
}

/// Strictly loopback-only HTTP/1.1 request helper (hardcoded 127.0.0.1, zero SSRF surface).
fn loopback_http_request(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout: Duration,
) -> Result<(u16, String), String> {
    if !path.starts_with('/') || path.contains('\r') || path.contains('\n') || path.contains(' ') {
        return Err("Invalid request path".to_string());
    }
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let payload = body.unwrap_or("");
    let origin = format!("http://127.0.0.1:{port}");
    let request = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Origin: {origin}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n\
             {payload}",
            payload.len()
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Origin: {origin}\r\n\
             Connection: close\r\n\r\n"
        )
    };

    stream
        .write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;

    let mut response = Vec::with_capacity(2048);
    let mut buf = [0u8; 4096];
    let max_bytes = 256 * 1024;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if response.len().saturating_add(n) > max_bytes {
                    break;
                }
                response.extend_from_slice(&buf[..n]);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(e) => return Err(e.to_string()),
        }
    }

    let raw = String::from_utf8_lossy(&response);
    let (head, body_part) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .unwrap_or((raw.as_ref(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "Malformed HTTP response from loopback server".to_string())?;

    let decoded_body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked_body(body_part)
    } else {
        body_part.to_string()
    };
    Ok((status, decoded_body))
}

fn decode_chunked_body(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some((size_line, after)) = rest.split_once("\r\n") {
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(hex, 16) else {
            break;
        };
        if len == 0 || after.len() < len {
            break;
        }
        out.push_str(&after[..len]);
        rest = after[len..].strip_prefix("\r\n").unwrap_or("");
    }
    out
}

pub fn parse_wiretok_health(body: &str) -> Option<HealthSnapshot> {
    let parsed: HealthSnapshot = serde_json::from_str(body.trim()).ok()?;
    if parsed.ok && parsed.service.as_deref() == Some("wiretok") {
        Some(parsed)
    } else {
        None
    }
}

pub fn check_health(port: u16) -> Option<HealthSnapshot> {
    let (status, body) = loopback_http_request(port, "GET", "/api/health", None, HEALTH_TIMEOUT).ok()?;
    if status != 200 {
        return None;
    }
    parse_wiretok_health(&body)
}

pub fn post_loopback_json(port: u16, path: &str, json_body: &str) -> Result<String, String> {
    let (status, body) =
        loopback_http_request(port, "POST", path, Some(json_body), HTTP_TIMEOUT)?;
    if (200..300).contains(&status) {
        Ok(body)
    } else {
        Err(format!("HTTP {status} from {path}"))
    }
}

pub fn toggle_sync_pause(port: u16) -> Result<bool, String> {
    let currently_paused = check_health(port)
        .map(|h| h.collection_paused || h.sync_paused)
        .unwrap_or(false);
    let target = if currently_paused {
        "/api/sync/resume"
    } else {
        "/api/sync/pause"
    };
    post_loopback_json(port, target, "{}")?;
    Ok(!currently_paused)
}

pub fn trigger_sync_now(port: u16) -> Result<(), String> {
    post_loopback_json(port, "/api/sync/trigger", "{}")?;
    Ok(())
}

pub fn resolve_data_dir() -> PathBuf {
    if let Ok(custom) = env::var("WIRETOK_DATA_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(profile) = env::var("USERPROFILE") {
            return PathBuf::from(profile).join(".wiretok");
        }
    }
    if let Ok(home) = env::var("HOME") {
        return PathBuf::from(home).join(".wiretok");
    }
    env::temp_dir().join("wiretok")
}

/// Strip the Windows verbatim `\\?\` prefix returned by `fs::canonicalize` so Node.js `realpathSync`
/// never fails with `EISDIR: lstat 'C:'` when launching `src/server/server.mjs`.
pub fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
                return PathBuf::from(format!(r"\\{unc}"));
            }
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                return PathBuf::from(stripped);
            }
        }
    }
    path
}

fn has_server_entry(dir: &Path) -> bool {
    dir.join("src").join("server").join("server.mjs").is_file()
}

pub fn resolve_wiretok_root(resource_dir: Option<&Path>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(home) = env::var("WIRETOK_HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            candidates.push(exe_dir.to_path_buf());
            let mut ancestor = exe_dir;
            for _ in 0..4 {
                if let Some(parent) = ancestor.parent() {
                    candidates.push(parent.to_path_buf());
                    ancestor = parent;
                } else {
                    break;
                }
            }
        }
    }
    if let Some(res) = resource_dir {
        candidates.push(res.to_path_buf());
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd);
    }

    for candidate in candidates {
        if has_server_entry(&candidate) {
            return Some(strip_verbatim_prefix(fs::canonicalize(&candidate).unwrap_or(candidate)));
        }
    }
    None
}

#[derive(Debug, Clone)]
enum NodeRuntime {
    Executable(PathBuf),
    CmdWrapper(PathBuf),
}

fn parse_node_major(version_stdout: &str) -> Option<u32> {
    let cleaned = version_stdout.trim().trim_start_matches('v');
    cleaned.split('.').next()?.parse::<u32>().ok()
}

fn probe_node_version(runtime: &NodeRuntime) -> Option<(u32, String)> {
    let mut cmd = match runtime {
        NodeRuntime::Executable(p) => {
            let mut c = Command::new(p);
            c.arg("--version");
            c
        }
        NodeRuntime::CmdWrapper(p) => {
            #[cfg(windows)]
            {
                let mut c = Command::new("cmd.exe");
                c.args(["/d", "/c"]).arg(p).arg("--version");
                c
            }
            #[cfg(not(windows))]
            {
                let mut c = Command::new(p);
                c.arg("--version");
                c
            }
        }
    };

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let out = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let major = parse_node_major(&text)?;
    Some((major, text))
}

fn find_in_path(names: &[&str]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Some(path_var) = env::var_os("PATH") else {
        return found;
    };
    for dir in env::split_paths(&path_var) {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                found.push(candidate);
            }
        }
    }
    found
}

fn resolve_node_runtime(root_dir: &Path) -> Result<NodeRuntime, String> {
    let mut candidates: Vec<NodeRuntime> = Vec::new();

    if let Ok(explicit) = env::var("WIRETOK_NODE") {
        let p = PathBuf::from(explicit.trim());
        if p.is_file() {
            let is_cmd = p
                .extension()
                .map(|e| {
                    let s = e.to_string_lossy().to_ascii_lowercase();
                    s == "cmd" || s == "bat"
                })
                .unwrap_or(false);
            if is_cmd {
                candidates.push(NodeRuntime::CmdWrapper(p));
            } else {
                candidates.push(NodeRuntime::Executable(p));
            }
        }
    }

    #[cfg(windows)]
    {
        for p in find_in_path(&["node.exe"]) {
            candidates.push(NodeRuntime::Executable(p));
        }
        let default_win = PathBuf::from(r"C:\Program Files\nodejs\node.exe");
        if default_win.is_file() {
            candidates.push(NodeRuntime::Executable(default_win));
        }
        if let Ok(local_app) = env::var("LOCALAPPDATA") {
            let user_node = PathBuf::from(local_app)
                .join("Programs")
                .join("nodejs")
                .join("node.exe");
            if user_node.is_file() {
                candidates.push(NodeRuntime::Executable(user_node));
            }
        }
        for p in find_in_path(&["agy-node.cmd"]) {
            candidates.push(NodeRuntime::CmdWrapper(p));
        }
        if let Ok(app_data) = env::var("APPDATA") {
            let appdata_agy = PathBuf::from(app_data)
                .join("Antigravity")
                .join("bin")
                .join("agy-node.cmd");
            if appdata_agy.is_file() {
                candidates.push(NodeRuntime::CmdWrapper(appdata_agy));
            }
        }
        if let Ok(profile) = env::var("USERPROFILE") {
            let local_agy = PathBuf::from(profile)
                .join(".local")
                .join("bin")
                .join("agy-node.cmd");
            if local_agy.is_file() {
                candidates.push(NodeRuntime::CmdWrapper(local_agy));
            }
        }
        let bundled = root_dir.join("bin").join("agy-node.cmd");
        if bundled.is_file() {
            candidates.push(NodeRuntime::CmdWrapper(bundled));
        }
    }

    #[cfg(not(windows))]
    {
        let _ = root_dir;
        for p in find_in_path(&["node"]) {
            candidates.push(NodeRuntime::Executable(p));
        }
    }

    let mut oldest_found: Option<String> = None;
    for candidate in candidates {
        if let Some((major, raw)) = probe_node_version(&candidate) {
            if major >= MIN_NODE_MAJOR {
                return Ok(candidate);
            }
            if oldest_found.is_none() {
                oldest_found = Some(raw);
            }
        }
    }

    if let Some(found_ver) = oldest_found {
        Err(format!(
            "Node.js {MIN_NODE_MAJOR}+ is required, but only {found_ver} was found on this system."
        ))
    } else {
        Err(format!(
            "Node.js {MIN_NODE_MAJOR}+ was not found on PATH or standard install locations."
        ))
    }
}

#[cfg(windows)]
struct JobObjectGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
unsafe impl Send for JobObjectGuard {}

#[cfg(windows)]
impl JobObjectGuard {
    fn create_kill_on_close() -> Option<Self> {
        use std::mem::{size_of, zeroed};
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        // SAFETY: Valid Win32 API calls with properly zero-initialized structs and null security attributes.
        unsafe {
            let handle = CreateJobObjectW(null_mut(), null_mut());
            if handle.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                CloseHandle(handle);
                return None;
            }
            Some(Self { handle })
        }
    }

    fn assign_child(&self, child: &Child) -> bool {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

        // SAFETY: Both handles are valid Win32 kernel handles owned by live structs.
        unsafe {
            let proc_handle = child.as_raw_handle() as HANDLE;
            AssignProcessToJobObject(self.handle, proc_handle) != 0
        }
    }
}

#[cfg(windows)]
impl Drop for JobObjectGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        if !self.handle.is_null() {
            // SAFETY: Closing a valid Job Object handle owned exclusively by this guard.
            unsafe {
                CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

#[derive(Default)]
pub struct ManagedSidecar {
    child: Option<Child>,
    #[cfg(windows)]
    job: Option<JobObjectGuard>,
    pub managed_server: bool,
}

impl ManagedSidecar {
    pub fn ensure_running(
        &mut self,
        port: u16,
        resource_dir: Option<&Path>,
    ) -> StartupStatus {
        if check_health(port).is_some() {
            return StartupStatus::ready(port, self.managed_server);
        }

        // Clean up any dead previously spawned child before relaunching
        self.stop_if_managed();

        let Some(root_dir) = resolve_wiretok_root(resource_dir) else {
            return StartupStatus::failed(
                port,
                "Wiretok server files not found",
                "Place wiretok.exe inside the Wiretok folder (or set WIRETOK_HOME) so src/server/server.mjs can be located.",
                "Could not locate src/server/server.mjs near executable or WIRETOK_HOME.",
            );
        };

        let runtime = match resolve_node_runtime(&root_dir) {
            Ok(rt) => rt,
            Err(err) => {
                return StartupStatus::failed(
                    port,
                    "Node.js 22+ is required",
                    "Install Node.js 22 or newer from https://nodejs.org, then click Retry Connection.",
                    err,
                );
            }
        };

        let server_script = root_dir.join("src").join("server").join("server.mjs");
        let data_dir = resolve_data_dir();
        let _ = fs::create_dir_all(&data_dir);
        let log_path = data_dir.join("desktop-server.log");

        let (stdout_cfg, stderr_cfg) = match OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)
        {
            Ok(file) => match file.try_clone() {
                Ok(err_file) => (Stdio::from(file), Stdio::from(err_file)),
                Err(_) => (Stdio::from(file), Stdio::null()),
            },
            Err(_) => (Stdio::null(), Stdio::null()),
        };

        let mut cmd = match &runtime {
            NodeRuntime::Executable(node_path) => {
                let mut c = Command::new(node_path);
                c.arg("--no-warnings")
                    .arg(&server_script)
                    .arg("--port")
                    .arg(port.to_string());
                c
            }
            NodeRuntime::CmdWrapper(cmd_path) => {
                #[cfg(windows)]
                {
                    let mut c = Command::new("cmd.exe");
                    c.args(["/d", "/c"])
                        .arg(cmd_path)
                        .arg("--no-warnings")
                        .arg(&server_script)
                        .arg("--port")
                        .arg(port.to_string());
                    c
                }
                #[cfg(not(windows))]
                {
                    let mut c = Command::new(cmd_path);
                    c.arg("--no-warnings")
                        .arg(&server_script)
                        .arg("--port")
                        .arg(port.to_string());
                    c
                }
            }
        };

        cmd.current_dir(&root_dir)
            .stdin(Stdio::null())
            .stdout(stdout_cfg)
            .stderr(stderr_cfg);

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return StartupStatus::failed(
                    port,
                    "Failed to launch Wiretok backend",
                    "Ensure Node.js 22+ is installed and not blocked by security software.",
                    format!("Spawn error: {e}"),
                );
            }
        };

        #[cfg(windows)]
        let job = {
            let j = JobObjectGuard::create_kill_on_close();
            if let Some(ref guard) = j {
                let _ = guard.assign_child(&child);
            }
            j
        };

        let deadline = Instant::now() + STARTUP_WAIT_TIMEOUT;
        while Instant::now() < deadline {
            if check_health(port).is_some() {
                self.child = Some(child);
                #[cfg(windows)]
                {
                    self.job = job;
                }
                self.managed_server = true;
                return StartupStatus::ready(port, true);
            }
            if let Ok(Some(exit_status)) = child.try_wait() {
                let tail = fs::read_to_string(&log_path)
                    .ok()
                    .map(|s| s.trim().chars().take(600).collect::<String>())
                    .unwrap_or_default();
                let detail = if tail.is_empty() {
                    format!("Server exited early with status: {exit_status}")
                } else {
                    format!("Server exited early ({exit_status}):\n{tail}")
                };
                return StartupStatus::failed(
                    port,
                    "Wiretok backend exited unexpectedly",
                    "Check that port 19840 is available and Node.js 22+ is installed.",
                    detail,
                );
            }
            std::thread::sleep(HEALTH_POLL_INTERVAL);
        }

        // Timeout reached: clean up spawned child so no orphan remains
        let _ = child.kill();
        let _ = child.wait();
        let tail = fs::read_to_string(&log_path)
            .ok()
            .map(|s| s.trim().chars().take(600).collect::<String>())
            .unwrap_or_default();
        let detail = if tail.is_empty() {
            format!("Timed out after 8s waiting for http://127.0.0.1:{port}/api/health")
        } else {
            format!("Timed out after 8s waiting for health endpoint.\n{tail}")
        };
        StartupStatus::failed(
            port,
            "Wiretok backend startup timed out",
            "Verify Node.js 22+ is installed and inspect desktop-server.log in your .wiretok data folder.",
            detail,
        )
    }

    /// Cleanly stop the Node sidecar ONLY if this desktop instance spawned it.
    pub fn stop_if_managed(&mut self) {
        if !self.managed_server {
            return;
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        #[cfg(windows)]
        {
            // Dropping JobObjectGuard closes the handle and kills any remaining job descendants.
            self.job = None;
        }
        self.managed_server = false;
    }
}

impl Drop for ManagedSidecar {
    fn drop(&mut self) {
        self.stop_if_managed();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_node_major_versions() {
        assert_eq!(parse_node_major("v24.11.1\r\n"), Some(24));
        assert_eq!(parse_node_major("v22.0.0"), Some(22));
        assert_eq!(parse_node_major("20.18.0"), Some(20));
        assert_eq!(parse_node_major("invalid"), None);
    }

    #[test]
    fn rejects_malformed_loopback_paths() {
        assert!(loopback_http_request(19840, "GET", "http://evil.com", None, HEALTH_TIMEOUT).is_err());
        assert!(loopback_http_request(19840, "GET", "/api/health\r\nX-Injected: 1", None, HEALTH_TIMEOUT).is_err());
        assert!(loopback_http_request(19840, "GET", "/api/health HTTP/1.1", None, HEALTH_TIMEOUT).is_err());
    }

    #[test]
    fn decodes_http_chunked_response() {
        let chunked = "b\r\n{\"ok\":true}\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(chunked), "{\"ok\":true}");
    }

    #[test]
    fn health_check_requires_exact_wiretok_service_field() {
        assert!(parse_wiretok_health(r#"{"ok":true}"#).is_none());
        assert!(parse_wiretok_health(r#"{"ok":true,"service":""}"#).is_none());
        assert!(parse_wiretok_health(r#"{"ok":true,"service":"other"}"#).is_none());
        assert!(parse_wiretok_health(r#"{"ok":false,"service":"wiretok"}"#).is_none());
        let valid = parse_wiretok_health(r#"{"ok":true,"service":"wiretok","version":"0.4.0"}"#);
        assert!(valid.is_some());
        assert_eq!(valid.unwrap().service.as_deref(), Some("wiretok"));
    }

    #[test]
    #[cfg(windows)]
    fn strips_windows_verbatim_prefix() {
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(r"\\?\C:\wiretok")),
            PathBuf::from(r"C:\wiretok")
        );
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(r"\\?\UNC\server\share\wiretok")),
            PathBuf::from(r"\\server\share\wiretok")
        );
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(r"C:\wiretok")),
            PathBuf::from(r"C:\wiretok")
        );
    }
}
