//! System health checks for `mend doctor`.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::io::AsRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};
use std::{fs, io};

use anyhow::Result;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::db::{PatchKind, PatchStatus};
use crate::gc::WorkEntryState;
use crate::pkg::BackendKind;

const PACKAGE_HOOKS: &[&str] = &[
    "/etc/pacman.d/hooks/mend.hook",
    "/usr/share/libalpm/hooks/mend.hook",
    "/etc/apt/apt.conf.d/99mend",
    "/etc/dnf/plugins/mend.py",
];

const USR_LIB_DIR: &str = "/usr/lib";
const DNF_PLUGIN_CONF: &str = "/etc/dnf/plugins/mend.conf";

const TOOLS: &[&str] = &["git", "gdb", "pkexec", "curl"];

const NOTIFIERS: &[&str] = &["omarchy-notification-send", "notify-send", "gdbus"];

const TERMINALS: &[&str] = &[
    "alacritty",
    "foot",
    "kitty",
    "ghostty",
    "wezterm",
    "konsole",
    "gnome-terminal",
    "xfce4-terminal",
    "xterm",
];

const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PROBE_OUTPUT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub name: String,
    pub status: String,
    pub detail: String,
}

impl Check {
    fn ok(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: "ok".into(),
            detail: detail.into(),
        }
    }

    fn warn(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: "warn".into(),
            detail: detail.into(),
        }
    }

    fn fail(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: "fail".into(),
            detail: detail.into(),
        }
    }
}

pub fn run(json: bool) -> Result<bool> {
    let checks = collect_checks();
    run_with_checks(&checks, json, &mut io::stdout().lock())
}

fn run_with_checks<W: io::Write>(checks: &[Check], json: bool, mut out: W) -> Result<bool> {
    if json {
        writeln!(out, "{}", serde_json::to_string_pretty(checks)?)?;
    } else {
        writeln!(out, "{:<6}  {:<18}  DETAIL", "STATUS", "CHECK")?;
        for check in checks {
            writeln!(
                out,
                "{:<6}  {:<18}  {}",
                check.status, check.name, check.detail
            )?;
        }
    }
    Ok(checks.iter().all(|check| check.status != "fail"))
}

pub fn collect_checks() -> Vec<Check> {
    let mut checks = Vec::with_capacity(12);
    checks.push(check_binary());
    checks.push(check_package_backends());
    checks.push(check_daemon());
    checks.push(check_package_hook(PACKAGE_HOOKS));
    checks.push(check_tools());
    checks.push(check_debuginfod(
        std::env::var("DEBUGINFOD_URLS").ok().as_deref(),
        Path::new("/etc/debuginfod"),
    ));
    checks.push(check_notifier());
    checks.push(check_terminal());
    checks.push(check_agents(&crate::paths::agents_toml()));

    let (db_check, patched_check) =
        check_database_and_patches(&crate::paths::db_path(), &crate::paths::patches_dir());
    checks.push(db_check);
    checks.push(check_work_dir(&crate::paths::data_dir().join("work")));
    checks.push(patched_check);
    checks
}

fn check_database_and_patches(db_path: &Path, patches_dir: &Path) -> (Check, Check) {
    match crate::db::open_readonly_at(db_path) {
        Ok(Some(conn)) => (
            check_database(&conn, db_path),
            check_patched_files(&conn, patches_dir),
        ),
        Ok(None) => (
            Check::ok(
                "database",
                format!("no database yet ({})", db_path.display()),
            ),
            Check::ok("patched_files", "no active file patches"),
        ),
        Err(err) => (
            Check::fail(
                "database",
                format!("could not open {}: {err:#}", db_path.display()),
            ),
            Check::warn(
                "patched_files",
                "skipped because database could not be opened",
            ),
        ),
    }
}

fn check_binary() -> Check {
    match std::env::current_exe() {
        Ok(path) => Check::ok("binary", path.display().to_string()),
        Err(err) => Check::fail("binary", format!("could not locate executable: {err}")),
    }
}

fn check_package_backends() -> Check {
    let backends = crate::pkg::detected_backends();
    if backends.is_empty() {
        Check::warn(
            "package_backends",
            "no supported package manager detected (pacman, dpkg-query, rpm, flatpak)",
        )
    } else {
        let names = backends
            .iter()
            .map(BackendKind::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        Check::ok("package_backends", names)
    }
}

fn check_daemon() -> Check {
    check_daemon_with(
        "systemctl",
        &["--user", "is-active", "mendd.service"],
        SYSTEMCTL_TIMEOUT,
    )
}

fn set_nonblocking(fd: libc::c_int) {
    // SAFETY: `fd` is a valid open pipe file descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags >= 0 {
        // SAFETY: setting O_NONBLOCK on our private pipe read end is safe.
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    }
}

fn drain_pipe(pipe: &mut Option<impl io::Read>, buf: &mut Vec<u8>) {
    let mut tmp = [0u8; 4096];
    loop {
        let Some(reader) = pipe.as_mut() else {
            return;
        };
        match reader.read(&mut tmp) {
            Ok(0) => {
                *pipe = None;
                return;
            }
            Ok(n) => {
                let remaining = MAX_PROBE_OUTPUT_BYTES.saturating_sub(buf.len());
                if remaining > 0 {
                    buf.extend_from_slice(&tmp[..n.min(remaining)]);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return,
            Err(_) => {
                *pipe = None;
                return;
            }
        }
    }
}

fn kill_probe_group(pgid: libc::pid_t) {
    if pgid > 0 {
        // SAFETY: child was spawned into its own process group (pgid == pid).
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
}

fn format_timeout(timeout: Duration) -> String {
    if timeout.subsec_nanos() == 0 {
        format!("{}s", timeout.as_secs())
    } else {
        format!("{}ms", timeout.as_millis())
    }
}

fn check_daemon_with(program: &str, args: &[&str], timeout: Duration) -> Check {
    let mut child = match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
    {
        Ok(child) => child,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Check::warn("daemon", "systemctl not available");
        }
        Err(err) => {
            return Check::warn("daemon", format!("could not run systemctl: {err}"));
        }
    };

    let pgid = child.id() as libc::pid_t;
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    if let Some(ref f) = stdout {
        set_nonblocking(f.as_raw_fd());
    }
    if let Some(ref f) = stderr {
        set_nonblocking(f.as_raw_fd());
    }
    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut status = None;
    let deadline = Instant::now() + timeout;

    loop {
        if status.is_none() {
            match child.try_wait() {
                Ok(Some(st)) => status = Some(st),
                Ok(None) => {}
                Err(err) => {
                    kill_probe_group(pgid);
                    let _ = child.kill();
                    let _ = child.wait();
                    drop(stdout);
                    drop(stderr);
                    return Check::warn("daemon", format!("could not wait for systemctl: {err}"));
                }
            }
        }
        drain_pipe(&mut stdout, &mut stdout_bytes);
        drain_pipe(&mut stderr, &mut stderr_bytes);

        if status.is_some() && stdout.is_none() && stderr.is_none() {
            break;
        }

        let now = Instant::now();
        if now >= deadline {
            let still_running = status.is_none();
            kill_probe_group(pgid);
            if still_running {
                let _ = child.kill();
                let _ = child.wait();
            }
            drop(stdout);
            drop(stderr);
            let detail = if still_running {
                format!(
                    "systemctl --user timed out after {}",
                    format_timeout(timeout)
                )
            } else {
                format!(
                    "systemctl --user timed out after {} (output stream remained open)",
                    format_timeout(timeout)
                )
            };
            return Check::warn("daemon", detail);
        }

        let remaining = deadline.saturating_duration_since(now);
        let mut fds = [libc::pollfd {
            fd: -1,
            events: libc::POLLIN,
            revents: 0,
        }; 2];
        let mut nfds = 0usize;
        if let Some(ref f) = stdout {
            fds[nfds].fd = f.as_raw_fd();
            nfds += 1;
        }
        if let Some(ref f) = stderr {
            fds[nfds].fd = f.as_raw_fd();
            nfds += 1;
        }
        if nfds == 0 {
            std::thread::sleep(Duration::from_millis(5).min(remaining));
        } else {
            let wait = if status.is_none() {
                Duration::from_millis(20).min(remaining)
            } else {
                remaining
            };
            let timeout_ms = wait.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
            // SAFETY: `fds[..nfds]` contains valid open file descriptors.
            let _ = unsafe { libc::poll(fds.as_mut_ptr(), nfds as libc::nfds_t, timeout_ms) };
        }
    }

    let status = status.expect("loop exits only after child status is collected");
    let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
    if status.success() && stdout == "active" {
        Check::ok("daemon", "mendd.service is active")
    } else if !stdout.is_empty() && stdout != "unknown" {
        Check::warn("daemon", format!("mendd.service is {stdout}"))
    } else if !stderr.is_empty() {
        Check::warn("daemon", format!("systemctl --user unavailable: {stderr}"))
    } else {
        Check::warn("daemon", "mendd.service is not active")
    }
}

fn check_package_hook(candidates: &[&str]) -> Check {
    check_package_hook_with(
        candidates,
        Path::new(USR_LIB_DIR),
        Path::new(DNF_PLUGIN_CONF),
    )
}

fn find_dnf4_plugins(usr_lib_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(usr_lib_dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with("python3"))
        {
            let plugin = entry.path().join("site-packages/dnf-plugins/mend.py");
            if plugin.is_file() {
                found.push(plugin);
            }
        }
    }
    found.sort();
    found
}

fn check_package_hook_with(candidates: &[&str], usr_lib_dir: &Path, dnf_conf: &Path) -> Check {
    let mut found: Vec<String> = candidates
        .iter()
        .copied()
        .filter(|path| Path::new(path).is_file())
        .map(str::to_owned)
        .collect();
    let dnf4_plugins = find_dnf4_plugins(usr_lib_dir);
    let has_dnf_conf = dnf_conf.is_file();
    if !dnf4_plugins.is_empty() && has_dnf_conf {
        for plugin in &dnf4_plugins {
            found.push(format!("{} + {}", plugin.display(), dnf_conf.display()));
        }
    }
    if !found.is_empty() {
        return Check::ok("package_hook", found.join(", "));
    }
    if !dnf4_plugins.is_empty() {
        let plugins = dnf4_plugins
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Check::warn(
            "package_hook",
            format!(
                "DNF plugin found ({plugins}) but {} is missing",
                dnf_conf.display()
            ),
        );
    }
    Check::warn(
        "package_hook",
        format!(
            "no package hook installed (checked {}, {}/python3*/site-packages/dnf-plugins/mend.py + {})",
            candidates.join(", "),
            usr_lib_dir.display(),
            dnf_conf.display()
        ),
    )
}

fn check_tools() -> Check {
    let mut present = Vec::new();
    let mut missing = Vec::new();
    for &tool in TOOLS {
        if crate::util::which(tool).is_some() {
            present.push(tool);
        } else {
            missing.push(tool);
        }
    }
    if missing.is_empty() {
        Check::ok("tools", format!("all present ({})", present.join(", ")))
    } else {
        let detail = if present.is_empty() {
            format!("missing: {}", missing.join(", "))
        } else {
            format!(
                "present: {}; missing: {}",
                present.join(", "),
                missing.join(", ")
            )
        };
        if missing.contains(&"git") {
            Check::fail("tools", detail)
        } else {
            Check::warn("tools", detail)
        }
    }
}

/// Strip credential-bearing URL components (userinfo including single-token or
/// `user:pass@`, query parameters, and fragments) and apply best-effort token
/// redaction to any remaining path segments.
pub(crate) fn sanitize_debuginfod_url(raw: &str) -> String {
    let token = raw.trim();
    let Some((scheme, rest)) = token.split_once("://") else {
        return crate::agent::redact::redact(token);
    };
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return crate::agent::redact::redact(token);
    }
    let without_query_or_frag = rest.split(['?', '#']).next().unwrap_or("");
    let (authority, path) = match without_query_or_frag.find('/') {
        Some(idx) => (&without_query_or_frag[..idx], &without_query_or_frag[idx..]),
        None => (without_query_or_frag, ""),
    };
    let host_port = match authority.rsplit_once('@') {
        Some((_, host)) => host,
        None => authority,
    };
    if host_port.is_empty() {
        return format!("{scheme}://[REDACTED]");
    }
    let safe_path = crate::agent::redact::redact(path);
    format!("{scheme}://{host_port}{safe_path}")
}

fn check_debuginfod(env_val: Option<&str>, urls_dir: &Path) -> Check {
    if let Some(val) = env_val.map(str::trim).filter(|s| !s.is_empty()) {
        let sanitized: Vec<String> = val
            .split_whitespace()
            .map(sanitize_debuginfod_url)
            .collect();
        return Check::ok(
            "debuginfod",
            format!("DEBUGINFOD_URLS={}", sanitized.join(" ")),
        );
    }
    let mut urls = Vec::new();
    if let Ok(entries) = fs::read_dir(urls_dir) {
        let mut paths: Vec<_> = entries
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "urls") && path.is_file())
            .collect();
        paths.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        for path in paths {
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            for line in content.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                for token in line.split_whitespace() {
                    if token.starts_with('#') {
                        break;
                    }
                    urls.push(sanitize_debuginfod_url(token));
                }
            }
        }
    }
    if !urls.is_empty() {
        Check::ok(
            "debuginfod",
            format!("configured via {}: {}", urls_dir.display(), urls.join(", ")),
        )
    } else {
        Check::warn(
            "debuginfod",
            "not configured (no DEBUGINFOD_URLS or /etc/debuginfod/*.urls)",
        )
    }
}

fn check_notifier() -> Check {
    let found: Vec<&str> = NOTIFIERS
        .iter()
        .copied()
        .filter(|bin| crate::util::which(bin).is_some())
        .collect();
    if found.is_empty() {
        Check::warn(
            "notifier",
            format!("none found (checked {})", NOTIFIERS.join(", ")),
        )
    } else {
        Check::ok("notifier", found.join(", "))
    }
}

fn check_terminal() -> Check {
    check_terminal_with(
        std::env::var_os("TERMINAL").as_deref(),
        std::env::var_os("PATH").as_deref(),
    )
}

fn find_executable_on_abs_path(bin: &str, path_env: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    if bin.is_empty() || bin.contains('/') {
        return None;
    }
    let path_env = path_env?;
    std::env::split_paths(path_env)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(bin))
        .find(|candidate| crate::util::is_executable_file(candidate))
}

fn check_terminal_with(
    terminal_env: Option<&std::ffi::OsStr>,
    path_env: Option<&std::ffi::OsStr>,
) -> Check {
    if let Some(path) = find_executable_on_abs_path("xdg-terminal-exec", path_env) {
        return Check::ok(
            "terminal",
            format!("xdg-terminal-exec ({})", path.display()),
        );
    }
    if let Some(term) = terminal_env.filter(|v| !v.is_empty()) {
        let term_str = term.to_string_lossy();
        let Some(utf8_term) = term.to_str() else {
            return Check::warn(
                "terminal",
                format!("$TERMINAL={term_str} is not valid UTF-8"),
            );
        };
        if utf8_term.contains('/') {
            let path = Path::new(utf8_term);
            if !path.is_absolute() {
                return Check::warn(
                    "terminal",
                    format!("$TERMINAL={utf8_term} must be an absolute path or on PATH"),
                );
            }
            if crate::util::is_executable_file(path) {
                return Check::ok("terminal", format!("$TERMINAL={utf8_term}"));
            }
        } else if find_executable_on_abs_path(utf8_term, path_env).is_some() {
            return Check::ok("terminal", format!("$TERMINAL={utf8_term}"));
        }
        return Check::warn("terminal", format!("$TERMINAL={utf8_term} not found"));
    }
    let found: Vec<&str> = TERMINALS
        .iter()
        .copied()
        .filter(|name| find_executable_on_abs_path(name, path_env).is_some())
        .collect();
    if found.is_empty() {
        Check::warn(
            "terminal",
            "no supported terminal found (install xdg-terminal-exec or set TERMINAL)",
        )
    } else {
        Check::ok("terminal", found.join(", "))
    }
}

#[derive(Debug, Deserialize)]
struct AgentFile {
    default: String,
    agents: BTreeMap<String, AgentConfig>,
}

#[derive(Debug, Deserialize)]
struct AgentConfig {
    cmd: Vec<String>,
}

fn check_agents(path: &Path) -> Check {
    let (content, using_defaults) = match fs::read_to_string(path) {
        Ok(text) => (text, false),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            (crate::agent::DEFAULT_CONFIG.to_owned(), true)
        }
        Err(err) => {
            return Check::fail(
                "agents",
                format!("could not read {}: {err}", path.display()),
            );
        }
    };
    let config: AgentFile = match toml::from_str(&content) {
        Ok(file) => file,
        Err(err) => {
            return Check::fail("agents", format!("invalid {}: {err}", path.display()));
        }
    };
    if config.agents.is_empty() || !config.agents.contains_key(&config.default) {
        return Check::fail(
            "agents",
            format!(
                "invalid {}: default {:?} is not a configured agent",
                path.display(),
                config.default
            ),
        );
    }
    let mut total = config.agents.len();
    let mut installed = Vec::new();
    for (name, spec) in &config.agents {
        let Some(bin) = spec.cmd.first().filter(|s| !s.is_empty()) else {
            continue;
        };
        if is_executable_on_path(bin) {
            installed.push(name.as_str());
        }
    }
    if using_defaults {
        for extra in crate::agent::EXTRA_KNOWN_AGENTS {
            if config.agents.contains_key(extra.name) {
                continue;
            }
            total += 1;
            let Some(bin) = extra.cmd.first().filter(|s| !s.is_empty()) else {
                continue;
            };
            if is_executable_on_path(bin) {
                installed.push(extra.name);
            }
        }
    }
    let source = if using_defaults {
        "defaults"
    } else {
        "agents.toml"
    };
    if installed.is_empty() {
        Check::warn(
            "agents",
            format!(
                "0/{total} configured agents installed on PATH ({source}; default: {})",
                config.default
            ),
        )
    } else {
        Check::ok(
            "agents",
            format!(
                "{}/{total} configured agents installed ({}; {source}; default: {})",
                installed.len(),
                installed.join(", "),
                config.default
            ),
        )
    }
}

fn is_executable_on_path(bin: &str) -> bool {
    is_executable_on_path_with(bin, std::env::var_os("PATH").as_deref())
}

fn is_executable_on_path_with(bin: &str, path_env: Option<&std::ffi::OsStr>) -> bool {
    if bin.is_empty() {
        return false;
    }
    if bin.contains('/') {
        return crate::util::is_executable_file(Path::new(bin));
    }
    let Some(path_env) = path_env else {
        return false;
    };
    std::env::split_paths(path_env)
        .map(|dir| dir.join(bin))
        .any(|candidate| crate::util::is_executable_file(&candidate))
}

fn check_database(conn: &Connection, db_path: &Path) -> Check {
    let crashes: i64 = match conn.query_row("SELECT COUNT(*) FROM crashes", [], |r| r.get(0)) {
        Ok(n) => n,
        Err(err) => return Check::fail("database", format!("query crashes failed: {err}")),
    };
    let open_groups: i64 = match conn.query_row(
        "SELECT COUNT(*) FROM crash_groups WHERE status = 'open' AND count > 0",
        [],
        |r| r.get(0),
    ) {
        Ok(n) => n,
        Err(err) => return Check::fail("database", format!("query crash_groups failed: {err}")),
    };
    let active_patches: i64 = match conn.query_row(
        "SELECT COUNT(*) FROM patches WHERE status = ?1",
        [PatchStatus::Active],
        |r| r.get(0),
    ) {
        Ok(n) => n,
        Err(err) => return Check::fail("database", format!("query patches failed: {err}")),
    };
    Check::ok(
        "database",
        format!(
            "{crashes} crash(es), {open_groups} open group(s), {active_patches} active patch(es) ({})",
            db_path.display()
        ),
    )
}

fn check_work_dir(work_dir: &Path) -> Check {
    check_work_dir_with(work_dir, crate::gc::classify_work_entry)
}

fn check_work_dir_with(
    work_dir: &Path,
    classify: impl Fn(&Path, SystemTime) -> Result<Option<WorkEntryState>>,
) -> Check {
    let entries = match fs::read_dir(work_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Check::ok("work_dir", "clean");
        }
        Err(err) => {
            return Check::warn(
                "work_dir",
                format!("could not read {}: {err}", work_dir.display()),
            );
        }
    };
    let now = SystemTime::now();
    let mut cleanable = 0usize;
    let mut recent = 0usize;
    let mut unclassified = 0usize;
    let mut live_pid = 0usize;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                unclassified += 1;
                continue;
            }
        };
        match classify(&entry.path(), now) {
            Ok(Some(WorkEntryState::Cleanable)) => cleanable += 1,
            Ok(Some(WorkEntryState::Recent)) => recent += 1,
            Ok(Some(WorkEntryState::LivePid)) => live_pid += 1,
            Ok(None) => {}
            Err(_) => unclassified += 1,
        }
    }
    let leftovers = cleanable + recent + unclassified;
    if leftovers == 0 && live_pid == 0 {
        return Check::ok("work_dir", "clean");
    }
    if leftovers == 0 {
        return Check::ok(
            "work_dir",
            format!(
                "{live_pid} active entr{} kept for live PID(s) in {}",
                if live_pid == 1 { "y" } else { "ies" },
                work_dir.display()
            ),
        );
    }
    let mut notes = Vec::new();
    if cleanable > 0 {
        notes.push(format!("{cleanable} removable via `mend gc`"));
    }
    if recent > 0 {
        notes.push(format!("{recent} newer than 1h (not yet eligible for GC)"));
    }
    if unclassified > 0 {
        notes.push(format!("{unclassified} unclassified due to metadata error"));
    }
    if live_pid > 0 {
        notes.push(format!("{live_pid} kept for live PID(s)"));
    }
    Check::warn(
        "work_dir",
        format!(
            "{leftovers} leftover entr{} in {} ({})",
            if leftovers == 1 { "y" } else { "ies" },
            work_dir.display(),
            notes.join("; ")
        ),
    )
}

#[derive(Debug, Deserialize)]
struct PatchMetaFiles {
    #[serde(default)]
    files: Vec<PatchFileEntry>,
}

#[derive(Debug, Deserialize)]
struct PatchFileEntry {
    path: String,
}

fn check_patched_files(conn: &Connection, patches_dir: &Path) -> Check {
    let patches = match crate::db::list_patches(conn) {
        Ok(rows) => rows,
        Err(err) => {
            return Check::fail("patched_files", format!("could not list patches: {err:#}"));
        }
    };
    let active_file_patches: Vec<_> = patches
        .into_iter()
        .filter(|row| row.status == PatchStatus::Active && row.kind == PatchKind::File)
        .collect();
    if active_file_patches.is_empty() {
        return Check::ok("patched_files", "no active file patches");
    }
    let mut modified_files = BTreeSet::new();
    let mut unchecked = Vec::new();
    for patch in &active_file_patches {
        let meta_path = patches_dir.join(&patch.id).join("meta.toml");
        let text = match fs::read_to_string(&meta_path) {
            Ok(text) => text,
            Err(err) => {
                unchecked.push(format!("{} (read failed: {err})", patch.id));
                continue;
            }
        };
        match toml::from_str::<PatchMetaFiles>(&text) {
            Ok(meta) if meta.files.is_empty() => {
                unchecked.push(format!("{} (no file entries)", patch.id));
            }
            Ok(meta) => {
                for file in meta.files {
                    modified_files.insert(file.path);
                }
            }
            Err(err) => {
                unchecked.push(format!("{} (parse failed: {})", patch.id, err.message()));
            }
        }
    }
    let patch_count = active_file_patches.len();
    if !unchecked.is_empty() {
        return Check::warn(
            "patched_files",
            format!(
                "{patch_count} active file patch(es) touching at least {} file(s) (partial count; unchecked manifest(s): {}); package verification (e.g. pacman -Qkk) will report patched files as modified",
                modified_files.len(),
                unchecked.join(", ")
            ),
        );
    }
    Check::ok(
        "patched_files",
        format!(
            "{patch_count} active file patch(es) touching {} file(s); package verification (e.g. pacman -Qkk) will report those files as modified",
            modified_files.len()
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Crash, PatchRow, Source};

    #[test]
    fn collect_checks_returns_all_expected_checks_and_serializes_to_json() {
        let checks = collect_checks();
        let names: Vec<&str> = checks.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "binary",
                "package_backends",
                "daemon",
                "package_hook",
                "tools",
                "debuginfod",
                "notifier",
                "terminal",
                "agents",
                "database",
                "work_dir",
                "patched_files",
            ]
        );
        for check in &checks {
            assert!(
                matches!(check.status.as_str(), "ok" | "warn" | "fail"),
                "unexpected status {:?} for {}",
                check.status,
                check.name
            );
            assert!(!check.detail.is_empty(), "empty detail for {}", check.name);
        }

        let json_str = serde_json::to_string(&checks).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        let arr = parsed.as_array().unwrap();
        assert_eq!(arr.len(), 12);
        assert_eq!(arr[0]["name"], "binary");
        assert!(arr[0]["status"].is_string());
        assert!(arr[0]["detail"].is_string());
    }

    #[test]
    fn check_package_hook_detects_existing_and_missing_hooks() {
        let dir = tempfile::tempdir().unwrap();
        let hook = dir.path().join("mend.hook");
        let hook_str = hook.to_string_lossy().into_owned();
        let usr_lib = dir.path().join("usr/lib");
        let dnf_conf = dir.path().join("etc/dnf/plugins/mend.conf");

        let missing = check_package_hook_with(&[hook_str.as_str()], &usr_lib, &dnf_conf);
        assert_eq!(missing.status, "warn");
        assert!(missing.detail.contains("no package hook installed"));

        fs::write(&hook, "[Trigger]\n").unwrap();
        let present = check_package_hook_with(&[hook_str.as_str()], &usr_lib, &dnf_conf);
        assert_eq!(present.status, "ok");
        assert!(present.detail.contains(&hook_str));
    }

    #[test]
    fn check_package_hook_detects_dnf4_plugin_with_conf() {
        let dir = tempfile::tempdir().unwrap();
        let usr_lib = dir.path().join("usr/lib");
        let dnf_conf = dir.path().join("etc/dnf/plugins/mend.conf");

        // Non-python3 paths are ignored.
        let py2_plugin = usr_lib.join("python2.7/site-packages/dnf-plugins/mend.py");
        fs::create_dir_all(py2_plugin.parent().unwrap()).unwrap();
        fs::write(&py2_plugin, "# py2\n").unwrap();
        assert_eq!(
            check_package_hook_with(&[], &usr_lib, &dnf_conf).status,
            "warn"
        );

        // Plugin present without mend.conf warns clearly about missing conf.
        let py3_plugin = usr_lib.join("python3.12/site-packages/dnf-plugins/mend.py");
        fs::create_dir_all(py3_plugin.parent().unwrap()).unwrap();
        fs::write(&py3_plugin, "# dnf4 plugin\n").unwrap();
        let missing_conf = check_package_hook_with(&[], &usr_lib, &dnf_conf);
        assert_eq!(missing_conf.status, "warn");
        assert!(missing_conf.detail.contains("mend.conf"));

        // Plugin + mend.conf reports ok with both paths.
        fs::create_dir_all(dnf_conf.parent().unwrap()).unwrap();
        fs::write(&dnf_conf, "[main]\nenabled = 1\n").unwrap();
        let complete = check_package_hook_with(&[], &usr_lib, &dnf_conf);
        assert_eq!(complete.status, "ok");
        assert!(complete.detail.contains(&py3_plugin.display().to_string()));
        assert!(complete.detail.contains(&dnf_conf.display().to_string()));

        // mend.conf alone without mend.py still warns.
        fs::remove_file(&py3_plugin).unwrap();
        let conf_only = check_package_hook_with(&[], &usr_lib, &dnf_conf);
        assert_eq!(conf_only.status, "warn");
        assert!(conf_only.detail.contains("no package hook installed"));
    }

    #[test]
    fn check_database_and_patches_is_readonly_when_db_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        let missing_root = dir.path().join("fresh-home");
        let db_file = missing_root.join("data/mend.db");
        let patches_dir = missing_root.join("data/patches");

        let (db_check, patched_check) = check_database_and_patches(&db_file, &patches_dir);
        assert_eq!(db_check.status, "ok");
        assert!(db_check.detail.contains("no database yet"));
        assert_eq!(patched_check.status, "ok");
        assert!(
            !missing_root.exists(),
            "doctor must never create directories or mend.db"
        );
        assert!(!db_file.exists());
    }

    #[test]
    fn run_with_checks_returns_false_on_fail_and_still_emits_valid_json() {
        let passing = vec![
            Check::ok("binary", "/usr/bin/mend"),
            Check::warn("daemon", "inactive"),
        ];
        let mut json_buf = Vec::new();
        assert!(run_with_checks(&passing, true, &mut json_buf).unwrap());
        let parsed_ok: serde_json::Value = serde_json::from_slice(&json_buf).unwrap();
        assert_eq!(parsed_ok.as_array().unwrap().len(), 2);

        let failing = vec![
            Check::ok("binary", "/usr/bin/mend"),
            Check::warn("daemon", "inactive"),
            Check::fail("tools", "missing: git"),
        ];
        let mut fail_json_buf = Vec::new();
        assert!(!run_with_checks(&failing, true, &mut fail_json_buf).unwrap());
        let parsed_fail: serde_json::Value = serde_json::from_slice(&fail_json_buf).unwrap();
        let arr = parsed_fail.as_array().unwrap();
        assert_eq!(arr.len(), 3);
        assert_eq!(arr[2]["name"], "tools");
        assert_eq!(arr[2]["status"], "fail");

        let mut fail_text_buf = Vec::new();
        assert!(!run_with_checks(&failing, false, &mut fail_text_buf).unwrap());
        let text = String::from_utf8(fail_text_buf).unwrap();
        assert!(text.contains("fail"));
        assert!(text.contains("missing: git"));
    }

    #[test]
    fn check_debuginfod_reads_env_and_urls_directory() {
        let dir = tempfile::tempdir().unwrap();
        let empty = check_debuginfod(None, dir.path());
        assert_eq!(empty.status, "warn");

        fs::write(
            dir.path().join("arch.urls"),
            "# comment\nhttps://debuginfod.archlinux.org\n",
        )
        .unwrap();
        let from_dir = check_debuginfod(None, dir.path());
        assert_eq!(from_dir.status, "ok");
        assert!(from_dir.detail.contains("https://debuginfod.archlinux.org"));

        let from_env = check_debuginfod(Some("https://custom.debuginfod.example"), dir.path());
        assert_eq!(from_env.status, "ok");
        assert!(
            from_env
                .detail
                .contains("https://custom.debuginfod.example")
        );
    }

    #[test]
    fn check_agents_reports_installed_count_and_invalid_toml() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let fake_bin = dir.path().join("my-agent");
        fs::write(&fake_bin, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let non_exec_bin = dir.path().join("not-executable-agent");
        fs::write(&non_exec_bin, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&non_exec_bin, fs::Permissions::from_mode(0o644)).unwrap();

        let config_path = dir.path().join("agents.toml");
        fs::write(
            &config_path,
            format!(
                "default = \"good\"\n\
                 [agents.good]\ncmd = [\"{}\", \"{{prompt}}\"]\n\
                 [agents.nonexec]\ncmd = [\"{}\", \"{{prompt}}\"]\n\
                 [agents.missing]\ncmd = [\"nonexistent-agent-binary-xyz\", \"{{prompt}}\"]\n",
                fake_bin.display(),
                non_exec_bin.display(),
            ),
        )
        .unwrap();
        let ok = check_agents(&config_path);
        assert_eq!(ok.status, "ok");
        assert!(ok.detail.contains("1/3 configured agents installed"));
        assert!(ok.detail.contains("good"));
        assert!(!ok.detail.contains("nonexec"));

        // PATH lookup also requires execute permission and skips non-executable shadows.
        let path_dir_nonexec = dir.path().join("path-nonexec");
        let path_dir_exec = dir.path().join("path-exec");
        fs::create_dir_all(&path_dir_nonexec).unwrap();
        fs::create_dir_all(&path_dir_exec).unwrap();
        let shadowed = path_dir_nonexec.join("demo-agent");
        fs::write(&shadowed, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&shadowed, fs::Permissions::from_mode(0o644)).unwrap();
        let only_nonexec_path = std::env::join_paths([&path_dir_nonexec]).unwrap();
        assert!(!is_executable_on_path_with(
            "demo-agent",
            Some(only_nonexec_path.as_os_str())
        ));
        let real_bin = path_dir_exec.join("demo-agent");
        fs::write(&real_bin, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let combined_path = std::env::join_paths([&path_dir_nonexec, &path_dir_exec]).unwrap();
        assert!(is_executable_on_path_with(
            "demo-agent",
            Some(combined_path.as_os_str())
        ));

        let broken_path = dir.path().join("broken.toml");
        fs::write(&broken_path, "not valid toml ====").unwrap();
        let fail = check_agents(&broken_path);
        assert_eq!(fail.status, "fail");
    }

    #[test]
    fn check_debuginfod_strips_credentials_from_env_and_urls_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("corp.urls"),
            "https://alice:hunter2@debuginfod.corp.example:8443/v1?token=query_secret#frag_secret \
             https://single_token_secret@symbols.corp.example/\n",
        )
        .unwrap();
        let from_dir = check_debuginfod(None, dir.path());
        assert_eq!(from_dir.name, "debuginfod");
        assert_eq!(from_dir.status, "ok");
        assert!(
            from_dir
                .detail
                .contains("https://debuginfod.corp.example:8443/v1")
        );
        assert!(from_dir.detail.contains("https://symbols.corp.example/"));
        for secret in [
            "alice",
            "hunter2",
            "query_secret",
            "frag_secret",
            "single_token_secret",
        ] {
            assert!(
                !from_dir.detail.contains(secret),
                "leaked {secret:?} in {:?}",
                from_dir.detail
            );
        }

        let from_env = check_debuginfod(
            Some(
                "https://user:envpass@debug.example.com/?api_key=envkey https://tok@second.example.com",
            ),
            dir.path(),
        );
        assert_eq!(from_env.status, "ok");
        assert!(from_env.detail.contains("https://debug.example.com/"));
        assert!(from_env.detail.contains("https://second.example.com"));
        for secret in ["user", "envpass", "envkey", "tok@"] {
            assert!(
                !from_env.detail.contains(secret),
                "leaked {secret:?} in {:?}",
                from_env.detail
            );
        }
    }

    #[test]
    fn check_daemon_with_times_out_and_handles_probe_outputs() {
        let active = check_daemon_with("sh", &["-c", "echo active"], Duration::from_secs(2));
        assert_eq!(active.status, "ok");
        assert!(active.detail.contains("active"));

        let inactive = check_daemon_with(
            "sh",
            &["-c", "echo inactive; exit 3"],
            Duration::from_secs(2),
        );
        assert_eq!(inactive.status, "warn");
        assert!(inactive.detail.contains("inactive"));

        let started = Instant::now();
        let timed_out = check_daemon_with("sh", &["-c", "sleep 5"], Duration::from_millis(80));
        assert_eq!(timed_out.name, "daemon");
        assert_eq!(timed_out.status, "warn");
        assert!(
            timed_out.detail.contains("timed out"),
            "{:?}",
            timed_out.detail
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "probe hung for {:?}",
            started.elapsed()
        );

        // Process exits immediately while a background child keeps stdout open past deadline.
        let started_stdout = Instant::now();
        let leaked_stdout = check_daemon_with(
            "sh",
            &["-c", "echo active; sleep 5 &"],
            Duration::from_millis(80),
        );
        assert_eq!(leaked_stdout.name, "daemon");
        assert_eq!(leaked_stdout.status, "warn", "{leaked_stdout:?}");
        assert!(
            leaked_stdout.detail.contains("timed out"),
            "{:?}",
            leaked_stdout.detail
        );
        assert!(
            started_stdout.elapsed() < Duration::from_secs(2),
            "probe hung waiting on leaked stdout for {:?}",
            started_stdout.elapsed()
        );

        // Process exits immediately with stdout closed while stderr stays open past deadline.
        let started_stderr = Instant::now();
        let leaked_stderr = check_daemon_with(
            "sh",
            &["-c", "echo active; (exec >/dev/null; sleep 5) &"],
            Duration::from_millis(80),
        );
        assert_eq!(leaked_stderr.name, "daemon");
        assert_eq!(leaked_stderr.status, "warn", "{leaked_stderr:?}");
        assert!(
            leaked_stderr.detail.contains("timed out"),
            "{:?}",
            leaked_stderr.detail
        );
        assert!(
            started_stderr.elapsed() < Duration::from_secs(2),
            "probe hung waiting on leaked stderr for {:?}",
            started_stderr.elapsed()
        );
    }

    #[test]
    fn check_terminal_with_rejects_unlaunchable_terminal_values() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path_dir = dir.path().join("bin");
        fs::create_dir_all(&path_dir).unwrap();

        let on_path_term = path_dir.join("good-term");
        fs::write(&on_path_term, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&on_path_term, fs::Permissions::from_mode(0o755)).unwrap();

        let nonexec_term = path_dir.join("nonexec-term");
        fs::write(&nonexec_term, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&nonexec_term, fs::Permissions::from_mode(0o644)).unwrap();

        let non_utf8_term = dir.path().join(OsStr::from_bytes(b"term-\xff"));
        fs::write(&non_utf8_term, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&non_utf8_term, fs::Permissions::from_mode(0o755)).unwrap();

        let path_env = std::env::join_paths([&path_dir]).unwrap();

        // Bare executable on PATH -> ok.
        let ok_path =
            check_terminal_with(Some(OsStr::new("good-term")), Some(path_env.as_os_str()));
        assert_eq!(ok_path.status, "ok", "{ok_path:?}");

        // Absolute executable path -> ok.
        let ok_abs = check_terminal_with(Some(on_path_term.as_os_str()), Some(OsStr::new("")));
        assert_eq!(ok_abs.status, "ok", "{ok_abs:?}");

        // Non-executable file -> warn (even under EUID 0 because mode lacks execute bits).
        let warn_nonexec =
            check_terminal_with(Some(nonexec_term.as_os_str()), Some(path_env.as_os_str()));
        assert_eq!(warn_nonexec.status, "warn", "{warn_nonexec:?}");

        // Relative path with '/' pointing to an actual executable file cannot be
        // launched reliably from daemon/bundle cwd -> warn (previously falsely ok).
        let cwd = std::env::current_dir().unwrap();
        let mut rel_term = PathBuf::new();
        for component in cwd.components() {
            if matches!(component, std::path::Component::Normal(_)) {
                rel_term.push("..");
            }
        }
        rel_term.push(on_path_term.strip_prefix("/").unwrap());
        assert!(
            crate::util::is_executable_file(&rel_term),
            "test fixture relative path must point to an executable file"
        );
        let warn_rel = check_terminal_with(Some(rel_term.as_os_str()), Some(path_env.as_os_str()));
        assert_eq!(warn_rel.status, "warn", "{warn_rel:?}");
        assert!(warn_rel.detail.contains("absolute"), "{warn_rel:?}");

        // Bare name with a relative/empty PATH entry cannot be launched reliably -> warn.
        let rel_path_dir = rel_term.parent().unwrap();
        let warn_rel_path = check_terminal_with(
            Some(OsStr::new("good-term")),
            Some(rel_path_dir.as_os_str()),
        );
        assert_eq!(warn_rel_path.status, "warn", "{warn_rel_path:?}");
        let warn_empty_path =
            check_terminal_with(Some(OsStr::new("good-term")), Some(OsStr::new("")));
        assert_eq!(warn_empty_path.status, "warn", "{warn_empty_path:?}");

        // Non-UTF-8 executable path (lossy conversion in terminal_argv breaks launch) -> warn.
        let warn_non_utf8 =
            check_terminal_with(Some(non_utf8_term.as_os_str()), Some(path_env.as_os_str()));
        assert_eq!(warn_non_utf8.status, "warn", "{warn_non_utf8:?}");
        assert!(warn_non_utf8.detail.contains("UTF-8"), "{warn_non_utf8:?}");
    }

    #[test]
    fn check_work_dir_matches_gc_eligibility_and_separates_live_pids() {
        let dir = tempfile::tempdir().unwrap();
        let work_dir = dir.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();

        // Live PID only -> ok, reported separately, must NOT recommend `mend gc`.
        let live_pid = std::process::id();
        fs::create_dir_all(work_dir.join(format!("{live_pid}-12345-0"))).unwrap();
        let live_only = check_work_dir(&work_dir);
        assert_eq!(live_only.status, "ok", "{live_only:?}");
        assert!(live_only.detail.contains("live PID"));
        assert!(!live_only.detail.contains("mend gc"));

        // Recent non-PID entry (<1h) -> warns as leftover, must NOT recommend `mend gc`,
        // and still reports live PID separately.
        fs::create_dir_all(work_dir.join("recent-manual")).unwrap();
        let with_recent = check_work_dir(&work_dir);
        assert_eq!(with_recent.status, "warn", "{with_recent:?}");
        assert!(with_recent.detail.contains("1 leftover entry"));
        assert!(!with_recent.detail.contains("mend gc"));
        assert!(with_recent.detail.contains("1 kept for live PID"));

        // Dead PID entry -> eligible for GC -> recommends `mend gc` only for cleanable entries.
        let mut child = Command::new("/bin/true").spawn().unwrap();
        let dead_pid = child.id();
        let _ = child.wait().unwrap();
        fs::create_dir_all(work_dir.join(format!("{dead_pid}-99999-0"))).unwrap();
        let with_dead = check_work_dir(&work_dir);
        assert_eq!(with_dead.status, "warn", "{with_dead:?}");
        assert!(with_dead.detail.contains("2 leftover entries"));
        assert!(with_dead.detail.contains("1 removable via `mend gc`"));
        assert!(with_dead.detail.contains("1 kept for live PID"));
    }

    #[test]
    fn check_work_dir_reports_metadata_errors_as_unclassified_not_recent() {
        let dir = tempfile::tempdir().unwrap();
        let work_dir = dir.path().join("work");
        fs::create_dir_all(work_dir.join("broken-entry")).unwrap();

        let only_err = check_work_dir_with(&work_dir, |_, _| Err(anyhow::anyhow!("stat failed")));
        assert_eq!(only_err.status, "warn", "{only_err:?}");
        assert!(only_err.detail.contains("1 leftover entry"), "{only_err:?}");
        assert!(only_err.detail.contains("1 unclassified"), "{only_err:?}");
        assert!(
            !only_err.detail.contains("newer than 1h"),
            "metadata errors must not be reported as recent: {only_err:?}"
        );
        assert!(!only_err.detail.contains("mend gc"), "{only_err:?}");

        fs::create_dir_all(work_dir.join("recent-entry")).unwrap();
        let mixed = check_work_dir_with(&work_dir, |path, _| {
            if path.file_name().and_then(|n| n.to_str()) == Some("broken-entry") {
                Err(anyhow::anyhow!("stat failed"))
            } else {
                Ok(Some(WorkEntryState::Recent))
            }
        });
        assert_eq!(mixed.status, "warn", "{mixed:?}");
        assert!(mixed.detail.contains("2 leftover entries"), "{mixed:?}");
        assert!(mixed.detail.contains("1 newer than 1h"), "{mixed:?}");
        assert!(mixed.detail.contains("1 unclassified"), "{mixed:?}");
    }

    #[test]
    fn check_patched_files_flags_unreadable_and_invalid_manifests_as_partial() {
        let dir = tempfile::tempdir().unwrap();
        let conn = crate::db::open_at(&dir.path().join("mend.db")).unwrap();
        let patches_dir = dir.path().join("patches");

        for (idx, id) in ["pkg/good", "pkg/missing-meta", "pkg/broken-meta"]
            .into_iter()
            .enumerate()
        {
            crate::db::upsert_patch(
                &conn,
                &PatchRow {
                    id: id.into(),
                    package: "pkg".into(),
                    kind: PatchKind::File,
                    status: PatchStatus::Active,
                    created: 100 + idx as i64,
                    order: 100 + idx as i64,
                    crash_id: None,
                },
            )
            .unwrap();
        }

        fs::create_dir_all(patches_dir.join("pkg/good")).unwrap();
        fs::write(
            patches_dir.join("pkg/good/meta.toml"),
            "[[files]]\npath = \"/usr/share/pkg/a.js\"\n",
        )
        .unwrap();
        fs::create_dir_all(patches_dir.join("pkg/broken-meta")).unwrap();
        fs::write(patches_dir.join("pkg/broken-meta/meta.toml"), "not = [toml").unwrap();

        let check = check_patched_files(&conn, &patches_dir);
        assert_eq!(check.status, "warn", "{check:?}");
        assert!(check.detail.contains("partial count"), "{check:?}");
        assert!(check.detail.contains("1 file(s)"), "{check:?}");
        assert!(check.detail.contains("pkg/missing-meta"), "{check:?}");
        assert!(check.detail.contains("pkg/broken-meta"), "{check:?}");
    }

    #[test]
    fn check_patched_files_marks_empty_file_patch_manifests_as_unchecked() {
        let dir = tempfile::tempdir().unwrap();
        let conn = crate::db::open_at(&dir.path().join("mend.db")).unwrap();
        let patches_dir = dir.path().join("patches");

        crate::db::upsert_patch(
            &conn,
            &PatchRow {
                id: "pkg/empty-files".into(),
                package: "pkg".into(),
                kind: PatchKind::File,
                status: PatchStatus::Active,
                created: 100,
                order: 100,
                crash_id: None,
            },
        )
        .unwrap();
        fs::create_dir_all(patches_dir.join("pkg/empty-files")).unwrap();
        fs::write(
            patches_dir.join("pkg/empty-files/meta.toml"),
            "package = \"pkg\"\nkind = \"file\"\n",
        )
        .unwrap();

        let solo = check_patched_files(&conn, &patches_dir);
        assert_eq!(solo.status, "warn", "{solo:?}");
        assert!(solo.detail.contains("partial count"), "{solo:?}");
        assert!(solo.detail.contains("pkg/empty-files"), "{solo:?}");

        // Adding a valid active file patch still counts its paths while warning about the empty one.
        crate::db::upsert_patch(
            &conn,
            &PatchRow {
                id: "pkg/valid".into(),
                package: "pkg".into(),
                kind: PatchKind::File,
                status: PatchStatus::Active,
                created: 101,
                order: 101,
                crash_id: None,
            },
        )
        .unwrap();
        fs::create_dir_all(patches_dir.join("pkg/valid")).unwrap();
        fs::write(
            patches_dir.join("pkg/valid/meta.toml"),
            "[[files]]\npath = \"/usr/share/pkg/ok.js\"\n",
        )
        .unwrap();

        let combined = check_patched_files(&conn, &patches_dir);
        assert_eq!(combined.status, "warn", "{combined:?}");
        assert!(combined.detail.contains("partial count"), "{combined:?}");
        assert!(combined.detail.contains("1 file(s)"), "{combined:?}");
        assert!(combined.detail.contains("pkg/empty-files"), "{combined:?}");
        assert!(!combined.detail.contains("pkg/valid"), "{combined:?}");
    }

    #[test]
    fn check_database_work_dir_and_patched_files_report_accurate_counts() {
        let dir = tempfile::tempdir().unwrap();
        let db_file = dir.path().join("mend.db");
        let mut conn = crate::db::open_at(&db_file).unwrap();

        let sig = crate::signature::compute(&crate::signature::Input {
            source: Source::Coredump,
            target: "/usr/bin/demo",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let crash = Crash {
            time: 100,
            source: Source::Coredump,
            program: "demo".into(),
            ..Default::default()
        };
        let (crash_id, _) = crate::db::record_crash(&mut conn, &crash, &sig).unwrap();

        crate::db::upsert_patch(
            &conn,
            &PatchRow {
                id: "demo/fix".into(),
                package: "demo".into(),
                kind: PatchKind::File,
                status: PatchStatus::Active,
                created: 100,
                order: 100,
                crash_id: Some(crash_id),
            },
        )
        .unwrap();
        crate::db::upsert_patch(
            &conn,
            &PatchRow {
                id: "demo/disabled".into(),
                package: "demo".into(),
                kind: PatchKind::File,
                status: PatchStatus::Disabled,
                created: 101,
                order: 101,
                crash_id: None,
            },
        )
        .unwrap();

        let patches_dir = dir.path().join("patches");
        let patch_dir = patches_dir.join("demo/fix");
        fs::create_dir_all(&patch_dir).unwrap();
        fs::write(
            patch_dir.join("meta.toml"),
            "[[files]]\npath = \"/usr/share/demo/app.js\"\n\
             [[files]]\npath = \"/usr/share/demo/util.js\"\n",
        )
        .unwrap();

        let db_check = check_database(&conn, &db_file);
        assert_eq!(db_check.status, "ok");
        assert!(db_check.detail.contains("1 crash(es)"));
        assert!(db_check.detail.contains("1 open group(s)"));
        assert!(db_check.detail.contains("1 active patch(es)"));

        let patched = check_patched_files(&conn, &patches_dir);
        assert_eq!(patched.status, "ok");
        assert!(patched.detail.contains("1 active file patch(es)"));
        assert!(patched.detail.contains("2 file(s)"));
        assert!(patched.detail.contains("pacman -Qkk"));

        let work_dir = dir.path().join("work");
        assert_eq!(check_work_dir(&work_dir).status, "ok");
        fs::create_dir_all(work_dir.join("leftover-1")).unwrap();
        let dirty = check_work_dir(&work_dir);
        assert_eq!(dirty.status, "warn");
        assert!(dirty.detail.contains("1 leftover entry"));
    }
}
