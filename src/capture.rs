//! Shared child-process capture for `mend run` and opt-in desktop launches.

use std::io::{self, Read, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use serde_json::json;

const STDERR_LIMIT: usize = 64 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub launch_failure: Option<Duration>,
    pub runtime_reports: bool,
    pub ignore_session_signals: bool,
}

impl Options {
    pub const RUN: Self = Self {
        launch_failure: None,
        runtime_reports: false,
        ignore_session_signals: false,
    };
}

#[derive(Clone)]
pub(crate) struct Tail {
    bytes: std::collections::VecDeque<u8>,
    capacity: usize,
}

impl Tail {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            bytes: std::collections::VecDeque::with_capacity(capacity),
            capacity,
        }
    }
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.bytes.extend(bytes);
        let excess = self.bytes.len().saturating_sub(self.capacity);
        self.bytes.drain(..excess);
    }
    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.bytes.into_iter().collect()
    }
}

/// Run argv and return the child's shell-compatible exit status. No process exit occurs here.
pub fn run(argv: &[String], options: &Options) -> Result<i32> {
    let argv = if argv.first().is_some_and(|arg| arg == "--") {
        &argv[1..]
    } else {
        argv
    };
    ensure!(!argv.is_empty(), "mend run requires a command");
    ensure!(!argv[0].is_empty(), "empty executable");
    let mut child_cmd = Command::new(&argv[0]);
    child_cmd
        .args(&argv[1..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::piped());
    if options.runtime_reports {
        add_runtime_reports(&mut child_cmd, runtime_executable(argv));
    }
    let mut child = child_cmd
        .spawn()
        .with_context(|| format!("start {}", argv[0]))?;
    let started = Instant::now();
    let mut stderr = child.stderr.take().context("capture child stderr")?;
    let tail = Arc::new(Mutex::new(Tail::new(STDERR_LIMIT)));
    let reader_tail = Arc::clone(&tail);
    let tee = std::thread::spawn(move || -> io::Result<()> {
        let mut buf = [0u8; 8192];
        loop {
            let n = stderr.read(&mut buf)?;
            if n == 0 {
                break;
            }
            // Keep draining even if our own stderr is gone, or the child blocks.
            let mut err = io::stderr();
            let _ = err.write_all(&buf[..n]).and_then(|()| err.flush());
            reader_tail
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(&buf[..n]);
        }
        Ok(())
    });
    let status = child.wait()?;
    // Background helpers inherit the pipe; don't wait on them past the child.
    let deadline = Instant::now() + Duration::from_secs(1);
    while !tee.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if tee.is_finished() {
        tee.join()
            .map_err(|_| anyhow::anyhow!("stderr capture thread panicked"))??;
    }
    if status.success() {
        return Ok(0);
    }
    let (signal, exit_code) = crate::util::exit_reason(&status);
    if options.ignore_session_signals
        && signal
            .as_deref()
            .is_some_and(|s| matches!(s, "SIGHUP" | "SIGINT" | "SIGTERM"))
    {
        return Ok(0);
    }
    let reason = if options
        .launch_failure
        .is_some_and(|limit| exit_code.is_some() && started.elapsed() <= limit)
    {
        "launch-failed"
    } else {
        "exit"
    };
    record_failure(argv, signal, exit_code, reason, tail)?;
    Ok(status_code(&status))
}

fn status_code(status: &ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

fn record_failure(
    argv: &[String],
    signal: Option<String>,
    exit_code: Option<i64>,
    reason: &str,
    tail: Arc<Mutex<Tail>>,
) -> Result<()> {
    use std::path::Path;
    // `env FOO=1 app` and `flatpak run` wrappers should not own the crash.
    let command = runtime_executable(argv);
    let program = Path::new(command)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(command)
        .to_owned();
    let safe = crate::agent::redact::redact(&String::from_utf8_lossy(
        &tail
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .into_vec(),
    ));
    let stamp = crate::util::now_unix();
    let file = write_stderr_log(
        &crate::paths::data_dir().join("stderr"),
        stamp,
        &program,
        safe.as_bytes(),
    )?;
    let exe = crate::util::which(command).map(|p| p.to_string_lossy().into_owned());
    let package = exe
        .as_deref()
        .and_then(|p| crate::util::owning_package(Path::new(p)));
    let details = build_failure_details(reason, argv);
    let crash = crate::db::Crash {
        id: 0,
        time: stamp,
        source: crate::db::Source::Wrapper,
        program: program.clone(),
        exe,
        pid: None,
        signal,
        exit_code,
        package: package.as_ref().map(|p| p.0.clone()),
        version: package.map(|p| p.1),
        bundle_path: Some(file.to_string_lossy().into_owned()),
        details: Some(details),
    };
    let id = record(crash)?;
    eprintln!("\nmend recorded crash #{id}. Run `mend debug {id}` for details.");
    Ok(())
}

fn build_failure_details(reason: &str, argv: &[String]) -> String {
    let redacted_argv = crate::agent::redact::redact_argv(argv);
    json!({"reason": reason, "argv": redacted_argv}).to_string()
}

/// Writes one crash's stderr to its own file. Instances of one program can
/// fail in the same second, so the name carries our pid and creation never
/// replaces an existing log.
fn write_stderr_log(
    dir: &std::path::Path,
    stamp: i64,
    program: &str,
    text: &[u8],
) -> Result<std::path::PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let base = format!(
        "{stamp}-{}-{}",
        crate::util::safe_filename(program),
        std::process::id()
    );
    for attempt in 0u32.. {
        let file = match attempt {
            0 => dir.join(format!("{base}.log")),
            n => dir.join(format!("{base}-{n}.log")),
        };
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file)
        {
            Ok(mut out) => {
                out.write_all(text)
                    .with_context(|| format!("write {}", file.display()))?;
                return Ok(file);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("create {}", file.display())),
        }
    }
    unreachable!("stderr log names exhausted")
}

/// Records a crash from `mend run`/`mend launch` into its crash group and
/// notifies under the same policy the daemon uses for journal sources.
pub fn record(crash: crate::db::Crash) -> Result<i64> {
    let mut conn = crate::db::open()?;
    record_with_notifier(&mut conn, crash, send_notification)
}

fn record_with_notifier(
    conn: &mut rusqlite::Connection,
    crash: crate::db::Crash,
    notify_fn: impl FnOnce(&str, i64, bool) -> bool,
) -> Result<i64> {
    let reason = crash
        .details
        .as_deref()
        .and_then(|d| serde_json::from_str::<serde_json::Value>(d).ok())
        .and_then(|v| v.get("reason")?.as_str().map(str::to_owned))
        .or_else(|| crash.signal.clone());
    // Group interpreter failures by their traceback, so two different Python
    // exceptions in one program are separate bugs.
    let (frames, exception) = crash
        .bundle_path
        .as_deref()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .map(|text| crate::signature::parse_text_stack(&text))
        .unwrap_or_default();
    // A bare "exit" would merge every failure of one program into one group.
    let outcome = if reason.as_deref() == Some("launch-failed") {
        reason.clone()
    } else {
        crash
            .signal
            .clone()
            .or_else(|| crash.exit_code.map(|code| format!("exit {code}")))
            .or_else(|| reason.clone())
    };
    let signature = crate::signature::compute(&crate::signature::Input {
        source: crash.source,
        target: crash.exe.as_deref().unwrap_or(&crash.program),
        reason: exception.as_deref().or(outcome.as_deref()),
        frames: &frames,
    });
    let (id, group) = crate::db::record_crash(conn, &crash, &signature)?;
    let policy_ok = crate::daemon::notification_policy(
        group.last_notified,
        group.last_notified_version.as_deref(),
        group.version.as_deref(),
        crash.time,
        DEDUPE_SECONDS,
        false,
    );
    let (mut should_notify, mut is_regression) =
        crate::daemon::should_notify_for_status(&group.status, policy_ok);
    if is_regression && !crate::db::reopen_resolved_group(conn, group.id)? {
        should_notify = false;
        is_regression = false;
    }
    if should_notify && notify_fn(&crash.program, id, is_regression) {
        crate::db::mark_group_notified(
            conn,
            group.id,
            crash.time,
            group.version.as_deref(),
            false,
        )?;
    }
    Ok(id)
}

const DEDUPE_SECONDS: u64 = 60;

fn add_runtime_reports(command: &mut Command, executable: &str) {
    use std::path::Path;
    let name = Path::new(executable)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(executable)
        .to_ascii_lowercase();
    if name.starts_with("python") {
        command.env("PYTHONFAULTHANDLER", "1");
    }
    if name == "node" || name.starts_with("node-") || name == "electron" {
        let report_dir = crate::paths::data_dir().join("reports");
        let _ = std::fs::create_dir_all(&report_dir);
        let additions = format!(
            "--report-on-fatalerror --report-uncaught-exception --report-directory={}",
            report_dir.display()
        );
        let options = std::env::var("NODE_OPTIONS").unwrap_or_default();
        command.env(
            "NODE_OPTIONS",
            [options, additions]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" "),
        );
    }
    if name == "electron" {
        command.env("ELECTRON_ENABLE_STACK_DUMPING", "1");
    }
}

fn runtime_executable(argv: &[String]) -> &str {
    let mut index = usize::from(argv.first().is_some_and(|arg| {
        std::path::Path::new(arg)
            .file_name()
            .is_some_and(|name| name == "env")
    }));
    while argv
        .get(index)
        .is_some_and(|arg| arg == "--" || (arg.contains('=') && !arg.starts_with('-')))
    {
        index += 1;
    }
    argv.get(index)
        .map(String::as_str)
        .unwrap_or_else(|| argv.first().map(String::as_str).unwrap_or(""))
}

fn wrapper_notification_text(program: &str, id: i64, is_regression: bool) -> (String, String) {
    if is_regression {
        crate::daemon::regression_notification_text(program)
    } else {
        (
            format!("{program} failed"),
            format!("Crash #{id}. Click to debug with your agent."),
        )
    }
}

/// The sender can wait for the popup to be dismissed; a wrapped command's exit
/// must not. Once it has had time to show, count it as delivered.
fn send_notification(program: &str, id: i64, is_regression: bool) -> bool {
    let (tx, rx) = std::sync::mpsc::channel();
    let (summary, body) = wrapper_notification_text(program, id, is_regression);
    std::thread::spawn(move || {
        let sent = crate::daemon::notify::send_blocking(
            &summary,
            &body,
            Some(&["mend".into(), "debug".into(), id.to_string()]),
        );
        let _ = tx.send(sent);
    });
    rx.recv_timeout(Duration::from_secs(3)).unwrap_or(true)
}

#[cfg(test)]
mod tests {
    use super::{
        Tail, build_failure_details, record_with_notifier, wrapper_notification_text,
        write_stderr_log,
    };

    #[test]
    fn same_second_failures_keep_separate_stderr_logs() {
        let dir = tempfile::tempdir().unwrap();
        let first = write_stderr_log(dir.path(), 1_700_000_000, "sh", b"evidence-11").unwrap();
        let second = write_stderr_log(dir.path(), 1_700_000_000, "sh", b"evidence-12").unwrap();
        assert_ne!(first, second);
        assert_eq!(std::fs::read(&first).unwrap(), b"evidence-11");
        assert_eq!(std::fs::read(&second).unwrap(), b"evidence-12");
    }

    #[test]
    fn tail_keeps_last_capacity_bytes_in_bulk() {
        let mut tail = Tail::new(4);
        tail.push(b"ab");
        tail.push(b"cdef");
        assert_eq!(tail.into_vec(), b"cdef");
    }

    #[test]
    fn failure_details_redacts_secrets_in_argv() {
        let argv = vec![
            "curl".into(),
            "-H".into(),
            "Authorization: Bearer supersecret123456".into(),
            "--api-key=secret_val[1],2".into(),
            "--user".into(),
            "alice:hunter2".into(),
            "https://alice:p;ss@api.example.com/v1".into(),
        ];
        let details = build_failure_details("exit", &argv);
        let parsed: serde_json::Value = serde_json::from_str(&details).unwrap();
        let stored: Vec<&str> = parsed["argv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(stored[0], "curl");
        assert_eq!(stored[1], "-H");
        assert_eq!(stored[2], "Authorization: Bearer [REDACTED]");
        assert_eq!(stored[3], "--api-key=[REDACTED]");
        assert_eq!(stored[4], "--user");
        assert_eq!(stored[5], "[REDACTED]");
        assert_eq!(stored[6], "https://alice:[REDACTED]@api.example.com/v1");
        assert!(!details.contains("supersecret123456"));
        assert!(!details.contains("secret_val"));
        assert!(!details.contains("hunter2"));
        assert!(!details.contains("p;ss"));
    }

    #[test]
    fn record_does_not_overwrite_concurrent_mute_on_regression_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = crate::db::open_at(&dir.path().join("mend.db")).unwrap();
        let crash = crate::db::Crash {
            time: 1_000,
            source: crate::db::Source::Wrapper,
            program: "mytool".into(),
            exe: Some("/usr/bin/mytool".into()),
            exit_code: Some(1),
            details: Some(r#"{"reason":"exit","argv":["mytool"]}"#.into()),
            ..Default::default()
        };
        let sig = crate::signature::compute(&crate::signature::Input {
            source: crash.source,
            target: "/usr/bin/mytool",
            reason: Some("exit 1"),
            frames: &[],
        });
        let (_, group) = crate::db::record_crash(&mut conn, &crash, &sig).unwrap();
        crate::db::set_group_status(&conn, group.id, "muted").unwrap();

        // Conditional reopen must NOT flip a muted group back to open.
        assert!(!crate::db::reopen_resolved_group(&conn, group.id).unwrap());
        assert_eq!(
            crate::db::get_group(&conn, group.id)
                .unwrap()
                .unwrap()
                .status,
            "muted"
        );
    }

    #[test]
    fn record_respects_muted_and_reopens_resolved_wrapper_groups() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = crate::db::open_at(&dir.path().join("mend.db")).unwrap();
        let base_crash = || crate::db::Crash {
            time: 1_000,
            source: crate::db::Source::Wrapper,
            program: "mytool".into(),
            exe: Some("/usr/bin/mytool".into()),
            exit_code: Some(1),
            details: Some(r#"{"reason":"exit","argv":["mytool"]}"#.into()),
            ..Default::default()
        };

        // Initial crash notifies (non-regression).
        let mut calls = Vec::new();
        let id1 = record_with_notifier(&mut conn, base_crash(), |p, id, reg| {
            calls.push((p.to_owned(), id, reg));
            true
        })
        .unwrap();
        assert_eq!(calls, vec![("mytool".into(), id1, false)]);
        let group_id: i64 = conn
            .query_row("SELECT group_id FROM crashes WHERE id = ?1", [id1], |r| {
                r.get(0)
            })
            .unwrap();

        // Muted group must not notify even well past the dedupe window.
        crate::db::set_group_status(&conn, group_id, "muted").unwrap();
        calls.clear();
        let mut muted_crash = base_crash();
        muted_crash.time = 2_000;
        record_with_notifier(&mut conn, muted_crash, |p, id, reg| {
            calls.push((p.to_owned(), id, reg));
            true
        })
        .unwrap();
        assert!(calls.is_empty(), "muted group should not notify");
        assert_eq!(
            crate::db::get_group(&conn, group_id)
                .unwrap()
                .unwrap()
                .status,
            "muted"
        );

        // Resolved group reopens to "open" and notifies with regression wording.
        crate::db::set_group_status(&conn, group_id, "resolved").unwrap();
        let mut reg_crash = base_crash();
        reg_crash.time = 2_010;
        let id3 = record_with_notifier(&mut conn, reg_crash, |p, id, reg| {
            calls.push((p.to_owned(), id, reg));
            true
        })
        .unwrap();
        assert_eq!(calls, vec![("mytool".into(), id3, true)]);
        assert_eq!(
            crate::db::get_group(&conn, group_id)
                .unwrap()
                .unwrap()
                .status,
            "open"
        );

        let (summary, body) = wrapper_notification_text("mytool", id3, true);
        assert_eq!(summary, "Regression: mytool crashed again");
        assert_eq!(body, "Previously marked resolved — click to debug");
        let (summary, body) = wrapper_notification_text("mytool", id1, false);
        assert_eq!(summary, "mytool failed");
        assert_eq!(
            body,
            format!("Crash #{id1}. Click to debug with your agent.")
        );
    }
}
