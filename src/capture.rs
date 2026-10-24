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
        details: Some(json!({"reason": reason, "argv": argv}).to_string()),
    };
    let id = record(crash)?;
    eprintln!("\nmend recorded crash #{id}. Run `mend debug {id}` for details.");
    Ok(())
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
    let (id, group) = crate::db::record_crash(&mut conn, &crash, &signature)?;
    let notify = crate::daemon::notification_policy(
        group.last_notified,
        group.last_notified_version.as_deref(),
        group.version.as_deref(),
        crash.time,
        DEDUPE_SECONDS,
        false,
    );
    if notify && send_notification(&crash.program, id) {
        crate::db::mark_group_notified(
            &conn,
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

/// The sender can wait for the popup to be dismissed; a wrapped command's exit
/// must not. Once it has had time to show, count it as delivered.
fn send_notification(program: &str, id: i64) -> bool {
    let (tx, rx) = std::sync::mpsc::channel();
    let summary = format!("{program} failed");
    let body = format!("Crash #{id}. Click to debug with your agent.");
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
    use super::{Tail, write_stderr_log};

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
}
