//! Journal-backed sources: systemd-coredump, kernel OOM kills, failed user units.

#[cfg(feature = "systemd")]
use anyhow::Result;
use serde_json::{Map, Value};
use std::collections::HashMap;
#[cfg(feature = "systemd")]
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::{Duration, Instant};

use super::{Event, field};
use crate::db::Source;

const COREDUMP_ID: &str = "fc2e22bc6ee647b6b90729ab34a250b1";
const OOMD_ID: &str = "d989611b15e44c9dbf31e3c81256e4ed";
const UNIT_FAILURE_ID: &str = "d9b373ed55a64feb8242e02dbe79a49c";

#[cfg(feature = "systemd")]
#[repr(C)]
struct SdJournal {
    _private: [u8; 0],
}

#[cfg(feature = "systemd")]
#[link(name = "systemd")]
unsafe extern "C" {
    fn sd_journal_open(ret: *mut *mut SdJournal, flags: c_int) -> c_int;
    fn sd_journal_close(journal: *mut SdJournal);
    fn sd_journal_add_match(journal: *mut SdJournal, data: *const c_void, size: usize) -> c_int;
    fn sd_journal_add_disjunction(journal: *mut SdJournal) -> c_int;
    fn sd_journal_seek_tail(journal: *mut SdJournal) -> c_int;
    fn sd_journal_seek_cursor(journal: *mut SdJournal, cursor: *const c_char) -> c_int;
    fn sd_journal_get_cursor(journal: *mut SdJournal, cursor: *mut *mut c_char) -> c_int;
    fn sd_journal_get_realtime_usec(journal: *mut SdJournal, usec: *mut u64) -> c_int;
    fn sd_journal_test_cursor(journal: *mut SdJournal, cursor: *const c_char) -> c_int;
    fn sd_journal_previous(journal: *mut SdJournal) -> c_int;
    fn sd_journal_next(journal: *mut SdJournal) -> c_int;
    fn sd_journal_wait(journal: *mut SdJournal, timeout_usec: u64) -> c_int;
    fn sd_journal_get_data(
        journal: *mut SdJournal,
        field: *const c_char,
        data: *mut *const c_void,
        length: *mut usize,
    ) -> c_int;
}

#[derive(Clone, Copy)]
enum JournalKind {
    Coredump,
    Kernel,
    User,
    Combined,
}

#[cfg(feature = "systemd")]
const MAX_SD_JOURNAL_RAPID_FAILURES: u32 = 3;

#[cfg(feature = "systemd")]
#[derive(Debug)]
enum SdJournalError {
    Open(anyhow::Error),
    Runtime(anyhow::Error),
}

#[cfg(feature = "systemd")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitOutcome {
    Ready,
    Interrupted,
    Error(c_int),
}

#[cfg(feature = "systemd")]
fn classify_wait_result(rc: c_int) -> WaitOutcome {
    if rc >= 0 {
        WaitOutcome::Ready
    } else if rc == -libc::EINTR {
        WaitOutcome::Interrupted
    } else {
        WaitOutcome::Error(rc)
    }
}

/// Runs `follow` with exponential backoff on transient runtime errors, returning
/// `true` if the caller should fall back to `journalctl`.
#[cfg(feature = "systemd")]
fn run_sd_journal_with<F, S>(mut follow: F, mut sleep: S) -> bool
where
    F: FnMut() -> std::result::Result<(), SdJournalError>,
    S: FnMut(Duration),
{
    let mut delay = Duration::from_secs(1);
    let mut consecutive_failures = 0u32;
    loop {
        let started = Instant::now();
        match follow() {
            Ok(()) => return false,
            Err(SdJournalError::Open(error)) => {
                eprintln!("mend: sd_journal_open failed: {error:#}; using journalctl");
                return true;
            }
            Err(SdJournalError::Runtime(error)) => {
                if started.elapsed() > Duration::from_secs(60) {
                    delay = Duration::from_secs(1);
                    consecutive_failures = 0;
                }
                consecutive_failures += 1;
                if consecutive_failures >= MAX_SD_JOURNAL_RAPID_FAILURES {
                    eprintln!(
                        "mend: sd_journal follower failed {consecutive_failures} consecutive times: {error:#}; using journalctl"
                    );
                    return true;
                }
                eprintln!(
                    "mend: sd_journal follower transient error ({consecutive_failures}/{MAX_SD_JOURNAL_RAPID_FAILURES}): {error:#}; retrying in {}s",
                    delay.as_secs()
                );
                sleep(delay);
                delay = (delay * 2).min(Duration::from_secs(60));
            }
        }
    }
}

pub(super) fn spawn(tx: Sender<Event>) {
    #[cfg(feature = "systemd")]
    {
        thread::Builder::new()
            .name("mend-journal".into())
            .spawn(move || {
                if run_sd_journal_with(|| follow_sd_journal(&tx), thread::sleep) {
                    spawn_journalctl_fallback(tx);
                }
            })
            .ok();
    }
    #[cfg(not(feature = "systemd"))]
    {
        spawn_journalctl_fallback(tx);
    }
}

fn spawn_journalctl_fallback(tx: Sender<Event>) {
    let _ = thread::Builder::new()
        .name("mend-journalctl".into())
        .spawn(move || follow_journalctl(&tx, JournalKind::Combined));
}

const MAX_TRACKED_OOM_MEMCG: usize = 64;
/// Maximum delta between kernel `oom-kill:` summary and its `Killed process`
/// line (normally a few microseconds apart). Entries older than this expire so
/// skipped kills (e.g. already-exiting tasks) cannot poison a reused PID.
const OOM_MEMCG_MAX_AGE_USEC: u64 = 5_000_000;

struct TrackedOomMemcg {
    task: String,
    memcg: String,
    timestamp_usec: Option<u64>,
}

/// Tracks `task_memcg` paths from kernel `oom-kill:` summary lines so the
/// immediately-following `Memory cgroup out of memory: Killed process <pid>`
/// event carries its victim cgroup and user unit without emitting a duplicate.
#[derive(Default)]
struct OomMemcgTracker {
    by_pid: HashMap<i64, TrackedOomMemcg>,
}

impl OomMemcgTracker {
    fn prune(&mut self, now_usec: Option<u64>) {
        let Some(now) = now_usec else {
            return;
        };
        self.by_pid.retain(|_, entry| {
            entry
                .timestamp_usec
                .is_none_or(|ts| now.abs_diff(ts) <= OOM_MEMCG_MAX_AGE_USEC)
        });
    }

    fn observe_message(&mut self, message: &str, timestamp_usec: Option<u64>) {
        let Some((pid, task, memcg)) = parse_oom_kill_memcg(message) else {
            return;
        };
        self.prune(timestamp_usec);
        if self.by_pid.len() >= MAX_TRACKED_OOM_MEMCG {
            self.by_pid.clear();
        }
        self.by_pid.insert(
            pid,
            TrackedOomMemcg {
                task,
                memcg,
                timestamp_usec,
            },
        );
    }

    fn attach(&mut self, event: &mut Event) {
        if event.source != Source::Oom {
            return;
        }
        let event_ts = field(&event.fields, "__REALTIME_TIMESTAMP").and_then(|s| s.parse().ok());
        self.prune(event_ts);
        let Some(pid) = event.pid else {
            return;
        };
        let Some(entry) = self.by_pid.remove(&pid) else {
            return;
        };
        if entry.task != event.program {
            return;
        }
        if let (Some(e_ts), Some(t_ts)) = (event_ts, entry.timestamp_usec)
            && e_ts.abs_diff(t_ts) > OOM_MEMCG_MAX_AGE_USEC
        {
            return;
        }
        if let Some(unit) = extract_user_unit_from_memcg(&entry.memcg) {
            event
                .fields
                .insert("OOM_USER_UNIT".into(), Value::String(unit.to_owned()));
        }
        event
            .fields
            .insert("OOM_MEMCG".into(), Value::String(entry.memcg));
    }
}

fn parse_oom_kill_memcg(message: &str) -> Option<(i64, String, String)> {
    let tail = message.split_once("oom-kill:")?.1;
    // Linux formats `oom-kill:...,task_memcg=<path>,task=<comm>,pid=<pid>,uid=<uid>`,
    // and `<comm>` may contain commas or spaces. Anchor on `,pid=` from the right
    // and `,task=` before it so the full raw task name is preserved verbatim.
    let (before_pid, pid_and_rest) = tail.rsplit_once(",pid=")?;
    let pid: i64 = pid_and_rest
        .split([',', ' ', '\t', '\r', '\n'])
        .next()?
        .parse()
        .ok()?;
    let (before_task, raw_task) = before_pid
        .split_once(",task=")
        .or_else(|| before_pid.strip_prefix("task=").map(|t| ("", t)))?;
    if raw_task.is_empty() {
        return None;
    }
    let mut task_memcg = None;
    let mut oom_memcg = None;
    for part in before_task.split(',') {
        let token = part.trim();
        if let Some(v) = token.strip_prefix("task_memcg=") {
            let path = v.split_whitespace().next()?;
            if path.starts_with('/') {
                task_memcg = Some(path.to_owned());
            }
        } else if let Some(v) = token.strip_prefix("oom_memcg=") {
            let path = v.split_whitespace().next()?;
            if path.starts_with('/') {
                oom_memcg = Some(path.to_owned());
            }
        }
    }
    Some((pid, raw_task.to_owned(), task_memcg.or(oom_memcg)?))
}

fn extract_user_unit_from_memcg(memcg: &str) -> Option<&str> {
    let idx = memcg.find("/user@")?;
    let after_user = &memcg[idx + "/user@".len()..];
    let (uid_svc, rest) = after_user.split_once('/')?;
    let uid = uid_svc.strip_suffix(".service")?;
    if uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.rsplit('/')
        .find(|seg| seg.ends_with(".scope") || seg.ends_with(".service"))
}

fn is_known_message_id(id: Option<&str>) -> bool {
    matches!(id, Some(COREDUMP_ID | OOMD_ID | UNIT_FAILURE_ID))
}

#[cfg_attr(not(any(feature = "systemd", test)), allow(dead_code))]
fn is_interesting_kernel_message(message: &str) -> bool {
    oom_killed(message).is_some() || super::gpu::parse(message).is_some()
}

#[cfg(feature = "systemd")]
fn follow_sd_journal(tx: &Sender<Event>) -> std::result::Result<(), SdJournalError> {
    let mut journal = std::ptr::null_mut();
    // SAFETY: libsystemd initializes `journal` on success and owns its internals.
    let rc = unsafe { sd_journal_open(&mut journal, 0) };
    if rc < 0 || journal.is_null() {
        return Err(SdJournalError::Open(anyhow::anyhow!(
            "sd_journal_open returned {rc}"
        )));
    }
    let guard = JournalGuard(journal);
    let conn = crate::db::open().map_err(SdJournalError::Runtime)?;
    add_journal_match(guard.0, &format!("MESSAGE_ID={COREDUMP_ID}"))
        .map_err(SdJournalError::Runtime)?;
    // OR the match groups: kernel records are selected by transport, then
    // unit-manager failures by message ID. Each match is applied in libsystemd.
    // SAFETY: `guard.0` is a valid open journal.
    let rc = unsafe { sd_journal_add_disjunction(guard.0) };
    if rc < 0 {
        return Err(SdJournalError::Runtime(anyhow::anyhow!(
            "sd_journal_add_disjunction returned {rc}"
        )));
    }
    add_journal_match(guard.0, "_TRANSPORT=kernel").map_err(SdJournalError::Runtime)?;
    // SAFETY: `guard.0` is a valid open journal.
    let rc = unsafe { sd_journal_add_disjunction(guard.0) };
    if rc < 0 {
        return Err(SdJournalError::Runtime(anyhow::anyhow!(
            "sd_journal_add_disjunction returned {rc}"
        )));
    }
    add_journal_match(guard.0, &format!("MESSAGE_ID={OOMD_ID}"))
        .map_err(SdJournalError::Runtime)?;
    // SAFETY: `guard.0` is a valid open journal.
    let rc = unsafe { sd_journal_add_disjunction(guard.0) };
    if rc < 0 {
        return Err(SdJournalError::Runtime(anyhow::anyhow!(
            "sd_journal_add_disjunction returned {rc}"
        )));
    }
    add_journal_match(guard.0, &format!("MESSAGE_ID={UNIT_FAILURE_ID}"))
        .map_err(SdJournalError::Runtime)?;
    let saved_cursor =
        crate::db::get_state(&conn, "journal_cursor").map_err(SdJournalError::Runtime)?;
    seek_resume_position(guard.0, saved_cursor.as_deref());
    let mut oom_memcg = OomMemcgTracker::default();
    loop {
        // Drain first so entries written while the daemon was down are read
        // immediately after resuming, not on the next unrelated journal write.
        loop {
            // SAFETY: `guard.0` is a valid open journal.
            let rc = unsafe { sd_journal_next(guard.0) };
            if rc < 0 {
                return Err(SdJournalError::Runtime(anyhow::anyhow!(
                    "sd_journal_next returned {rc}"
                )));
            }
            if rc == 0 {
                break;
            }
            // Early filter before querying the remaining fields, cursor, or timestamp:
            // noisy kernel messages are discarded after reading only MESSAGE_ID and MESSAGE.
            let message_id = read_field(guard.0, c"MESSAGE_ID");
            let mut fields = Map::new();
            if is_known_message_id(message_id.as_deref()) {
                if let Some(id) = message_id {
                    fields.insert("MESSAGE_ID".into(), Value::String(id));
                }
                if let Some(msg) = read_field(guard.0, c"MESSAGE") {
                    fields.insert("MESSAGE".into(), Value::String(msg));
                }
            } else {
                let Some(msg) = read_field(guard.0, c"MESSAGE") else {
                    continue;
                };
                if msg.contains("oom-kill:") {
                    let mut usec = 0;
                    // SAFETY: `guard.0` points at the current entry; `usec` is a valid out pointer.
                    let ts = (unsafe { sd_journal_get_realtime_usec(guard.0, &mut usec) } >= 0)
                        .then_some(usec);
                    oom_memcg.observe_message(&msg, ts);
                }
                if !is_interesting_kernel_message(&msg) {
                    continue;
                }
                if let Some(id) = message_id {
                    fields.insert("MESSAGE_ID".into(), Value::String(id));
                }
                fields.insert("MESSAGE".into(), Value::String(msg));
            }
            read_remaining_fields(guard.0, &mut fields);
            let Some(cursor) = journal_cursor(guard.0) else {
                continue;
            };
            fields.insert("__CURSOR".into(), Value::String(cursor));
            // Entry metadata isn't returned by sd_journal_get_data.
            let mut usec = 0;
            // SAFETY: `guard.0` points at the current entry; `usec` is a valid out pointer.
            if unsafe { sd_journal_get_realtime_usec(guard.0, &mut usec) } >= 0 {
                fields.insert(
                    "__REALTIME_TIMESTAMP".into(),
                    Value::String(usec.to_string()),
                );
            }
            if let Some(mut event) = parse_fields(fields, JournalKind::Combined) {
                oom_memcg.attach(&mut event);
                if tx.send(event).is_err() {
                    return Ok(());
                }
            }
        }
        // Infinite wait blocks until journal activity; `sd_journal_wait` calls
        // `sd_journal_process` internally before returning.
        // SAFETY: `guard.0` remains valid until the guard is dropped.
        let rc = unsafe { sd_journal_wait(guard.0, u64::MAX) };
        match classify_wait_result(rc) {
            WaitOutcome::Ready => {}
            WaitOutcome::Interrupted => continue,
            WaitOutcome::Error(rc) => {
                return Err(SdJournalError::Runtime(anyhow::anyhow!(
                    "sd_journal_wait returned {rc}"
                )));
            }
        }
    }
}

#[cfg(feature = "systemd")]
fn seek_resume_position(journal: *mut SdJournal, cursor: Option<&str>) {
    let result = cursor.and_then(|cursor| {
        let cursor_c = CString::new(cursor).ok()?;
        // SAFETY: journal is open and cursor_c is NUL terminated for the call.
        if unsafe { sd_journal_seek_cursor(journal, cursor_c.as_ptr()) } < 0 {
            return None;
        }
        // Position on the saved entry, then verify that the journal still has it.
        // SAFETY: journal is open and positioned at the requested cursor.
        if unsafe { sd_journal_next(journal) } <= 0 {
            return None;
        }
        // SAFETY: journal is open and currently points at an entry.
        (unsafe { sd_journal_test_cursor(journal, cursor_c.as_ptr()) } > 0).then_some(())
    });
    if cursor.is_some() && result.is_none() {
        eprintln!("mend: saved journal cursor is unavailable; resuming from tail");
    }
    if result.is_some() {
        // `sd_journal_next` in the event loop advances from the saved entry.
        return;
    }
    // First run and invalid/vacuumed cursors intentionally start at the tail.
    // SAFETY: journal is valid and open.
    unsafe { sd_journal_seek_tail(journal) };
    // SAFETY: moves to the last matching entry, before future next() calls.
    unsafe { sd_journal_previous(journal) };
}

#[cfg(feature = "systemd")]
fn journal_cursor(journal: *mut SdJournal) -> Option<String> {
    let mut cursor = std::ptr::null_mut();
    // SAFETY: libsystemd allocates cursor on success; it is freed with libc::free.
    let rc = unsafe { sd_journal_get_cursor(journal, &mut cursor) };
    if rc < 0 || cursor.is_null() {
        return None;
    }
    // SAFETY: cursor is a valid NUL-terminated allocation returned by libsystemd.
    let value = unsafe { CStr::from_ptr(cursor) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: sd_journal_get_cursor allocates with malloc.
    unsafe { libc::free(cursor.cast()) };
    Some(value)
}

#[cfg(feature = "systemd")]
fn add_journal_match(journal: *mut SdJournal, value: &str) -> Result<()> {
    // SAFETY: `value` contains no NUL and remains alive until the call returns.
    let rc = unsafe { sd_journal_add_match(journal, value.as_ptr().cast(), value.len()) };
    if rc < 0 {
        anyhow::bail!("sd_journal_add_match returned {rc}");
    }
    Ok(())
}

#[cfg(feature = "systemd")]
struct JournalGuard(*mut SdJournal);

#[cfg(feature = "systemd")]
impl Drop for JournalGuard {
    fn drop(&mut self) {
        // SAFETY: this guard uniquely owns the handle returned by sd_journal_open.
        unsafe { sd_journal_close(self.0) };
    }
}

#[cfg(feature = "systemd")]
const REMAINING_FIELDS: &[&CStr] = &[
    c"_PID",
    c"_UID",
    c"COREDUMP_UID",
    c"COREDUMP_OWNER_UID",
    c"COREDUMP_COMM",
    c"COREDUMP_EXE",
    c"COREDUMP_PID",
    c"COREDUMP_SIGNAL",
    c"COREDUMP_SIGNAL_NAME",
    c"COREDUMP_CGROUP",
    c"COREDUMP_USER_UNIT",
    c"COREDUMP_UNIT",
    c"COREDUMP_TIMESTAMP",
    c"COREDUMP_FILENAME",
    c"COREDUMP_CMDLINE",
    c"UNIT",
    c"USER_UNIT",
    c"OBJECT_SYSTEMD_UNIT",
    c"JOB_RESULT",
    c"UNIT_RESULT",
    c"UID",
];

#[cfg(feature = "systemd")]
fn read_field(journal: *mut SdJournal, key: &CStr) -> Option<String> {
    let mut data = std::ptr::null();
    let mut length = 0;
    // SAFETY: output pointers are valid and the returned data is copied immediately.
    let rc = unsafe { sd_journal_get_data(journal, key.as_ptr(), &mut data, &mut length) };
    if rc < 0 || data.is_null() {
        return None;
    }
    // SAFETY: libsystemd returned `length` readable bytes for this field.
    let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), length) };
    let separator = bytes.iter().position(|byte| *byte == b'=')?;
    Some(String::from_utf8_lossy(&bytes[separator + 1..]).into_owned())
}

#[cfg(feature = "systemd")]
fn read_remaining_fields(journal: *mut SdJournal, fields: &mut Map<String, Value>) {
    for key in REMAINING_FIELDS {
        if let Some(value) = read_field(journal, key)
            && let Ok(name) = key.to_str()
        {
            fields.insert(name.to_owned(), Value::String(value));
        }
    }
}

fn journalctl_args(kind: JournalKind, cursor: Option<&str>) -> Vec<String> {
    match kind {
        JournalKind::Coredump => vec![
            "-f".into(),
            "-n".into(),
            "0".into(),
            "-o".into(),
            "json".into(),
            format!("MESSAGE_ID={COREDUMP_ID}"),
        ],
        JournalKind::Kernel => vec![
            "-k".into(),
            "-f".into(),
            "-n".into(),
            "0".into(),
            "-o".into(),
            "json".into(),
            "--grep".into(),
            "Killed process|amdgpu|i915|^xe |nouveau|NVRM: Xid".into(),
        ],
        JournalKind::User => vec![
            "-f".into(),
            "-n".into(),
            "0".into(),
            "-o".into(),
            "json".into(),
            "--output-fields=MESSAGE_ID,MESSAGE,_UID,USER_UNIT,UNIT,OBJECT_SYSTEMD_UNIT,JOB_RESULT,UNIT_RESULT".into(),
            format!("MESSAGE_ID={UNIT_FAILURE_ID}"),
            "+".into(),
            format!("MESSAGE_ID={OOMD_ID}"),
        ],
        JournalKind::Combined => {
            let mut args = vec!["-f".into(), "-o".into(), "json".into()];
            if let Some(cursor) = cursor {
                args.push(format!("--after-cursor={cursor}"));
            } else {
                args.push("-n".into());
                args.push("0".into());
            }
            // Do not apply `--grep` across disjunctions: it filters out coredump,
            // oomd, and unit-failure entries whose MESSAGE text is localized or absent.
            // Kernel noise is filtered accurately in `parse_fields`.
            args.extend([
                "--output-fields=MESSAGE_ID,MESSAGE,_UID,_PID,COREDUMP_UID,COREDUMP_OWNER_UID,COREDUMP_COMM,COREDUMP_EXE,COREDUMP_PID,COREDUMP_SIGNAL,COREDUMP_SIGNAL_NAME,COREDUMP_FILENAME,COREDUMP_CMDLINE,COREDUMP_CGROUP,COREDUMP_USER_UNIT,COREDUMP_UNIT,COREDUMP_TIMESTAMP,UNIT,USER_UNIT,OBJECT_SYSTEMD_UNIT,JOB_RESULT,UNIT_RESULT,UID,__CURSOR,__REALTIME_TIMESTAMP".into(),
                format!("MESSAGE_ID={COREDUMP_ID}"),
                "+".into(),
                "_TRANSPORT=kernel".into(),
                "+".into(),
                format!("MESSAGE_ID={OOMD_ID}"),
                "+".into(),
                format!("MESSAGE_ID={UNIT_FAILURE_ID}"),
            ]);
            args
        }
    }
}

fn follow_journalctl(tx: &Sender<Event>, kind: JournalKind) {
    follow_journalctl_bin("journalctl", tx, kind);
}

const MAX_JOURNALCTL_STDERR: usize = 4096;

fn cursor_rejected_stderr(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        (lower.contains("failed to seek to cursor:") && lower.contains("invalid argument"))
            || lower.contains("invalid cursor")
            || lower.contains("malformed cursor")
            || lower.contains("bad cursor")
    })
}

fn should_clear_cursor(
    status: std::process::ExitStatus,
    kind: JournalKind,
    cursor: Option<&str>,
    stderr: &str,
    saw_output: bool,
) -> bool {
    matches!(kind, JournalKind::Combined)
        && cursor.is_some()
        && !saw_output
        && status.code().is_some_and(|code| code != 0)
        && cursor_rejected_stderr(stderr)
}

fn read_bounded_stderr(mut stderr: impl Read) -> String {
    let mut kept = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match stderr.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_JOURNALCTL_STDERR.saturating_sub(kept.len());
                if remaining > 0 {
                    kept.extend_from_slice(&buf[..n.min(remaining)]);
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&kept).into_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JournalctlStep {
    /// Follower should stop (binary missing or receiver dropped).
    Stop,
    /// Follower exited; retry after backoff. `clear_cursor` is true only when
    /// journalctl itself confirmed it rejected the saved cursor.
    Retry { clear_cursor: bool },
}

fn run_journalctl_once(
    program: &str,
    tx: &Sender<Event>,
    kind: JournalKind,
    cursor: Option<&str>,
) -> JournalctlStep {
    let mut cmd = Command::new(program);
    cmd.args(journalctl_args(kind, cursor))
        .env("LC_MESSAGES", "C")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match cmd.spawn() {
        Ok(mut child) => {
            let stderr_reader = child
                .stderr
                .take()
                .map(|stderr| thread::spawn(move || read_bounded_stderr(stderr)));
            let mut saw_output = false;
            let mut oom_memcg = OomMemcgTracker::default();
            if let Some(stdout) = child.stdout.take() {
                for line in BufReader::new(stdout)
                    .lines()
                    .map_while(std::result::Result::ok)
                {
                    saw_output = true;
                    let Ok(Value::Object(fields)) = serde_json::from_str::<Value>(&line) else {
                        continue;
                    };
                    if !is_known_message_id(field(&fields, "MESSAGE_ID").as_deref())
                        && let Some(msg) = field(&fields, "MESSAGE")
                    {
                        let ts = field(&fields, "__REALTIME_TIMESTAMP")
                            .and_then(|s| s.parse::<u64>().ok());
                        oom_memcg.observe_message(&msg, ts);
                    }
                    if let Some(mut event) = parse_fields(fields, kind) {
                        oom_memcg.attach(&mut event);
                        if tx.send(event).is_err() {
                            let _ = child.kill();
                            let _ = child.wait();
                            if let Some(handle) = stderr_reader {
                                let _ = handle.join();
                            }
                            return JournalctlStep::Stop;
                        }
                    }
                }
            }
            let status = child.wait().ok();
            let stderr = stderr_reader
                .and_then(|handle| handle.join().ok())
                .unwrap_or_default();
            let clear_cursor =
                status.is_some_and(|st| should_clear_cursor(st, kind, cursor, &stderr, saw_output));
            JournalctlStep::Retry { clear_cursor }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            eprintln!("mend: journalctl not found; disabling journal follower");
            JournalctlStep::Stop
        }
        Err(error) => {
            eprintln!("mend: start journalctl follower: {error}");
            JournalctlStep::Retry {
                clear_cursor: false,
            }
        }
    }
}

fn follow_journalctl_bin(program: &str, tx: &Sender<Event>, kind: JournalKind) {
    let mut delay = Duration::from_secs(1);
    loop {
        let started = Instant::now();
        let cursor = crate::db::open()
            .and_then(|conn| crate::db::get_state(&conn, "journal_cursor"))
            .ok()
            .flatten();
        match run_journalctl_once(program, tx, kind, cursor.as_deref()) {
            JournalctlStep::Stop => return,
            JournalctlStep::Retry { clear_cursor } => {
                if clear_cursor && let Ok(conn) = crate::db::open() {
                    eprintln!("mend: journalctl rejected the saved cursor; resuming from tail");
                    let _ = crate::db::remove_state(&conn, "journal_cursor");
                }
            }
        }
        if started.elapsed() > Duration::from_secs(60) {
            delay = Duration::from_secs(1);
        }
        thread::sleep(delay);
        delay = (delay * 2).min(Duration::from_secs(60));
    }
}

/// Parses one `journalctl -o json` line.
#[cfg(test)]
fn parse_journal_line(line: &str, kind: JournalKind) -> Option<Event> {
    match serde_json::from_str(line).ok()? {
        Value::Object(fields) => parse_fields(fields, kind),
        _ => None,
    }
}

fn parse_fields(fields: Map<String, Value>, kind: JournalKind) -> Option<Event> {
    let kind = if matches!(kind, JournalKind::Combined) {
        match field(&fields, "MESSAGE_ID").as_deref() {
            Some(COREDUMP_ID) => JournalKind::Coredump,
            Some(UNIT_FAILURE_ID) => JournalKind::User,
            Some(OOMD_ID) => JournalKind::User,
            _ => JournalKind::Kernel,
        }
    } else {
        kind
    };
    match kind {
        JournalKind::Coredump => {
            let uid = field(&fields, "COREDUMP_UID")
                .or_else(|| field(&fields, "COREDUMP_OWNER_UID"))
                .or_else(|| field(&fields, "_UID"))?
                .parse()
                .ok()?;
            let exe = field(&fields, "COREDUMP_EXE").filter(|v| v.starts_with('/'));
            let comm = field(&fields, "COREDUMP_COMM").unwrap_or_else(|| "unknown".into());
            let program = exe
                .as_deref()
                .and_then(|p| Path::new(p).file_name())
                .and_then(|s| s.to_str())
                .unwrap_or(&comm)
                .to_owned();
            Some(Event {
                source: Source::Coredump,
                program,
                exe,
                pid: field(&fields, "COREDUMP_PID").and_then(|v| v.parse().ok()),
                signal: field(&fields, "COREDUMP_SIGNAL_NAME").or_else(|| {
                    field(&fields, "COREDUMP_SIGNAL")
                        .and_then(|n| n.parse::<i32>().ok())
                        .map(crate::util::signal_name)
                }),
                bundle_path: field(&fields, "COREDUMP_FILENAME"),
                uid: Some(uid),
                journal_cursor: field(&fields, "__CURSOR"),
                fields,
            })
        }
        JournalKind::Kernel => {
            let message = field(&fields, "MESSAGE")?;
            if oom_killed(&message).is_some() {
                return parse_oom(fields);
            }
            let mut event = super::gpu::parse(&message)?;
            event.journal_cursor = field(&fields, "__CURSOR");
            if let Some(ts) = fields.get("__REALTIME_TIMESTAMP") {
                event
                    .fields
                    .insert("__REALTIME_TIMESTAMP".into(), ts.clone());
            }
            Some(event)
        }
        JournalKind::User => {
            if field(&fields, "MESSAGE_ID").as_deref() == Some(OOMD_ID) {
                return super::oomd::parse(&fields);
            }
            let message = field(&fields, "MESSAGE").unwrap_or_default();
            let failed = field(&fields, "MESSAGE_ID").as_deref() == Some(UNIT_FAILURE_ID);
            if !failed {
                return None;
            }
            let unit = field(&fields, "USER_UNIT")
                .or_else(|| field(&fields, "UNIT"))
                .or_else(|| message.split_once(':').map(|(prefix, _)| prefix.to_owned()))
                .unwrap_or_else(|| "user unit".into());
            if unit == "mendd.service" {
                return None;
            }
            Some(Event {
                source: Source::Unit,
                program: unit,
                exe: None,
                pid: field(&fields, "_PID").and_then(|v| v.parse().ok()),
                signal: None,
                bundle_path: None,
                uid: field(&fields, "_UID").and_then(|v| v.parse().ok()),
                journal_cursor: field(&fields, "__CURSOR"),
                fields,
            })
        }
        JournalKind::Combined => None,
    }
}

fn parse_oom(fields: Map<String, Value>) -> Option<Event> {
    let message = field(&fields, "MESSAGE")?;
    let (pid, comm) = oom_killed(&message)?;
    let uid = field(&fields, "UID")
        .or_else(|| {
            message
                .split_whitespace()
                .find_map(|part| part.strip_prefix("UID:").map(str::to_owned))
        })
        .and_then(|v| v.parse().ok());
    Some(Event {
        source: Source::Oom,
        program: comm.clone(),
        exe: None,
        pid: Some(pid),
        signal: Some("OOM kill".into()),
        bundle_path: None,
        uid,
        journal_cursor: field(&fields, "__CURSOR"),
        fields,
    })
}

fn oom_killed(message: &str) -> Option<(i64, String)> {
    let marker = [
        "Out of memory: Killed process ",
        "Memory cgroup out of memory: Killed process ",
    ]
    .iter()
    .find(|marker| message.contains(**marker))?;
    let start = message.find(marker)? + marker.len();
    let tail = &message[start..];
    let (pid, rest) = tail.split_once(' ')?;
    let pid = pid.parse().ok()?;
    let comm = rest.strip_prefix('(')?.split(')').next()?.to_owned();
    Some((pid, comm))
}

#[cfg(test)]
mod tests {
    use super::super::interesting_fields;
    use super::*;

    #[test]
    fn parses_coredump_and_oom() {
        let line = r#"{"COREDUMP_UID":"1000","COREDUMP_COMM":"long-name-truncated","COREDUMP_EXE":"/usr/bin/real-name","COREDUMP_PID":"42","COREDUMP_SIGNAL_NAME":"SEGV","COREDUMP_ENVIRON":"sensitive"}"#;
        let event = parse_journal_line(line, JournalKind::Coredump).unwrap();
        assert_eq!(event.program, "real-name");
        assert_eq!(event.pid, Some(42));
        let details = interesting_fields(&event.fields);
        assert!(details.contains_key("COREDUMP_EXE"));
        assert!(!details.contains_key("COREDUMP_ENVIRON"));
        let oom = parse_journal_line(
            r#"{"MESSAGE":"Out of memory: Killed process 1234 (foo) total-vm:12345kB, anon-rss:1000kB, file-rss:2kB, shmem-rss:0kB, UID:1000 pgtables:20kB oom_score_adj:0"}"#,
            JournalKind::Kernel,
        )
        .unwrap();
        assert_eq!(oom.uid, Some(1000));
        assert_eq!(oom.pid, Some(1234));
        assert!(
            parse_journal_line(
                r#"{"MESSAGE":"oom-kill:constraint=CONSTRAINT_NONE,task=foo,pid=1234,uid=1000"}"#,
                JournalKind::Kernel
            )
            .is_none()
        );
        let cgroup = parse_journal_line(
            r#"{"MESSAGE":"Memory cgroup out of memory: Killed process 77 (worker) total-vm:5kB, UID:1000"}"#,
            JournalKind::Kernel,
        )
        .unwrap();
        assert_eq!(cgroup.program, "worker");

        let mut tracker = OomMemcgTracker::default();
        tracker.observe_message(
            "oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=user.slice,mems_allowed=0,oom_memcg=/user.slice/user-1000.slice/user@1000.service/app.slice/run-p787636-i809360.scope,task_memcg=/user.slice/user-1000.slice/user@1000.service/app.slice/run-p787636-i809360.scope,task=worker,pid=77,uid=1000",
            Some(10_000_000),
        );
        let mut cgroup = cgroup;
        cgroup.fields.insert(
            "__REALTIME_TIMESTAMP".into(),
            Value::String("10000100".into()),
        );
        tracker.attach(&mut cgroup);
        assert_eq!(
            field(&cgroup.fields, "OOM_USER_UNIT").as_deref(),
            Some("run-p787636-i809360.scope")
        );

        // Stale or task-mismatched PID entries must not attach metadata to unrelated victims.
        tracker.observe_message(
            "oom-kill:constraint=CONSTRAINT_MEMCG,task_memcg=/machine.slice/libpod-1.scope,task=other,pid=77,uid=1000",
            Some(10_000_000),
        );
        let mut wrong_task = parse_journal_line(
            r#"{"MESSAGE":"Memory cgroup out of memory: Killed process 77 (worker) total-vm:5kB, UID:1000","__REALTIME_TIMESTAMP":"10000100"}"#,
            JournalKind::Kernel,
        )
        .unwrap();
        tracker.attach(&mut wrong_task);
        assert!(field(&wrong_task.fields, "OOM_MEMCG").is_none());

        tracker.observe_message(
            "oom-kill:constraint=CONSTRAINT_MEMCG,task_memcg=/machine.slice/libpod-1.scope,task=worker,pid=77,uid=1000",
            Some(10_000_000),
        );
        let mut stale = parse_journal_line(
            r#"{"MESSAGE":"Memory cgroup out of memory: Killed process 77 (worker) total-vm:5kB, UID:1000","__REALTIME_TIMESTAMP":"20000000"}"#,
            JournalKind::Kernel,
        )
        .unwrap();
        tracker.attach(&mut stale);
        assert!(field(&stale.fields, "OOM_MEMCG").is_none());

        // Task names containing commas, `task=`, or trailing spaces must match verbatim.
        for name in ["worker", "worker,1", "worker ", "a,task=x"] {
            tracker.observe_message(
                &format!(
                    "oom-kill:constraint=CONSTRAINT_MEMCG,task_memcg=/machine.slice/libpod-1.scope,task={name},pid=88,uid=1000"
                ),
                Some(30_000_000),
            );
            let mut ev = parse_journal_line(
                &format!(
                    r#"{{"MESSAGE":"Memory cgroup out of memory: Killed process 88 ({name}) total-vm:5kB, UID:1000","__REALTIME_TIMESTAMP":"30000050"}}"#
                ),
                JournalKind::Kernel,
            )
            .unwrap();
            tracker.attach(&mut ev);
            assert_eq!(
                field(&ev.fields, "OOM_MEMCG").as_deref(),
                Some("/machine.slice/libpod-1.scope"),
                "task={name:?}"
            );
        }

        assert_eq!(
            extract_user_unit_from_memcg(
                "/user.slice/user-1000.slice/user@1000.service/app.slice/my-worker.service/sub"
            ),
            Some("my-worker.service")
        );
        // Task names containing commas, `task=`, or trailing spaces must match verbatim.
        for name in ["worker", "worker,1", "worker ", "a,task=x"] {
            tracker.observe_message(
                &format!(
                    "oom-kill:constraint=CONSTRAINT_MEMCG,task_memcg=/machine.slice/libpod-1.scope,task={name},pid=88,uid=1000"
                ),
                Some(30_000_000),
            );
            let mut ev = parse_journal_line(
                &format!(
                    r#"{{"MESSAGE":"Memory cgroup out of memory: Killed process 88 ({name}) total-vm:5kB, UID:1000","__REALTIME_TIMESTAMP":"30000050"}}"#
                ),
                JournalKind::Kernel,
            )
            .unwrap();
            tracker.attach(&mut ev);
            assert_eq!(
                field(&ev.fields, "OOM_MEMCG").as_deref(),
                Some("/machine.slice/libpod-1.scope"),
                "task={name:?}"
            );
        }

        assert_eq!(
            extract_user_unit_from_memcg("/machine.slice/libpod-123.scope/container"),
            None
        );
    }

    #[test]
    fn coredump_uses_numeric_signal_and_oom_without_uid_is_preserved() {
        let event = parse_journal_line(
            r#"{"COREDUMP_UID":"1000","COREDUMP_COMM":"worker","COREDUMP_SIGNAL":"11"}"#,
            JournalKind::Coredump,
        )
        .unwrap();
        assert_eq!(event.signal.as_deref(), Some("SIGSEGV"));
        let oom = parse_journal_line(
            r#"{"MESSAGE":"Out of memory: Killed process 77 (worker) total-vm:5kB"}"#,
            JournalKind::Kernel,
        )
        .unwrap();
        assert_eq!(oom.uid, None);
        assert_eq!(oom.program, "worker");
    }

    #[test]
    fn unit_parser() {
        let fixture = r#"{"MESSAGE":"mend-spike-fail.service: Failed with result 'exit-code'.","MESSAGE_ID":"d9b373ed55a64feb8242e02dbe79a49c","USER_UNIT":"mend-spike-fail.service","UNIT_RESULT":"exit-code","_UID":"1000"}"#;
        let e = parse_journal_line(fixture, JournalKind::User).unwrap();
        assert_eq!(e.source, Source::Unit);
        assert_eq!(e.program, "mend-spike-fail.service");
        assert_eq!(
            parse_journal_line(fixture, JournalKind::Combined)
                .unwrap()
                .program,
            "mend-spike-fail.service"
        );
        let preferred = parse_journal_line(
            r#"{"MESSAGE_ID":"d9b373ed55a64feb8242e02dbe79a49c","USER_UNIT":"preferred.service","UNIT":"user@1000.service","MESSAGE":"prefix.service: Failed with result 'exit-code'."}"#,
            JournalKind::User,
        )
        .unwrap();
        assert_eq!(preferred.program, "preferred.service");
        assert!(
            parse_journal_line(
                r#"{"MESSAGE":"foo.service: Failed with result 'exit-code'.","_UID":"1000"}"#,
                JournalKind::User
            )
            .is_none()
        );
        assert!(
            parse_journal_line(
                r#"{"MESSAGE_ID":"d9b373ed55a64feb8242e02dbe79a49c","USER_UNIT":"mendd.service"}"#,
                JournalKind::User
            )
            .is_none()
        );
    }

    #[test]
    fn interesting_kernel_message_filters_noise_and_keeps_oom_and_gpu() {
        assert!(is_interesting_kernel_message(
            "Out of memory: Killed process 1234 (chrome) total-vm:100kB"
        ));
        assert!(is_interesting_kernel_message(
            "Memory cgroup out of memory: Killed process 77 (worker) total-vm:5kB"
        ));
        assert!(is_interesting_kernel_message(
            "amdgpu: ring gfx_0.0.0 timeout, signaled seq=4, emitted seq=5"
        ));
        assert!(is_interesting_kernel_message(
            "i915 0000:00:02.0: GPU HANG: ecode 12:0:85dffffb, in app [42]"
        ));
        assert!(is_interesting_kernel_message("xe 0000:00:02.0: GT reset"));
        assert!(is_interesting_kernel_message(
            "NVRM: Xid (PCI:0000:0f:00): 79, pid=3456, name=game, GPU has fallen off the bus."
        ));

        assert!(!is_interesting_kernel_message(
            "usb 1-1: new high-speed USB device number 4 using xhci_hcd"
        ));
        assert!(!is_interesting_kernel_message(
            "oom-kill:constraint=CONSTRAINT_NONE,task=foo,pid=1234,uid=1000"
        ));
        assert!(!is_interesting_kernel_message(
            "xen: GT reset requested by exec fixup"
        ));
        assert!(!is_interesting_kernel_message(""));
    }

    #[test]
    fn combined_parses_without_english_message_text_and_filters_kernel_noise() {
        // Coredump with localized or missing MESSAGE text.
        let coredump = parse_journal_line(
            r#"{"MESSAGE_ID":"fc2e22bc6ee647b6b90729ab34a250b1","MESSAGE":"プロセス 42 が異常終了しました","COREDUMP_UID":"1000","COREDUMP_COMM":"app","COREDUMP_EXE":"/usr/bin/app","COREDUMP_PID":"42","COREDUMP_SIGNAL_NAME":"SIGSEGV"}"#,
            JournalKind::Combined,
        )
        .unwrap();
        assert_eq!(coredump.source, Source::Coredump);
        assert_eq!(coredump.program, "app");

        let coredump_no_msg = parse_journal_line(
            r#"{"MESSAGE_ID":"fc2e22bc6ee647b6b90729ab34a250b1","COREDUMP_UID":"1000","COREDUMP_COMM":"app"}"#,
            JournalKind::Combined,
        )
        .unwrap();
        assert_eq!(coredump_no_msg.source, Source::Coredump);

        // Unit failure with localized or missing MESSAGE text.
        let unit = parse_journal_line(
            r#"{"MESSAGE_ID":"d9b373ed55a64feb8242e02dbe79a49c","MESSAGE":"Échec avec le résultat « exit-code ».","USER_UNIT":"demo.service","UNIT_RESULT":"exit-code","_UID":"1000"}"#,
            JournalKind::Combined,
        )
        .unwrap();
        assert_eq!(unit.source, Source::Unit);
        assert_eq!(unit.program, "demo.service");

        let unit_no_msg = parse_journal_line(
            r#"{"MESSAGE_ID":"d9b373ed55a64feb8242e02dbe79a49c","USER_UNIT":"demo.service","_UID":"1000"}"#,
            JournalKind::Combined,
        )
        .unwrap();
        assert_eq!(unit_no_msg.source, Source::Unit);
        assert_eq!(unit_no_msg.program, "demo.service");

        // systemd-oomd kill with localized or missing MESSAGE text.
        let oomd = parse_journal_line(
            r#"{"MESSAGE_ID":"d989611b15e44c9dbf31e3c81256e4ed","MESSAGE":"Prozesse beendet","USER_UNIT":"app-browser.scope","_UID":"1000"}"#,
            JournalKind::Combined,
        )
        .unwrap();
        assert_eq!(oomd.source, Source::Oomd);
        assert_eq!(oomd.program, "app-browser.scope");

        // Unrelated kernel log noise is rejected in Combined mode.
        assert!(
            parse_journal_line(
                r#"{"_TRANSPORT":"kernel","MESSAGE":"eth0: link becomes ready"}"#,
                JournalKind::Combined,
            )
            .is_none()
        );

        // Interesting kernel events still parse in Combined mode.
        let gpu = parse_journal_line(
            r#"{"_TRANSPORT":"kernel","MESSAGE":"amdgpu: GPU reset begin!","__CURSOR":"s=abc"}"#,
            JournalKind::Combined,
        )
        .unwrap();
        assert_eq!(gpu.source, Source::Gpu);
        assert_eq!(gpu.journal_cursor.as_deref(), Some("s=abc"));
    }

    #[test]
    fn combined_journalctl_args_omit_grep_flag() {
        let without_cursor = journalctl_args(JournalKind::Combined, None);
        assert!(!without_cursor.iter().any(|arg| arg == "--grep"));
        assert!(without_cursor.windows(2).any(|w| w == ["-n", "0"]));
        assert!(without_cursor.iter().any(|arg| arg == "_TRANSPORT=kernel"));

        let with_cursor = journalctl_args(JournalKind::Combined, Some("s=123"));
        assert!(!with_cursor.iter().any(|arg| arg == "--grep"));
        assert!(with_cursor.iter().any(|arg| arg == "--after-cursor=s=123"));
        assert!(!with_cursor.iter().any(|arg| arg == "-n"));
    }

    #[test]
    fn follow_journalctl_exits_cleanly_when_binary_is_missing() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let started = Instant::now();
        follow_journalctl_bin(
            "/nonexistent-mend-journalctl-binary",
            &tx,
            JournalKind::Combined,
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "missing journalctl must exit immediately instead of retrying"
        );
    }

    #[cfg(feature = "systemd")]
    #[test]
    fn remaining_fields_are_unique_and_exclude_prefetched_keys() {
        let mut seen = std::collections::HashSet::new();
        for key in REMAINING_FIELDS {
            let name = key.to_str().unwrap();
            assert_ne!(name, "MESSAGE_ID");
            assert_ne!(name, "MESSAGE");
            assert!(seen.insert(name), "duplicate journal field key: {name}");
        }
    }

    #[cfg(feature = "systemd")]
    #[test]
    fn classify_wait_result_distinguishes_eintr_ready_and_errors() {
        assert_eq!(classify_wait_result(0), WaitOutcome::Ready);
        assert_eq!(classify_wait_result(1), WaitOutcome::Ready);
        assert_eq!(classify_wait_result(-libc::EINTR), WaitOutcome::Interrupted);
        assert_eq!(
            classify_wait_result(-libc::EIO),
            WaitOutcome::Error(-libc::EIO)
        );
    }

    #[cfg(feature = "systemd")]
    #[test]
    fn sd_journal_open_failure_falls_back_immediately_while_runtime_errors_retry() {
        // Open failure: immediate fallback, zero sleeps.
        let mut sleeps = Vec::new();
        let mut attempts = 0;
        let fallback = run_sd_journal_with(
            || {
                attempts += 1;
                Err(SdJournalError::Open(anyhow::anyhow!("no journal")))
            },
            |d| sleeps.push(d),
        );
        assert!(fallback);
        assert_eq!(attempts, 1);
        assert!(sleeps.is_empty());

        // Transient runtime error that recovers on retry: no fallback.
        let mut sleeps = Vec::new();
        let mut attempts = 0;
        let fallback = run_sd_journal_with(
            || {
                attempts += 1;
                if attempts == 1 {
                    Err(SdJournalError::Runtime(anyhow::anyhow!("transient")))
                } else {
                    Ok(())
                }
            },
            |d| sleeps.push(d),
        );
        assert!(!fallback);
        assert_eq!(attempts, 2);
        assert_eq!(sleeps, vec![Duration::from_secs(1)]);

        // 3 consecutive rapid runtime errors: backs off [1s, 2s] then falls back.
        let mut sleeps = Vec::new();
        let mut attempts = 0;
        let fallback = run_sd_journal_with(
            || {
                attempts += 1;
                Err(SdJournalError::Runtime(anyhow::anyhow!("broken")))
            },
            |d| sleeps.push(d),
        );
        assert!(fallback);
        assert_eq!(attempts, MAX_SD_JOURNAL_RAPID_FAILURES);
        assert_eq!(sleeps, vec![Duration::from_secs(1), Duration::from_secs(2)]);
    }

    #[test]
    fn should_clear_cursor_only_when_journalctl_confirms_cursor_rejection() {
        use std::os::unix::process::ExitStatusExt;

        let exit_ok = std::process::ExitStatus::from_raw(0);
        let exit_1 = std::process::ExitStatus::from_raw(1 << 8);
        let killed_sigterm = std::process::ExitStatus::from_raw(libc::SIGTERM);
        let killed_sigkill = std::process::ExitStatus::from_raw(libc::SIGKILL);
        let cursor_err = "Failed to seek to cursor: Invalid argument\n";

        // Confirmed cursor rejection before streaming -> clear.
        assert!(should_clear_cursor(
            exit_1,
            JournalKind::Combined,
            Some("s=abc"),
            cursor_err,
            false,
        ));
        assert!(should_clear_cursor(
            exit_1,
            JournalKind::Combined,
            Some("s=abc"),
            "Hint: extra line\nInvalid cursor\n",
            false,
        ));
        // Transient seek failures mentioning "cursor" (e.g. ENOMEM, EIO) -> preserve cursor.
        for transient in [
            "Failed to seek to cursor: Cannot allocate memory\n",
            "Failed to seek to cursor: Input/output error\n",
            "Failed to get cursor: Cannot allocate memory\n",
            "Failed to seek to cursor: Cannot allocate memory\nInvalid argument\n",
        ] {
            assert!(
                !should_clear_cursor(
                    exit_1,
                    JournalKind::Combined,
                    Some("s=abc"),
                    transient,
                    false
                ),
                "transient seek failure must preserve cursor: {transient:?}"
            );
        }
        // Missing cursor, success exit, or non-Combined mode -> do not clear.
        assert!(!should_clear_cursor(
            exit_1,
            JournalKind::Combined,
            None,
            cursor_err,
            false,
        ));
        assert!(!should_clear_cursor(
            exit_ok,
            JournalKind::Combined,
            Some("s=abc"),
            cursor_err,
            false,
        ));
        assert!(!should_clear_cursor(
            exit_1,
            JournalKind::Kernel,
            Some("s=abc"),
            cursor_err,
            false,
        ));
        // Unrelated non-zero failure (e.g. permissions or empty stderr) -> preserve cursor.
        assert!(!should_clear_cursor(
            exit_1,
            JournalKind::Combined,
            Some("s=abc"),
            "Failed to open system journal: Permission denied\n",
            false,
        ));
        assert!(!should_clear_cursor(
            exit_1,
            JournalKind::Combined,
            Some("s=abc"),
            "",
            false,
        ));
        // Terminated by signal -> preserve cursor even if stderr mentioned cursor.
        assert!(!should_clear_cursor(
            killed_sigterm,
            JournalKind::Combined,
            Some("s=abc"),
            cursor_err,
            false,
        ));
        assert!(!should_clear_cursor(
            killed_sigkill,
            JournalKind::Combined,
            Some("s=abc"),
            "",
            false,
        ));
        // Already streamed entries before failing -> cursor was accepted, preserve it.
        assert!(!should_clear_cursor(
            exit_1,
            JournalKind::Combined,
            Some("s=abc"),
            cursor_err,
            true,
        ));
    }

    #[test]
    fn run_journalctl_once_preserves_cursor_on_unrelated_errors_and_signals() {
        let dir = tempfile::tempdir().unwrap();
        let make_script = |name: &str, content: &str| {
            let path = dir.path().join(name);
            let status = Command::new("/bin/sh")
                .args([
                    "-c",
                    "printf '%s' \"$1\" > \"$2\" && chmod 755 \"$2\"",
                    "sh",
                    content,
                ])
                .arg(&path)
                .status()
                .unwrap();
            assert!(status.success());
            path
        };

        let rejected = make_script(
            "rejected",
            "#!/bin/sh\necho 'Failed to seek to cursor: Invalid argument' >&2\nexit 1\n",
        );
        let enomem_seek = make_script(
            "enomem-seek",
            "#!/bin/sh\necho 'Failed to seek to cursor: Cannot allocate memory' >&2\nexit 1\n",
        );
        let perm_err = make_script(
            "perm-err",
            "#!/bin/sh\necho 'Failed to open system journal: Permission denied' >&2\nexit 1\n",
        );
        let signaled = make_script("signaled", "#!/bin/sh\nkill -TERM $$\n");

        let (tx, _rx) = std::sync::mpsc::channel();
        assert_eq!(
            run_journalctl_once(
                rejected.to_str().unwrap(),
                &tx,
                JournalKind::Combined,
                Some("s=bad")
            ),
            JournalctlStep::Retry { clear_cursor: true }
        );
        assert_eq!(
            run_journalctl_once(
                enomem_seek.to_str().unwrap(),
                &tx,
                JournalKind::Combined,
                Some("s=good")
            ),
            JournalctlStep::Retry {
                clear_cursor: false
            }
        );
        assert_eq!(
            run_journalctl_once(
                perm_err.to_str().unwrap(),
                &tx,
                JournalKind::Combined,
                Some("s=good")
            ),
            JournalctlStep::Retry {
                clear_cursor: false
            }
        );
        assert_eq!(
            run_journalctl_once(
                signaled.to_str().unwrap(),
                &tx,
                JournalKind::Combined,
                Some("s=good")
            ),
            JournalctlStep::Retry {
                clear_cursor: false
            }
        );
    }

    #[test]
    fn follow_journalctl_kills_and_reaps_child_when_channel_closes() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("fake-journalctl");
        let content = "#!/bin/sh\nprintf '%s\\n' '{\"_TRANSPORT\":\"kernel\",\"MESSAGE\":\"amdgpu: GPU reset begin!\",\"__CURSOR\":\"s=1\"}'\nexec sleep 30\n";
        let status = Command::new("/bin/sh")
            .args([
                "-c",
                "printf '%s' \"$1\" > \"$2\" && chmod 755 \"$2\"",
                "sh",
                content,
            ])
            .arg(&script)
            .status()
            .unwrap();
        assert!(status.success());

        let (tx, rx) = std::sync::mpsc::channel();
        drop(rx);
        let started = Instant::now();
        follow_journalctl_bin(script.to_str().unwrap(), &tx, JournalKind::Combined);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "channel close must kill and reap child promptly"
        );
    }
}
