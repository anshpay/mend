//! Journal-backed sources: systemd-coredump, kernel OOM kills, failed user units.

use anyhow::Result;
use serde_json::{Map, Value};
use std::ffi::{CString, c_char, c_int, c_void};
use std::io::{BufRead, BufReader};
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

#[repr(C)]
struct SdJournal {
    _private: [u8; 0],
}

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
    fn sd_journal_process(journal: *mut SdJournal) -> c_int;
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

pub(super) fn spawn(tx: Sender<Event>) {
    thread::Builder::new()
        .name("mend-journal".into())
        .spawn(move || {
            let mut delay = Duration::from_secs(1);
            loop {
                let started = Instant::now();
                match follow_sd_journal(&tx) {
                    Ok(()) => eprintln!("mend: sd_journal follower stopped unexpectedly"),
                    Err(error) => {
                        eprintln!("mend: sd_journal follower failed: {error:#}; using journalctl");
                        spawn_journalctl_fallback(tx.clone());
                        return;
                    }
                }
                if started.elapsed() > Duration::from_secs(60) {
                    delay = Duration::from_secs(1);
                }
                thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_secs(60));
            }
        })
        .ok();
}

fn spawn_journalctl_fallback(tx: Sender<Event>) {
    let _ = thread::Builder::new()
        .name("mend-journalctl".into())
        .spawn(move || follow_journalctl(&tx, JournalKind::Combined));
}

fn follow_sd_journal(tx: &Sender<Event>) -> Result<()> {
    let mut journal = std::ptr::null_mut();
    // SAFETY: libsystemd initializes `journal` on success and owns its internals.
    let rc = unsafe { sd_journal_open(&mut journal, 0) };
    if rc < 0 || journal.is_null() {
        anyhow::bail!("sd_journal_open returned {rc}");
    }
    let guard = JournalGuard(journal);
    let conn = crate::db::open()?;
    add_journal_match(guard.0, &format!("MESSAGE_ID={COREDUMP_ID}"))?;
    // OR the match groups: kernel records are selected by transport, then
    // unit-manager failures by message ID. Each match is applied in libsystemd.
    // SAFETY: `guard.0` is a valid open journal.
    let rc = unsafe { sd_journal_add_disjunction(guard.0) };
    if rc < 0 {
        anyhow::bail!("sd_journal_add_disjunction returned {rc}");
    }
    add_journal_match(guard.0, "_TRANSPORT=kernel")?;
    // SAFETY: `guard.0` is a valid open journal.
    let rc = unsafe { sd_journal_add_disjunction(guard.0) };
    if rc < 0 {
        anyhow::bail!("sd_journal_add_disjunction returned {rc}");
    }
    add_journal_match(guard.0, &format!("MESSAGE_ID={OOMD_ID}"))?;
    // SAFETY: `guard.0` is a valid open journal.
    let rc = unsafe { sd_journal_add_disjunction(guard.0) };
    if rc < 0 {
        anyhow::bail!("sd_journal_add_disjunction returned {rc}");
    }
    add_journal_match(guard.0, &format!("MESSAGE_ID={UNIT_FAILURE_ID}"))?;
    seek_resume_position(
        guard.0,
        crate::db::get_state(&conn, "journal_cursor")?.as_deref(),
    );
    loop {
        // Drain first so entries written while the daemon was down are read
        // immediately after resuming, not on the next unrelated journal write.
        loop {
            // SAFETY: `guard.0` is a valid open journal.
            let rc = unsafe { sd_journal_next(guard.0) };
            if rc < 0 {
                anyhow::bail!("sd_journal_next returned {rc}");
            }
            if rc == 0 {
                break;
            }
            if let Some(mut fields) = journal_fields(guard.0)
                && let Some(cursor) = journal_cursor(guard.0)
            {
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
                if let Some(event) = parse_fields(fields, JournalKind::Combined)
                    && tx.send(event).is_err()
                {
                    return Ok(());
                }
            }
        }
        // Infinite wait blocks until journal activity; this is event-driven.
        // SAFETY: `guard.0` remains valid until the guard is dropped.
        let rc = unsafe { sd_journal_wait(guard.0, u64::MAX) };
        if rc < 0 {
            anyhow::bail!("sd_journal_wait returned {rc}");
        }
        // SAFETY: `guard.0` is a valid open journal and has just been signalled.
        let rc = unsafe { sd_journal_process(guard.0) };
        if rc < 0 {
            anyhow::bail!("sd_journal_process returned {rc}");
        }
    }
}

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

fn journal_cursor(journal: *mut SdJournal) -> Option<String> {
    let mut cursor = std::ptr::null_mut();
    // SAFETY: libsystemd allocates cursor on success; it is freed with libc::free.
    let rc = unsafe { sd_journal_get_cursor(journal, &mut cursor) };
    if rc < 0 || cursor.is_null() {
        return None;
    }
    // SAFETY: cursor is a valid NUL-terminated allocation returned by libsystemd.
    let value = unsafe { std::ffi::CStr::from_ptr(cursor) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: sd_journal_get_cursor allocates with malloc.
    unsafe { libc::free(cursor.cast()) };
    Some(value)
}

fn add_journal_match(journal: *mut SdJournal, value: &str) -> Result<()> {
    // SAFETY: `value` contains no NUL and remains alive until the call returns.
    let rc = unsafe { sd_journal_add_match(journal, value.as_ptr().cast(), value.len()) };
    if rc < 0 {
        anyhow::bail!("sd_journal_add_match returned {rc}");
    }
    Ok(())
}

struct JournalGuard(*mut SdJournal);

impl Drop for JournalGuard {
    fn drop(&mut self) {
        // SAFETY: this guard uniquely owns the handle returned by sd_journal_open.
        unsafe { sd_journal_close(self.0) };
    }
}

fn journal_fields(journal: *mut SdJournal) -> Option<Map<String, Value>> {
    const KEYS: &[&str] = &[
        "MESSAGE_ID",
        "MESSAGE",
        "_PID",
        "_UID",
        "COREDUMP_UID",
        "COREDUMP_OWNER_UID",
        "COREDUMP_COMM",
        "COREDUMP_EXE",
        "COREDUMP_PID",
        "COREDUMP_SIGNAL",
        "COREDUMP_SIGNAL_NAME",
        "COREDUMP_CGROUP",
        "COREDUMP_USER_UNIT",
        "COREDUMP_UNIT",
        "COREDUMP_TIMESTAMP",
        "COREDUMP_FILENAME",
        "COREDUMP_CMDLINE",
        "UNIT",
        "USER_UNIT",
        "OBJECT_SYSTEMD_UNIT",
        "JOB_RESULT",
        "UNIT_RESULT",
        "UID",
        "_PID",
    ];
    let mut fields = Map::new();
    for key in KEYS {
        let key_c = CString::new(*key).ok()?;
        let mut data = std::ptr::null();
        let mut length = 0;
        // SAFETY: output pointers are valid and the returned data is copied immediately.
        let rc = unsafe { sd_journal_get_data(journal, key_c.as_ptr(), &mut data, &mut length) };
        if rc < 0 || data.is_null() {
            continue;
        }
        // SAFETY: libsystemd returned `length` readable bytes for this field.
        let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), length) };
        if let Some(separator) = bytes.iter().position(|byte| *byte == b'=') {
            fields.insert(
                (*key).to_owned(),
                Value::String(String::from_utf8_lossy(&bytes[separator + 1..]).into_owned()),
            );
        }
    }
    Some(fields)
}

fn follow_journalctl(tx: &Sender<Event>, kind: JournalKind) {
    let mut delay = Duration::from_secs(1);
    loop {
        let started = Instant::now();
        let mut cmd = Command::new("journalctl");
        let cursor =
            crate::db::open().and_then(|conn| crate::db::get_state(&conn, "journal_cursor"));
        match kind {
            JournalKind::Coredump => {
                cmd.args(["-f", "-n", "0", "-o", "json"])
                    .arg(format!("MESSAGE_ID={COREDUMP_ID}"));
            }
            JournalKind::Kernel => {
                cmd.args([
                    "-k",
                    "-f",
                    "-n",
                    "0",
                    "-o",
                    "json",
                    "--grep",
                    "Killed process|amdgpu|i915|^xe |nouveau|NVRM: Xid",
                ]);
            }
            JournalKind::User => {
                cmd.args([
                    "-f",
                    "-n",
                    "0",
                    "-o",
                    "json",
                    "--output-fields=MESSAGE_ID,MESSAGE,_UID,USER_UNIT,UNIT,OBJECT_SYSTEMD_UNIT,JOB_RESULT,UNIT_RESULT",
                    &format!("MESSAGE_ID={UNIT_FAILURE_ID}"),
                    "+",
                    &format!("MESSAGE_ID={OOMD_ID}"),
                ]);
            }
            JournalKind::Combined => {
                cmd.args(["-f", "-o", "json"]);
                if let Ok(Some(cursor)) = cursor {
                    cmd.arg(format!("--after-cursor={cursor}"));
                } else {
                    cmd.args(["-n", "0"]);
                }
                cmd.args([
                    "--output-fields=MESSAGE_ID,MESSAGE,_UID,_PID,COREDUMP_UID,COREDUMP_OWNER_UID,COREDUMP_COMM,COREDUMP_EXE,COREDUMP_PID,COREDUMP_SIGNAL,COREDUMP_SIGNAL_NAME,COREDUMP_FILENAME,COREDUMP_CMDLINE,COREDUMP_CGROUP,COREDUMP_USER_UNIT,COREDUMP_UNIT,COREDUMP_TIMESTAMP,UNIT,USER_UNIT,OBJECT_SYSTEMD_UNIT,JOB_RESULT,UNIT_RESULT,UID,__CURSOR,__REALTIME_TIMESTAMP",
                    &format!("MESSAGE_ID={COREDUMP_ID}"),
                    "+",
                    "_TRANSPORT=kernel",
                    "+",
                    &format!("MESSAGE_ID={OOMD_ID}"),
                    "+",
                    &format!("MESSAGE_ID={UNIT_FAILURE_ID}"),
                    "--grep",
                    "Killed process|dumped core|Failed with result|systemd-oomd killed|amdgpu|i915|^xe |nouveau|NVRM: Xid",
                ]);
            }
        }
        match cmd.stdout(Stdio::piped()).stderr(Stdio::null()).spawn() {
            Ok(mut child) => {
                if let Some(stdout) = child.stdout.take() {
                    for line in BufReader::new(stdout)
                        .lines()
                        .map_while(std::result::Result::ok)
                    {
                        if let Some(event) = parse_journal_line(&line, kind)
                            && tx.send(event).is_err()
                        {
                            let _ = child.kill();
                            return;
                        }
                    }
                }
                if child.wait().is_ok_and(|status| !status.success())
                    && matches!(kind, JournalKind::Combined)
                    && let Ok(conn) = crate::db::open()
                {
                    eprintln!("mend: journalctl rejected the saved cursor; resuming from tail");
                    let _ = crate::db::remove_state(&conn, "journal_cursor");
                }
            }
            Err(error) => eprintln!("mend: start journalctl follower: {error}"),
        }
        if started.elapsed() > Duration::from_secs(60) {
            delay = Duration::from_secs(1);
        }
        thread::sleep(delay);
        delay = (delay * 2).min(Duration::from_secs(60));
    }
}

/// Parses one `journalctl -o json` line.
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
}
