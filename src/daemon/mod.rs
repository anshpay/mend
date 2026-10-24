//! Event driven crash collection for the current user.

mod crashpad;
mod gpu;
mod journal;
pub mod notify;
mod oomd;

use anyhow::Result;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};

use crate::db::Source;

#[derive(Debug, Clone)]
struct Event {
    source: Source,
    fields: Map<String, Value>,
    program: String,
    exe: Option<String>,
    pid: Option<i64>,
    signal: Option<String>,
    bundle_path: Option<String>,
    uid: Option<u32>,
    journal_cursor: Option<String>,
}

#[derive(Deserialize, Default)]
struct Config {
    dedupe_seconds: Option<u64>,
    ignore: Option<Vec<String>>,
    coredump_notify: Option<String>,
}

pub fn run() -> Result<()> {
    // Complete migrations before watcher threads open the database.
    drop(crate::db::open()?);
    let (tx, rx) = mpsc::channel();
    journal::spawn(tx.clone());
    crashpad::spawn(tx);
    consume(rx)
}

fn consume(rx: Receiver<Event>) -> Result<()> {
    let config = load_config();
    let dedupe = std::env::var("MEND_DEDUPE_SECONDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .or(config.dedupe_seconds)
        .unwrap_or(60);
    let ignore = std::env::var("MEND_IGNORE")
        .ok()
        .map(|v| v.split(',').map(str::to_owned).collect())
        .or(config.ignore)
        .unwrap_or_default();
    let mut conn = crate::db::open()?;
    // Groups with a notification in flight; a crash loop must not queue more.
    let pending = Arc::new(Mutex::new(HashSet::<i64>::new()));
    let mut package_cache =
        std::collections::HashMap::<String, (i64, Option<(String, String)>)>::new();
    let mut last_omarchy_check = 0i64;
    let mut omarchy_skip = false;
    let daemon_started = crate::util::now_unix();
    let mut catchup_summary_sent = false;
    for event in rx {
        let now = crate::util::now_unix();
        // When the event happened, not when we read it: they differ after a
        // daemon restart catches up on the journal.
        let occurred = field(&event.fields, "COREDUMP_TIMESTAMP")
            .or_else(|| field(&event.fields, "__REALTIME_TIMESTAMP"))
            .and_then(|ts| ts.parse::<i64>().ok())
            .map_or(now, |micros| micros / 1_000_000);
        // Kernel OOM and GPU lines don't always carry a UID; keep those as
        // system events, but never record another user's crashes.
        match event.uid {
            Some(uid) if uid != crate::util::current_uid() => continue,
            None if !matches!(event.source, Source::Oom | Source::Gpu) => continue,
            _ => {}
        }
        let cgroup = field(&event.fields, "COREDUMP_CGROUP").unwrap_or_default();
        let user_unit = field(&event.fields, "COREDUMP_USER_UNIT").unwrap_or_default();
        let self_group = cgroup.contains("mendd.service") || cgroup.contains("mend.service");
        if self_group
            || (event.program == "mend"
                || event.program == "mendd"
                || event.program == "mendd.service")
        {
            continue;
        }
        if ignore.iter().any(|p| glob_matches(p, &event.program)) {
            continue;
        }
        let exe = event.exe.as_deref().map(Path::new);
        let pkg = exe.and_then(|path| {
            let now = crate::util::now_unix();
            let key = path.to_string_lossy().into_owned();
            if let Some((checked_at, cached)) = package_cache.get(&key)
                && now.saturating_sub(*checked_at) < 30
            {
                return cached.clone();
            }
            let package = crate::util::owning_package(path);
            package_cache.insert(key, (now, package.clone()));
            package
        });
        let during_diagnosis = cgroup.contains("mend-diag-")
            || user_unit.contains("mend-diag-")
            || event.program.contains("mend-diag-");
        let mut details_fields = interesting_fields(&event.fields);
        if during_diagnosis {
            details_fields.insert("during_diagnosis".into(), Value::Bool(true));
        }
        if let Some(scope) = cgroup
            .split('/')
            .find(|part| part.starts_with("app-Hyprland-") && part.ends_with(".scope"))
        {
            details_fields.insert("app_scope".into(), Value::String(scope.to_owned()));
        }
        let details = serde_json::to_string(&details_fields).ok();
        let crash = crate::db::Crash {
            id: 0,
            time: occurred,
            source: event.source,
            program: event.program.clone(),
            exe: event.exe.clone(),
            pid: event.pid,
            signal: event.signal.clone(),
            exit_code: None,
            package: pkg.as_ref().map(|p| p.0.clone()),
            version: pkg.as_ref().map(|p| p.1.clone()),
            bundle_path: event.bundle_path.clone(),
            details,
        };
        let signature = crate::signature::compute(&crate::signature::Input {
            source: event.source,
            target: event.exe.as_deref().unwrap_or(&event.program),
            reason: event.signal.as_deref(),
            frames: &[],
        });
        let (id, group) = crate::db::record_crash(&mut conn, &crash, &signature)?;
        if let Some(cursor) = event.journal_cursor.as_deref() {
            crate::db::set_state(&conn, "journal_cursor", cursor)?;
        }
        let stale = now.saturating_sub(occurred) > 24 * 60 * 60;
        let catchup = occurred < daemon_started.saturating_sub(1);
        if event.source == Source::Coredump && now.saturating_sub(last_omarchy_check) >= 30 {
            omarchy_skip = omarchy_watcher_active() && omarchy_default_agent_configured();
            last_omarchy_check = now;
        }
        let notification_disabled =
            config.coredump_notify.as_deref() == Some("never") && event.source == Source::Coredump;
        let skip_omarchy = event.source == Source::Coredump
            && config.coredump_notify.as_deref().unwrap_or("auto") == "auto"
            && omarchy_skip;
        let recent = crate::db::group_crashes_since(&conn, group.id, now - BURST_WINDOW)?;
        let burst = recent >= BURST_COUNT
            && group.last_notified.is_some()
            && group
                .last_burst_notified
                .is_none_or(|prev| now.saturating_sub(prev) > BURST_WINDOW);
        let should_notify = notification_policy(
            group.last_notified,
            group.last_notified_version.as_deref(),
            group.version.as_deref(),
            now,
            dedupe,
            burst,
        );
        let ours_oom = event.source != Source::Oom || event.uid == Some(crate::util::current_uid());
        let notify_event = if catchup {
            !catchup_summary_sent
        } else {
            should_notify
        };
        if notify_event
            && !notification_disabled
            && !skip_omarchy
            && !during_diagnosis
            && !stale
            && ours_oom
            && pending
                .lock()
                .is_ok_and(|mut pending| pending.insert(group.id))
        {
            let action = notify::terminal_argv(&["mend".into(), "debug".into(), id.to_string()]);
            let (summary, mut body) = notification_text(&event);
            if catchup {
                body = "mend recorded crashes while the daemon was stopped".into();
                catchup_summary_sent = true;
            } else if burst {
                body = format!(
                    "{} crashed {recent} times in {} min",
                    event.program,
                    BURST_WINDOW / 60
                );
            }
            let pending = Arc::clone(&pending);
            let (group_id, version) = (group.id, group.version.clone());
            notify::send(&summary, &body, Some(&action), move |delivered| {
                if let Ok(mut pending) = pending.lock() {
                    pending.remove(&group_id);
                }
                // Only a shown notification starts the dedupe window.
                if delivered
                    && let Err(error) = crate::db::open().and_then(|conn| {
                        crate::db::mark_group_notified(
                            &conn,
                            group_id,
                            now,
                            version.as_deref(),
                            burst,
                        )
                    })
                {
                    eprintln!("mend: save notification state: {error:#}");
                }
            });
        }
    }
    Ok(())
}

/// A group crashing this often within the window gets one escalated notification.
const BURST_COUNT: i64 = 5;
const BURST_WINDOW: i64 = 5 * 60;

pub(crate) fn notification_policy(
    last_notified: Option<i64>,
    last_version: Option<&str>,
    version: Option<&str>,
    now: i64,
    window: u64,
    burst: bool,
) -> bool {
    let Some(last) = last_notified else {
        return true;
    };
    if version.is_some() && version != last_version {
        return true;
    }
    burst || now.saturating_sub(last) >= window as i64
}

fn notification_text(event: &Event) -> (String, String) {
    match event.source {
        Source::Coredump => (
            format!("Process crashed: {}", event.program),
            format!(
                "{} — click to debug with your agent",
                event.signal.as_deref().unwrap_or("Crash")
            ),
        ),
        Source::Crashpad => (
            format!("{} crashed", event.program),
            "Renderer/GPU crash — click to debug".into(),
        ),
        Source::Unit => (
            format!("{} failed", event.program),
            format!(
                "{} — click to debug",
                field(&event.fields, "UNIT_RESULT")
                    .or_else(|| field(&event.fields, "JOB_RESULT"))
                    .unwrap_or_else(|| "Unit failed".into())
            ),
        ),
        Source::Oom => (
            format!("{} was killed (out of memory)", event.program),
            "Not a bug in the app — the system ran out of memory".into(),
        ),
        Source::Oomd => (
            format!("{} was killed by systemd-oomd", event.program),
            "Memory pressure, not a bug in the app".into(),
        ),
        Source::Gpu => (
            format!(
                "GPU {} on {}",
                event.signal.as_deref().unwrap_or("fault"),
                event.program
            ),
            "Driver/device incident — click to inspect".into(),
        ),
        Source::Wrapper => (format!("{} failed", event.program), "Click to debug".into()),
    }
}

fn load_config() -> Config {
    std::fs::read_to_string(crate::paths::config_toml())
        .ok()
        .and_then(|s| toml::from_str(&s).ok())
        .unwrap_or_default()
}
fn omarchy_watcher_active() -> bool {
    Command::new("systemctl")
        .args([
            "--user",
            "is-active",
            "--quiet",
            "omarchy-crash-watch.service",
        ])
        .status()
        .is_ok_and(|s| s.success())
}
fn omarchy_default_agent_configured() -> bool {
    Command::new("omarchy-default-agent")
        .output()
        .is_ok_and(|out| {
            out.status.success() && !String::from_utf8_lossy(&out.stdout).trim().is_empty()
        })
}
fn field(fields: &Map<String, Value>, key: &str) -> Option<String> {
    fields.get(key).and_then(|v| {
        v.as_str()
            .map(str::to_owned)
            .or_else(|| v.as_u64().map(|n| n.to_string()))
    })
}

fn interesting_fields(fields: &Map<String, Value>) -> Map<String, Value> {
    const KEYS: &[&str] = &[
        "MESSAGE_ID",
        "MESSAGE",
        "MEMORY_PSI",
        "SUSPECTED_PROCESS",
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
        "COREDUMP_TIMESTAMP",
        "COREDUMP_CMDLINE",
        "UNIT",
        "USER_UNIT",
        "OBJECT_SYSTEMD_UNIT",
        "JOB_RESULT",
        "UNIT_RESULT",
        "UID",
        "_PID",
        "__REALTIME_TIMESTAMP",
    ];
    KEYS.iter()
        .filter_map(|key| {
            fields
                .get(*key)
                .map(|value| ((*key).to_owned(), value.clone()))
        })
        .collect()
}

fn glob_matches(pattern: &str, value: &str) -> bool {
    if !pattern.contains('*') {
        return value.contains(pattern);
    }
    let mut rest = value;
    for part in pattern.split('*').filter(|p| !p.is_empty()) {
        let Some(i) = rest.find(part) else {
            return false;
        };
        rest = &rest[i + part.len()..];
    }
    pattern.starts_with('*') || value.starts_with(pattern.split('*').next().unwrap_or(""))
}

#[cfg(test)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_patterns() {
        assert!(glob_matches("Code*", "Code - Insiders"));
        assert!(glob_matches("fire", "firefox"));
    }

    #[test]
    fn notification_policy_handles_new_repeat_version_and_burst() {
        assert!(notification_policy(None, None, None, 100, 60, false));
        assert!(!notification_policy(Some(90), None, None, 100, 60, false));
        assert!(notification_policy(
            Some(90),
            Some("1"),
            Some("2"),
            100,
            600,
            false
        ));
        assert!(notification_policy(Some(90), None, None, 100, 600, true));
        assert!(notification_policy(Some(10), None, None, 100, 60, false));
    }
}
