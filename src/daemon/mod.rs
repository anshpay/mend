//! Event driven crash collection for the current user.

mod crashpad;
mod filter;
mod gpu;
mod journal;
pub mod notify;
mod oomd;

use anyhow::Result;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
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
    #[serde(default)]
    daemon_core_symbolize: bool,
    #[serde(default)]
    record_background_noise: bool,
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
    let ignore: Vec<String> = std::env::var("MEND_IGNORE")
        .ok()
        .map(|v| parse_ignore_env(&v))
        .or(config.ignore)
        .unwrap_or_default()
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect();
    let record_background_noise = std::env::var("MEND_RECORD_BACKGROUND_NOISE")
        .ok()
        .and_then(|v| parse_bool_env(&v))
        .unwrap_or(config.record_background_noise);
    let mut conn = crate::db::open()?;
    // Groups with a notification in flight; a crash loop must not queue more,
    // while fresh regressions arriving during an older popup are retained.
    let pending = Arc::new(Mutex::new(PendingNotifications::default()));
    let mut package_cache =
        std::collections::HashMap::<String, (i64, Option<(String, String)>)>::new();
    let mut unit_state_cache = filter::UnitStateCache::new();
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
        let stale = now.saturating_sub(occurred) > 24 * 60 * 60;
        let catchup = occurred < daemon_started.saturating_sub(1);
        let is_live = !catchup && !stale;
        let self_group = cgroup.contains("mendd.service") || cgroup.contains("mend.service");
        if self_group
            || event.program == "mend"
            || event.program == "mendd"
            || event.program == "mendd.service"
            || ignore.iter().any(|p| glob_matches(p, &event.program))
            || (!record_background_noise
                && filter::classify_noise(
                    &event,
                    is_live,
                    |unit| unit_state_cache.get_or_query(unit, now),
                    |path| path.exists(),
                    |unit, kind| {
                        let source = match kind {
                            filter::CompanionKind::Coredump => Source::Coredump,
                            filter::CompanionKind::Oomd => Source::Oomd,
                        };
                        crate::db::has_recent_companion_for_unit(&conn, unit, source, occurred, 30)
                            .unwrap_or(false)
                    },
                )
                .is_some())
        {
            save_cursor(&conn, &event)?;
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
        let mut crash = crate::db::Crash {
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
        let (id, coarse_group) = crate::db::record_crash(&mut conn, &crash, &signature)?;
        crash.id = id;
        save_cursor(&conn, &event)?;
        let allow_core = config.daemon_core_symbolize;
        let group = if !stale && !during_diagnosis {
            match resolve_notification_group(&mut conn, &crash, coarse_group, allow_core, |c| {
                crate::symbolize::for_crash(c, allow_core)
            }) {
                Some(group) => group,
                None => continue,
            }
        } else {
            coarse_group
        };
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
        let policy_ok = notification_policy(
            group.last_notified,
            group.last_notified_version.as_deref(),
            group.version.as_deref(),
            now,
            dedupe,
            burst,
        );
        let ours_oom = event.source != Source::Oom || event.uid == Some(crate::util::current_uid());
        let (mut should_notify, mut is_regression) =
            should_notify_for_status(&group.status, policy_ok);
        let mut suppress_notification = group.status == "muted";
        let mut reopened_regression = false;
        if is_regression {
            if should_reopen_regression(is_regression, stale, during_diagnosis, ours_oom) {
                if crate::db::reopen_resolved_group(&conn, group.id)? {
                    reopened_regression = true;
                } else {
                    // Status changed concurrently (e.g., muted or already reopened).
                    should_notify = false;
                    is_regression = false;
                    suppress_notification = true;
                }
            } else {
                should_notify = false;
                is_regression = false;
            }
        }
        let deferred_regression = reopened_regression.then(|| DeferredRegression {
            crash_id: id,
            source: event.source,
            program: event.program.clone(),
            version: group.version.clone(),
        });
        let notify_event = if suppress_notification {
            false
        } else if is_regression {
            true
        } else if catchup {
            !catchup_summary_sent
        } else {
            should_notify
        };
        if notify_event && !during_diagnosis && !stale && ours_oom {
            if notification_disabled || skip_omarchy {
                // If an older popup is still in flight, retain a fresh regression
                // so settings can be re-evaluated when that popup completes.
                if let Some(deferred) = deferred_regression
                    && let Ok(mut state) = pending.lock()
                {
                    state.defer_if_in_flight(group.id, deferred);
                }
            } else if pending
                .lock()
                .is_ok_and(|mut state| state.begin_or_defer(group.id, deferred_regression))
            {
                let action =
                    notify::terminal_argv(&["mend".into(), "debug".into(), id.to_string()]);
                let (mut summary, mut body) = notification_text(&event);
                let mut sent_burst = false;
                if is_regression {
                    (summary, body) = regression_notification_text(&event.program);
                } else if catchup {
                    body = "mend recorded crashes while the daemon was stopped".into();
                    catchup_summary_sent = true;
                } else if burst {
                    body = format!(
                        "{} crashed {recent} times in {} min",
                        event.program,
                        BURST_WINDOW / 60
                    );
                    sent_burst = true;
                }
                let payload = NotificationPayload {
                    group_id: group.id,
                    summary,
                    body,
                    action,
                    notified_at: now,
                    version: group.version.clone(),
                    sent_burst,
                };
                spawn_notification(Arc::clone(&pending), payload);
            }
        }
    }
    Ok(())
}

/// Applies the same core-dump consent boundary used by `ask_core_consent` in
/// `mend debug`: `Source::Coredump` requires explicit opt-in
/// (`daemon_core_symbolize = true` in `config.toml`), while `Source::Crashpad`
/// reads user-space `.dmp` minidumps without core-dump consent.
fn crash_allows_daemon_symbolize(source: Source, allow_core: bool) -> bool {
    match source {
        Source::Crashpad => true,
        Source::Coredump => allow_core,
        _ => false,
    }
}

/// Resolves an incoming crash to its refined (non-coarse) group when refined
/// groups exist for `(source, program)` and background symbolization is
/// authorized for `crash.source`, so status (`muted` / `resolved`) is applied
/// to the exact crash identity users manage without leaking status to other
/// failures sharing the same coarse signature.
///
/// Unauthorized `Source::Coredump` crashes (the default when
/// `daemon_core_symbolize` is false) never invoke core extraction/symbolization
/// and fall back to `coarse_group`.
///
/// Errors before the regrouping move commits are logged and fall back to
/// `coarse_group`. If regrouping committed but loading the refined group's
/// state failed, returns `None` so notification is skipped rather than using
/// the wrong group's status.
fn resolve_notification_group<F>(
    conn: &mut rusqlite::Connection,
    crash: &crate::db::Crash,
    coarse_group: crate::db::CrashGroup,
    allow_core: bool,
    symbolize: F,
) -> Option<crate::db::CrashGroup>
where
    F: FnOnce(&crate::db::Crash) -> crate::symbolize::Report,
{
    resolve_notification_group_with(
        conn,
        crash,
        coarse_group,
        allow_core,
        crate::db::has_refined_groups,
        symbolize,
        crate::db::regroup_crash,
        crate::db::get_crash_group_state,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_notification_group_with<HasRefined, Symbolize, Regroup, GetState>(
    conn: &mut rusqlite::Connection,
    crash: &crate::db::Crash,
    coarse_group: crate::db::CrashGroup,
    allow_core: bool,
    has_refined: HasRefined,
    symbolize: Symbolize,
    regroup: Regroup,
    get_state: GetState,
) -> Option<crate::db::CrashGroup>
where
    HasRefined: FnOnce(&rusqlite::Connection, Source, &str) -> Result<bool>,
    Symbolize: FnOnce(&crate::db::Crash) -> crate::symbolize::Report,
    Regroup: FnOnce(
        &mut rusqlite::Connection,
        &crate::db::Crash,
        &crate::signature::Signature,
    ) -> Result<i64>,
    GetState: FnOnce(&rusqlite::Connection, i64, Option<String>) -> Result<crate::db::CrashGroup>,
{
    if !crash_allows_daemon_symbolize(crash.source, allow_core) {
        return Some(coarse_group);
    }
    match has_refined(conn, crash.source, &crash.program) {
        Ok(true) => {}
        Ok(false) => return Some(coarse_group),
        Err(error) => {
            eprintln!(
                "mend: check refined groups for {}: {error:#}",
                crash.program
            );
            return Some(coarse_group);
        }
    }
    let report = symbolize(crash);
    let Some(signature) = crate::agent::refined_signature(crash, &report) else {
        return Some(coarse_group);
    };
    let refined_id = match regroup(conn, crash, &signature) {
        Ok(id) => id,
        Err(error) => {
            eprintln!("mend: regroup crash #{}: {error:#}", crash.id);
            return Some(coarse_group);
        }
    };
    match get_state(conn, refined_id, crash.version.clone()) {
        Ok(group) => Some(group),
        Err(error) => {
            eprintln!(
                "mend: load refined group #{refined_id} state for crash #{}: {error:#}; skipping notification",
                crash.id
            );
            None
        }
    }
}

#[derive(Debug, Clone)]
struct DeferredRegression {
    crash_id: i64,
    source: Source,
    program: String,
    version: Option<String>,
}

#[derive(Default)]
struct PendingNotifications {
    in_flight: HashSet<i64>,
    deferred_regressions: HashMap<i64, DeferredRegression>,
}

impl PendingNotifications {
    fn begin_or_defer(&mut self, group_id: i64, deferred: Option<DeferredRegression>) -> bool {
        if self.in_flight.insert(group_id) {
            true
        } else {
            if let Some(reg) = deferred {
                self.deferred_regressions.insert(group_id, reg);
            }
            false
        }
    }

    fn defer_if_in_flight(&mut self, group_id: i64, deferred: DeferredRegression) -> bool {
        if self.in_flight.contains(&group_id) {
            self.deferred_regressions.insert(group_id, deferred);
            true
        } else {
            false
        }
    }

    fn take_deferred_or_finish(&mut self, group_id: i64) -> Option<DeferredRegression> {
        if let Some(deferred) = self.deferred_regressions.remove(&group_id) {
            Some(deferred)
        } else {
            self.in_flight.remove(&group_id);
            None
        }
    }
}

struct NotificationPayload {
    group_id: i64,
    summary: String,
    body: String,
    action: Vec<String>,
    notified_at: i64,
    version: Option<String>,
    sent_burst: bool,
}

fn spawn_notification(pending: Arc<Mutex<PendingNotifications>>, payload: NotificationPayload) {
    std::thread::spawn(move || {
        run_notification_loop(
            pending,
            payload,
            notify::send_blocking,
            should_dispatch_deferred,
            |crash_id| {
                notify::terminal_argv(&["mend".into(), "debug".into(), crash_id.to_string()])
            },
            crate::util::now_unix,
            |group_id, notified_at, version, sent_burst| {
                if let Err(error) = crate::db::open().and_then(|conn| {
                    crate::db::mark_group_notified(
                        &conn,
                        group_id,
                        notified_at,
                        version,
                        sent_burst,
                    )
                }) {
                    eprintln!("mend: save notification state: {error:#}");
                }
            },
        );
    });
}

fn should_dispatch_deferred(deferred: &DeferredRegression, group_id: i64) -> bool {
    let config = load_config();
    let ignore: Vec<String> = std::env::var("MEND_IGNORE")
        .ok()
        .map(|v| parse_ignore_env(&v))
        .or(config.ignore)
        .unwrap_or_default()
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect();
    if ignore.iter().any(|p| glob_matches(p, &deferred.program)) {
        return false;
    }
    if deferred.source == Source::Coredump {
        if config.coredump_notify.as_deref() == Some("never") {
            return false;
        }
        if config.coredump_notify.as_deref().unwrap_or("auto") == "auto"
            && omarchy_watcher_active()
            && omarchy_default_agent_configured()
        {
            return false;
        }
    }
    deferred_group_eligible(group_id, crate::db::open, crate::db::get_group)
}

fn deferred_group_eligible<OpenFn, GetGroupFn>(
    group_id: i64,
    open_db: OpenFn,
    get_group: GetGroupFn,
) -> bool
where
    OpenFn: FnOnce() -> Result<rusqlite::Connection>,
    GetGroupFn: FnOnce(&rusqlite::Connection, i64) -> Result<Option<crate::db::CrashGroupRow>>,
{
    let conn = match open_db() {
        Ok(conn) => conn,
        Err(error) => {
            eprintln!(
                "mend: open database for deferred notification on group #{group_id}: {error:#}; suppressing popup"
            );
            return false;
        }
    };
    match get_group(&conn, group_id) {
        Ok(Some(group)) => group.status != "muted",
        Ok(None) => false,
        Err(error) => {
            eprintln!(
                "mend: load group #{group_id} for deferred notification: {error:#}; suppressing popup"
            );
            false
        }
    }
}

fn run_notification_loop<SendFn, CanDispatchFn, ActionFn, NowFn, MarkFn>(
    pending: Arc<Mutex<PendingNotifications>>,
    mut current: NotificationPayload,
    mut send_fn: SendFn,
    mut can_dispatch_deferred: CanDispatchFn,
    mut build_action: ActionFn,
    mut now_fn: NowFn,
    mut mark_notified: MarkFn,
) where
    SendFn: FnMut(&str, &str, Option<&[String]>) -> bool,
    CanDispatchFn: FnMut(&DeferredRegression, i64) -> bool,
    ActionFn: FnMut(i64) -> Vec<String>,
    NowFn: FnMut() -> i64,
    MarkFn: FnMut(i64, i64, Option<&str>, bool),
{
    loop {
        let delivered = send_fn(&current.summary, &current.body, Some(&current.action));
        // Only a shown notification starts the dedupe window.
        if delivered {
            mark_notified(
                current.group_id,
                current.notified_at,
                current.version.as_deref(),
                current.sent_burst,
            );
        }
        let next = loop {
            let candidate = {
                let Ok(mut state) = pending.lock() else {
                    return;
                };
                state.take_deferred_or_finish(current.group_id)
            };
            let Some(deferred) = candidate else {
                return;
            };
            if can_dispatch_deferred(&deferred, current.group_id) {
                break deferred;
            }
        };
        let (summary, body) = regression_notification_text(&next.program);
        let action = build_action(next.crash_id);
        let notified_at = now_fn();
        current = NotificationPayload {
            group_id: current.group_id,
            summary,
            body,
            action,
            notified_at,
            version: next.version,
            sent_burst: false,
        };
    }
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

pub(crate) fn should_notify_for_status(status: &str, policy_ok: bool) -> (bool, bool) {
    match status {
        "muted" => (false, false),
        "resolved" => (true, true),
        _ => (policy_ok, false),
    }
}

fn should_reopen_regression(
    is_regression: bool,
    stale: bool,
    during_diagnosis: bool,
    ours_oom: bool,
) -> bool {
    is_regression && !stale && !during_diagnosis && ours_oom
}

pub(crate) fn regression_notification_text(program: &str) -> (String, String) {
    (
        format!("Regression: {program} crashed again"),
        "Previously marked resolved — click to debug".into(),
    )
}

fn save_cursor(conn: &rusqlite::Connection, event: &Event) -> Result<()> {
    if let Some(cursor) = event.journal_cursor.as_deref() {
        crate::db::set_state(conn, "journal_cursor", cursor)?;
    }
    Ok(())
}

fn parse_ignore_env(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_bool_env(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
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

const INTERESTING_FIELD_KEYS: &[&str] = &[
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

fn interesting_fields(fields: &Map<String, Value>) -> Map<String, Value> {
    INTERESTING_FIELD_KEYS
        .iter()
        .filter_map(|key| {
            fields
                .get(*key)
                .map(|value| ((*key).to_owned(), value.clone()))
        })
        .collect()
}

fn glob_matches(pattern: &str, value: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    if !pattern.contains('*') && !pattern.contains('?') {
        return value.contains(pattern);
    }
    anchored_glob_matches(pattern, value)
}

fn anchored_glob_matches(pattern: &str, value: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let v: Vec<char> = value.chars().collect();
    let (mut pi, mut vi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_vi = 0usize;

    while vi < v.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_vi = vi;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == v[vi]) {
            pi += 1;
            vi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_vi += 1;
            vi = star_vi;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_patterns() {
        // Substring matching when pattern has no wildcards.
        assert!(glob_matches("fire", "firefox"));
        assert!(!glob_matches("chrome", "firefox"));

        // Empty pattern never matches.
        assert!(!glob_matches("", "firefox"));
        assert!(!glob_matches("", ""));

        // Prefix glob.
        assert!(glob_matches("Code*", "Code - Insiders"));
        assert!(glob_matches("Code*", "Code"));
        assert!(!glob_matches("Code*", "VSCode"));

        // Suffix glob.
        assert!(glob_matches("*fox", "firefox"));
        assert!(glob_matches("*fox", "fox"));
        assert!(!glob_matches("*fox", "firefox-bin"));

        // Interior `*` is anchored at both start and end.
        assert!(glob_matches("a*b", "axb"));
        assert!(glob_matches("a*b", "ab"));
        assert!(glob_matches("a*b", "axbb"));
        assert!(!glob_matches("a*b", "axby"));
        assert!(!glob_matches("a*b", "xaxb"));
        assert!(glob_matches("a*b*c", "axbxbxc"));
        assert!(!glob_matches("a*b*c", "axbxbxd"));

        // Single-character `?` wildcard is anchored at both ends.
        assert!(glob_matches("a?c", "abc"));
        assert!(glob_matches("a?c", "aéc"));
        assert!(!glob_matches("a?c", "ac"));
        assert!(!glob_matches("a?c", "abbc"));
        assert!(!glob_matches("a?c", "xabcy"));
        assert!(glob_matches("?*", "a"));
        assert!(!glob_matches("?*", ""));

        // Pattern-side `*` must act as a wildcard even when value also contains literal `*`.
        assert!(glob_matches("*b", "*ab"));
        assert!(glob_matches("*b", "*b"));
        assert!(glob_matches("*foo*", "*bar*foo*"));
        assert!(glob_matches("a*b", "a*xb"));
        assert!(glob_matches("*", "*"));
        assert!(!glob_matches("*b", "*a"));
    }

    #[test]
    fn parse_ignore_env_filters_empty_entries() {
        assert!(parse_ignore_env("").is_empty());
        assert!(parse_ignore_env(" , , ").is_empty());
        assert_eq!(
            parse_ignore_env("Code*, ,firefox,,"),
            vec!["Code*".to_owned(), "firefox".to_owned()]
        );
        assert_eq!(
            parse_ignore_env("Code - Insiders, *helper"),
            vec!["Code - Insiders".to_owned(), "*helper".to_owned()]
        );
    }

    #[test]
    fn interesting_fields_keys_are_unique() {
        let unique: HashSet<&str> = INTERESTING_FIELD_KEYS.iter().copied().collect();
        assert_eq!(unique.len(), INTERESTING_FIELD_KEYS.len());
    }

    #[test]
    fn should_notify_for_status_handles_open_muted_and_resolved() {
        assert_eq!(should_notify_for_status("open", true), (true, false));
        assert_eq!(should_notify_for_status("open", false), (false, false));

        assert_eq!(should_notify_for_status("muted", true), (false, false));
        assert_eq!(should_notify_for_status("muted", false), (false, false));

        assert_eq!(should_notify_for_status("resolved", true), (true, true));
        assert_eq!(should_notify_for_status("resolved", false), (true, true));
    }

    #[test]
    fn regression_notification_text_and_reopen_flow() {
        let (summary, body) = regression_notification_text("firefox");
        assert_eq!(summary, "Regression: firefox crashed again");
        assert_eq!(body, "Previously marked resolved — click to debug");

        let dir = tempfile::tempdir().unwrap();
        let mut conn = crate::db::open_at(&dir.path().join("mend.db")).unwrap();
        let crash = crate::db::Crash {
            time: 100,
            source: Source::Coredump,
            program: "firefox".into(),
            exe: Some("/usr/bin/firefox".into()),
            signal: Some("SIGSEGV".into()),
            ..Default::default()
        };
        let sig = crate::signature::compute(&crate::signature::Input {
            source: crash.source,
            target: "/usr/bin/firefox",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let (_, group1) = crate::db::record_crash(&mut conn, &crash, &sig).unwrap();
        crate::db::mark_group_notified(&conn, group1.id, 100, None, false).unwrap();
        crate::db::set_group_status(&conn, group1.id, "resolved").unwrap();

        let repeat = crate::db::Crash { time: 110, ..crash };
        let (_, group2) = crate::db::record_crash(&mut conn, &repeat, &sig).unwrap();
        assert_eq!(group2.status, "resolved");

        // Within dedupe window, normal policy says false, but resolved triggers regression.
        let policy_ok = notification_policy(group2.last_notified, None, None, 110, 600, false);
        assert!(!policy_ok);
        let (notify, is_regression) = should_notify_for_status(&group2.status, policy_ok);
        assert!(notify);
        assert!(is_regression);

        crate::db::set_group_status(&conn, group2.id, "open").unwrap();
        let reopened = crate::db::get_group(&conn, group2.id).unwrap().unwrap();
        assert_eq!(reopened.status, "open");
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

    #[test]
    fn resolved_group_reopen_is_gated_on_fresh_non_diagnosis_owned_events() {
        assert!(should_reopen_regression(true, false, false, true));
        assert!(!should_reopen_regression(false, false, false, true));
        assert!(!should_reopen_regression(true, true, false, true));
        assert!(!should_reopen_regression(true, false, true, true));
        assert!(!should_reopen_regression(true, false, false, false));
    }

    #[test]
    fn reopen_group_if_resolved_does_not_overwrite_concurrent_mute() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = crate::db::open_at(&dir.path().join("mend.db")).unwrap();
        let crash = crate::db::Crash {
            time: 100,
            source: Source::Coredump,
            program: "firefox".into(),
            exe: Some("/usr/bin/firefox".into()),
            signal: Some("SIGSEGV".into()),
            ..Default::default()
        };
        let sig = crate::signature::compute(&crate::signature::Input {
            source: crash.source,
            target: "/usr/bin/firefox",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let (_, group) = crate::db::record_crash(&mut conn, &crash, &sig).unwrap();
        crate::db::set_group_status(&conn, group.id, "resolved").unwrap();

        // Simulate concurrent mute before daemon attempts reopen.
        crate::db::set_group_status(&conn, group.id, "muted").unwrap();
        assert!(!crate::db::reopen_resolved_group(&conn, group.id).unwrap());
        assert_eq!(
            crate::db::get_group(&conn, group.id)
                .unwrap()
                .unwrap()
                .status,
            "muted"
        );

        // When still resolved, conditional reopen succeeds once and does not re-trigger.
        crate::db::set_group_status(&conn, group.id, "resolved").unwrap();
        assert!(crate::db::reopen_resolved_group(&conn, group.id).unwrap());
        assert_eq!(
            crate::db::get_group(&conn, group.id)
                .unwrap()
                .unwrap()
                .status,
            "open"
        );
        assert!(!crate::db::reopen_resolved_group(&conn, group.id).unwrap());
    }

    #[test]
    fn resolve_notification_group_applies_symbolized_status_without_leaking_across_coarse_siblings()
    {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = crate::db::open_at(&dir.path().join("mend.db")).unwrap();
        let make_crash = |time: i64| crate::db::Crash {
            time,
            source: Source::Coredump,
            program: "firefox".into(),
            exe: Some("/usr/bin/firefox".into()),
            signal: Some("SIGSEGV".into()),
            ..Default::default()
        };
        let coarse_sig = crate::signature::compute(&crate::signature::Input {
            source: Source::Coredump,
            target: "/usr/bin/firefox",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let make_report = |func: &str| crate::symbolize::Report {
            threads: vec![crate::symbolize::Thread {
                crashing: true,
                frames: vec![crate::signature::Frame {
                    module: Some("libxul.so".into()),
                    function: Some(func.into()),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        // Crash 1 happens, then user refines it via `mend debug` and mutes the symbolized group.
        let mut c1 = make_crash(100);
        let (id1, _) = crate::db::record_crash(&mut conn, &c1, &coarse_sig).unwrap();
        c1.id = id1;
        let foo_sig = crate::agent::refined_signature(&c1, &make_report("crash_in_foo")).unwrap();
        let foo_group_id = crate::db::regroup_crash(&mut conn, &c1, &foo_sig).unwrap();
        crate::db::set_group_status(&conn, foo_group_id, "muted").unwrap();

        // Crash 2 matches `crash_in_foo`: with explicit authorization, resolves to
        // the muted symbolized group -> suppressed.
        let mut c2 = make_crash(200);
        let (id2, g2_coarse) = crate::db::record_crash(&mut conn, &c2, &coarse_sig).unwrap();
        c2.id = id2;
        let g2 = resolve_notification_group(&mut conn, &c2, g2_coarse, true, |_| {
            make_report("crash_in_foo")
        })
        .unwrap();
        assert_eq!(g2.id, foo_group_id);
        assert_eq!(g2.status, "muted");
        assert_eq!(should_notify_for_status(&g2.status, true), (false, false));

        // Crash 3 shares the coarse signature but crashes in `crash_in_bar`: NOT muted!
        let mut c3 = make_crash(300);
        let (id3, g3_coarse) = crate::db::record_crash(&mut conn, &c3, &coarse_sig).unwrap();
        c3.id = id3;
        let g3 = resolve_notification_group(&mut conn, &c3, g3_coarse, true, |_| {
            make_report("crash_in_bar")
        })
        .unwrap();
        assert_ne!(g3.id, foo_group_id);
        assert_eq!(g3.status, "open");
        assert_eq!(should_notify_for_status(&g3.status, true), (true, false));

        // Now mark `foo` resolved; crash 4 in `foo` reopens `foo` without affecting `bar`.
        crate::db::set_group_status(&conn, foo_group_id, "resolved").unwrap();
        let mut c4 = make_crash(400);
        let (id4, g4_coarse) = crate::db::record_crash(&mut conn, &c4, &coarse_sig).unwrap();
        c4.id = id4;
        let g4 = resolve_notification_group(&mut conn, &c4, g4_coarse, true, |_| {
            make_report("crash_in_foo")
        })
        .unwrap();
        assert_eq!(g4.id, foo_group_id);
        assert_eq!(should_notify_for_status(&g4.status, false), (true, true));
        assert!(crate::db::reopen_resolved_group(&conn, g4.id).unwrap());
        assert_eq!(
            crate::db::get_group(&conn, foo_group_id)
                .unwrap()
                .unwrap()
                .status,
            "open"
        );
    }

    #[test]
    fn resolve_notification_group_gates_coredump_symbolization_on_consent_and_keeps_crashpad() {
        // Config defaults daemon_core_symbolize and record_background_noise to false.
        assert!(!toml::from_str::<Config>("").unwrap().daemon_core_symbolize);
        assert!(
            !toml::from_str::<Config>("")
                .unwrap()
                .record_background_noise
        );
        assert!(
            !toml::from_str::<Config>("daemon_core_symbolize = false\n")
                .unwrap()
                .daemon_core_symbolize
        );
        assert!(
            toml::from_str::<Config>("daemon_core_symbolize = true\n")
                .unwrap()
                .daemon_core_symbolize
        );
        assert!(
            toml::from_str::<Config>("record_background_noise = true\n")
                .unwrap()
                .record_background_noise
        );
        assert_eq!(parse_bool_env("1"), Some(true));
        assert_eq!(parse_bool_env("TRUE"), Some(true));
        assert_eq!(parse_bool_env("0"), Some(false));
        assert_eq!(parse_bool_env("off"), Some(false));
        assert_eq!(parse_bool_env("maybe"), None);

        let dir = tempfile::tempdir().unwrap();
        let mut conn = crate::db::open_at(&dir.path().join("mend.db")).unwrap();
        let make_report = |func: &str| crate::symbolize::Report {
            threads: vec![crate::symbolize::Thread {
                crashing: true,
                frames: vec![crate::signature::Frame {
                    module: Some("libapp.so".into()),
                    function: Some(func.into()),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        // Seed a refined Coredump group so `has_refined_groups` would be true.
        let core_coarse_sig = crate::signature::compute(&crate::signature::Input {
            source: Source::Coredump,
            target: "/usr/bin/firefox",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let mut c1 = crate::db::Crash {
            time: 100,
            source: Source::Coredump,
            program: "firefox".into(),
            exe: Some("/usr/bin/firefox".into()),
            signal: Some("SIGSEGV".into()),
            ..Default::default()
        };
        let (id1, _) = crate::db::record_crash(&mut conn, &c1, &core_coarse_sig).unwrap();
        c1.id = id1;
        let core_refined_sig =
            crate::agent::refined_signature(&c1, &make_report("crash_in_foo")).unwrap();
        let core_refined_id = crate::db::regroup_crash(&mut conn, &c1, &core_refined_sig).unwrap();
        crate::db::set_group_status(&conn, core_refined_id, "muted").unwrap();

        // Without opt-in (`allow_core = false`), Coredump MUST NOT invoke symbolize
        // and falls back to its coarse group.
        let mut c2 = crate::db::Crash { time: 200, ..c1 };
        let (id2, c2_coarse) = crate::db::record_crash(&mut conn, &c2, &core_coarse_sig).unwrap();
        c2.id = id2;
        let mut core_symbolized = false;
        let resolved_core =
            resolve_notification_group(&mut conn, &c2, c2_coarse.clone(), false, |_| {
                core_symbolized = true;
                make_report("crash_in_foo")
            })
            .unwrap();
        assert!(!core_symbolized);
        assert_eq!(resolved_core.id, c2_coarse.id);

        // Crashpad minidumps do NOT require core-dump consent and still refine when allow_core = false.
        let cp_coarse_sig = crate::signature::compute(&crate::signature::Input {
            source: Source::Crashpad,
            target: "chromium",
            reason: None,
            frames: &[],
        });
        let mut p1 = crate::db::Crash {
            time: 300,
            source: Source::Crashpad,
            program: "chromium".into(),
            bundle_path: Some("/tmp/fake1.dmp".into()),
            ..Default::default()
        };
        let (pid1, _) = crate::db::record_crash(&mut conn, &p1, &cp_coarse_sig).unwrap();
        p1.id = pid1;
        let cp_refined_sig =
            crate::agent::refined_signature(&p1, &make_report("renderer_crash")).unwrap();
        let cp_refined_id = crate::db::regroup_crash(&mut conn, &p1, &cp_refined_sig).unwrap();
        crate::db::set_group_status(&conn, cp_refined_id, "muted").unwrap();

        let mut p2 = crate::db::Crash { time: 400, ..p1 };
        let (pid2, p2_coarse) = crate::db::record_crash(&mut conn, &p2, &cp_coarse_sig).unwrap();
        p2.id = pid2;
        let mut cp_symbolized = false;
        let resolved_cp = resolve_notification_group(&mut conn, &p2, p2_coarse, false, |_| {
            cp_symbolized = true;
            make_report("renderer_crash")
        })
        .unwrap();
        assert!(cp_symbolized);
        assert_eq!(resolved_cp.id, cp_refined_id);
        assert_eq!(resolved_cp.status, "muted");
    }

    #[test]
    fn deferred_regression_dispatches_after_pending_popup_and_respects_dispatch_time_settings() {
        let pending = Arc::new(Mutex::new(PendingNotifications::default()));
        assert!(pending.lock().unwrap().begin_or_defer(7, None));

        // Start popup #1 and block it until the test releases it.
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let sent = Arc::new(Mutex::new(Vec::<(String, String, Vec<String>)>::new()));
        let marked = Arc::new(Mutex::new(Vec::<(i64, i64)>::new()));
        let allow_deferred = Arc::new(std::sync::atomic::AtomicBool::new(true));

        let worker_pending = Arc::clone(&pending);
        let worker_sent = Arc::clone(&sent);
        let worker_marked = Arc::clone(&marked);
        let worker_allow = Arc::clone(&allow_deferred);
        let worker = std::thread::spawn(move || {
            let mut first = true;
            run_notification_loop(
                worker_pending,
                NotificationPayload {
                    group_id: 7,
                    summary: "Process crashed: firefox".into(),
                    body: "SIGSEGV — click to debug with your agent".into(),
                    action: vec!["mend".into(), "debug".into(), "1".into()],
                    notified_at: 100,
                    version: Some("1.0".into()),
                    sent_burst: false,
                },
                |summary, body, action| {
                    worker_sent.lock().unwrap().push((
                        summary.to_owned(),
                        body.to_owned(),
                        action.unwrap_or_default().to_vec(),
                    ));
                    if first {
                        first = false;
                        let _ = started_tx.send(());
                        let _ = release_rx.recv();
                    }
                    true
                },
                |_deferred, _gid| worker_allow.load(std::sync::atomic::Ordering::Acquire),
                |crash_id| vec!["mend".into(), "debug".into(), crash_id.to_string()],
                || 750,
                |group_id, ts, _version, _burst| {
                    worker_marked.lock().unwrap().push((group_id, ts));
                },
            );
        });

        started_rx.recv().unwrap();

        // While popup #1 is pending, a normal crash is dropped, but a fresh regression is retained.
        assert!(!pending.lock().unwrap().begin_or_defer(7, None));
        assert!(!pending.lock().unwrap().begin_or_defer(
            7,
            Some(DeferredRegression {
                crash_id: 2,
                source: Source::Coredump,
                program: "firefox".into(),
                version: Some("1.1".into()),
            }),
        ));

        // Release popup #1; worker must dispatch the retained regression notice next.
        release_tx.send(()).unwrap();
        worker.join().unwrap();

        let dispatched = sent.lock().unwrap().clone();
        assert_eq!(dispatched.len(), 2);
        assert_eq!(dispatched[0].0, "Process crashed: firefox");
        assert_eq!(dispatched[1].0, "Regression: firefox crashed again");
        assert_eq!(dispatched[1].2, vec!["mend", "debug", "2"]);
        // Deferred popup starts its dedupe window at dispatch time (750), not earlier enqueue time.
        assert_eq!(*marked.lock().unwrap(), vec![(7, 100), (7, 750)]);
        assert!(!pending.lock().unwrap().in_flight.contains(&7));

        // When deferred delivery fails, dedupe window must remain unchanged.
        assert!(pending.lock().unwrap().begin_or_defer(9, None));
        assert!(!pending.lock().unwrap().begin_or_defer(
            9,
            Some(DeferredRegression {
                crash_id: 4,
                source: Source::Coredump,
                program: "firefox".into(),
                version: Some("1.2".into()),
            }),
        ));
        let mut failed_marks = Vec::new();
        let mut call_index = 0;
        run_notification_loop(
            Arc::clone(&pending),
            NotificationPayload {
                group_id: 9,
                summary: "Process crashed: firefox".into(),
                body: "SIGSEGV".into(),
                action: vec!["mend".into(), "debug".into(), "1".into()],
                notified_at: 100,
                version: Some("1.0".into()),
                sent_burst: false,
            },
            |_summary, _body, _action| {
                call_index += 1;
                call_index == 1
            },
            |_deferred, _gid| true,
            |crash_id| vec!["mend".into(), "debug".into(), crash_id.to_string()],
            || 900,
            |group_id, ts, _version, _burst| {
                failed_marks.push((group_id, ts));
            },
        );
        assert_eq!(call_index, 2);
        assert_eq!(failed_marks, vec![(9, 100)]);
        assert!(!pending.lock().unwrap().in_flight.contains(&9));

        // Now verify dispatch-time settings check suppresses deferred regression when disabled.
        assert!(pending.lock().unwrap().begin_or_defer(8, None));
        assert!(!pending.lock().unwrap().begin_or_defer(
            8,
            Some(DeferredRegression {
                crash_id: 3,
                source: Source::Coredump,
                program: "firefox".into(),
                version: None,
            }),
        ));
        let mut dispatched_count = 0;
        run_notification_loop(
            Arc::clone(&pending),
            NotificationPayload {
                group_id: 8,
                summary: "Process crashed: firefox".into(),
                body: "SIGSEGV".into(),
                action: vec!["mend".into(), "debug".into(), "1".into()],
                notified_at: 100,
                version: None,
                sent_burst: false,
            },
            |_summary, _body, _action| {
                dispatched_count += 1;
                true
            },
            |_deferred, _gid| false,
            |crash_id| vec!["mend".into(), "debug".into(), crash_id.to_string()],
            || 800,
            |_group_id, _ts, _version, _burst| {},
        );
        assert_eq!(dispatched_count, 1);
        assert!(!pending.lock().unwrap().in_flight.contains(&8));
    }

    #[test]
    fn resolve_notification_group_handles_optional_regrouping_errors_without_aborting() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = crate::db::open_at(&dir.path().join("mend.db")).unwrap();
        let make_crash = |time: i64| crate::db::Crash {
            time,
            source: Source::Coredump,
            program: "firefox".into(),
            exe: Some("/usr/bin/firefox".into()),
            signal: Some("SIGSEGV".into()),
            ..Default::default()
        };
        let coarse_sig = crate::signature::compute(&crate::signature::Input {
            source: Source::Coredump,
            target: "/usr/bin/firefox",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let make_report = |func: &str| crate::symbolize::Report {
            threads: vec![crate::symbolize::Thread {
                crashing: true,
                frames: vec![crate::signature::Frame {
                    module: Some("libxul.so".into()),
                    function: Some(func.into()),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        // 1. `has_refined_groups` error -> fall back to coarse group without symbolizing.
        let mut c1 = make_crash(100);
        let (id1, g1_coarse) = crate::db::record_crash(&mut conn, &c1, &coarse_sig).unwrap();
        c1.id = id1;
        let mut symbolized = false;
        let resolved1 = resolve_notification_group_with(
            &mut conn,
            &c1,
            g1_coarse.clone(),
            true,
            |_, _, _| Err(anyhow::anyhow!("sqlite busy")),
            |_| {
                symbolized = true;
                make_report("crash_in_foo")
            },
            crate::db::regroup_crash,
            crate::db::get_crash_group_state,
        );
        assert!(!symbolized);
        assert_eq!(resolved1.unwrap().id, g1_coarse.id);

        // 2. `regroup_crash` error (move did not commit) -> fall back to coarse group.
        let mut c2 = make_crash(200);
        let (id2, g2_coarse) = crate::db::record_crash(&mut conn, &c2, &coarse_sig).unwrap();
        c2.id = id2;
        let mut state_looked_up = false;
        let resolved2 = resolve_notification_group_with(
            &mut conn,
            &c2,
            g2_coarse.clone(),
            true,
            |_, _, _| Ok(true),
            |_| make_report("crash_in_foo"),
            |_, _, _| Err(anyhow::anyhow!("regroup failed before commit")),
            |_, _, _| {
                state_looked_up = true;
                Err(anyhow::anyhow!("unreachable"))
            },
        );
        assert!(!state_looked_up);
        assert_eq!(resolved2.unwrap().id, g2_coarse.id);

        // 3. `regroup_crash` commits, then state lookup fails -> return None (skip notification).
        let mut c3 = make_crash(300);
        let (id3, g3_coarse) = crate::db::record_crash(&mut conn, &c3, &coarse_sig).unwrap();
        c3.id = id3;
        let resolved3 = resolve_notification_group_with(
            &mut conn,
            &c3,
            g3_coarse.clone(),
            true,
            |_, _, _| Ok(true),
            |_| make_report("crash_in_foo"),
            crate::db::regroup_crash,
            |_, _, _| Err(anyhow::anyhow!("transient state read failure")),
        );
        assert!(resolved3.is_none());
        // Verify the regrouping move actually committed to the refined group.
        let moved_group_id: i64 = conn
            .query_row("SELECT group_id FROM crashes WHERE id = ?1", [id3], |r| {
                r.get(0)
            })
            .unwrap();
        assert_ne!(moved_group_id, g3_coarse.id);
    }

    #[test]
    fn deferred_group_eligibility_requires_existing_unmuted_group_and_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("mend.db");
        let mut conn = crate::db::open_at(&db_path).unwrap();
        let crash = crate::db::Crash {
            time: 100,
            source: Source::Coredump,
            program: "firefox".into(),
            exe: Some("/usr/bin/firefox".into()),
            signal: Some("SIGSEGV".into()),
            ..Default::default()
        };
        let sig = crate::signature::compute(&crate::signature::Input {
            source: crash.source,
            target: "/usr/bin/firefox",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let (_, group) = crate::db::record_crash(&mut conn, &crash, &sig).unwrap();
        drop(conn);

        // Existing unmuted group -> dispatch allowed.
        assert!(deferred_group_eligible(
            group.id,
            || crate::db::open_at(&db_path),
            crate::db::get_group,
        ));

        // Existing muted group -> suppressed.
        let conn = crate::db::open_at(&db_path).unwrap();
        crate::db::set_group_status(&conn, group.id, "muted").unwrap();
        drop(conn);
        assert!(!deferred_group_eligible(
            group.id,
            || crate::db::open_at(&db_path),
            crate::db::get_group,
        ));

        // Missing group -> suppressed.
        assert!(!deferred_group_eligible(
            group.id + 999,
            || crate::db::open_at(&db_path),
            crate::db::get_group,
        ));

        // Database open failure -> suppressed (fail closed).
        assert!(!deferred_group_eligible(
            group.id,
            || Err(anyhow::anyhow!("cannot open db")),
            crate::db::get_group,
        ));

        // Group lookup failure -> suppressed (fail closed).
        assert!(!deferred_group_eligible(
            group.id,
            || crate::db::open_at(&db_path),
            |_, _| Err(anyhow::anyhow!("sqlite read error")),
        ));
    }
}
