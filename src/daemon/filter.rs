//! Ingest-time noise filtering for background daemon events.
//!
//! Keeps `mend crashes` and desktop notifications focused on actionable app
//! and persistent-service failures instead of agent sandboxes, transient
//! `systemd-run` jobs, deliberate test signals, and duplicate unit events.

use std::collections::HashMap;
use std::process::Command;

use super::{Event, field};
use crate::db::Source;
use crate::signature::parse_appimage_path;

/// Desktop app unit prefixes defined by systemd/XDG launchers, Snap, Flatpak,
/// and D-Bus activation. Crashes and `systemd-oomd` kills inside these units
/// belong to real user applications even though the units themselves are
/// transient.
const APP_UNIT_PREFIXES: &[&str] = &["app-", "app@", "snap.", "flatpak-", "dbus-"];

/// Browser binary basenames for which `--headless` / `--ozone-platform=headless`
/// indicates automated headless browser execution rather than a user-facing
/// desktop browser.
const BROWSER_BINARIES: &[&str] = &[
    "chromium",
    "chromium-browser",
    "chrome",
    "google-chrome",
    "google-chrome-stable",
    "google-chrome-beta",
    "google-chrome-unstable",
    "brave",
    "brave-browser",
    "chrome-headless-shell",
    "headless_shell",
    "msedge",
    "microsoft-edge",
    "vivaldi-bin",
    "opera",
    "firefox",
    "firefox-bin",
    "firefox-esr",
    "webkit2webprocess",
    "minibrowser",
];

/// Result of querying systemd for a user service unit's persistence state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UnitState {
    /// Loaded, non-transient unit file installed on disk.
    Persistent,
    /// Loaded transient unit (`Transient=yes`).
    Transient,
    /// Unit not currently known to the user manager (`LoadState=not-found`),
    /// which may be either an already-collected transient unit or an uninstalled
    /// service during replay.
    NotFound,
}

/// Companion primary event already recorded for a unit, used to suppress
/// duplicate `Source::Unit` failures only when the primary event was captured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CompanionKind {
    Coredump,
    Oomd,
}

/// Bounded TTL cache for `systemctl --user show` lookups so crash bursts do not
/// repeatedly fork `systemctl`. Only definitive `Persistent`/`Transient` states
/// are cached; `NotFound` is never cached so newly installed services take
/// effect immediately.
pub(super) struct UnitStateCache {
    entries: HashMap<String, (i64, UnitState)>,
}

const UNIT_CACHE_TTL_SECS: i64 = 30;
const UNIT_CACHE_MAX_ENTRIES: usize = 256;

impl UnitStateCache {
    pub(super) fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub(super) fn get_or_query(&mut self, unit: &str, now: i64) -> Option<UnitState> {
        if let Some((checked_at, state)) = self.entries.get(unit)
            && now.saturating_sub(*checked_at) < UNIT_CACHE_TTL_SECS
        {
            return Some(*state);
        }
        let state = query_systemctl_unit_state(unit)?;
        if state != UnitState::NotFound {
            if self.entries.len() >= UNIT_CACHE_MAX_ENTRIES {
                self.entries
                    .retain(|_, (ts, _)| now.saturating_sub(*ts) < UNIT_CACHE_TTL_SECS);
                if self.entries.len() >= UNIT_CACHE_MAX_ENTRIES {
                    self.entries.clear();
                }
            }
            self.entries.insert(unit.to_owned(), (now, state));
        }
        Some(state)
    }
}

/// Why an event was classified as background noise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NoiseReason {
    NonCrashSignal,
    HeadlessBrowser,
    TransientUnit,
    AppImageUnmountSigbus,
    DuplicateUnitResult,
    ScopeUnitFailure,
    CgroupOom,
}

/// Returns `Some(reason)` when `event` is non-actionable background noise that
/// should be skipped by default. Fails open (returns `None`) when unit or
/// cgroup state is unavailable, and restricts `NotFound` unit checks to live
/// events (`is_live == true`) so replayed crashes after downtime are not lost.
pub(super) fn classify_noise<U, C>(
    event: &Event,
    is_live: bool,
    mut unit_state: U,
    mut has_companion: C,
) -> Option<NoiseReason>
where
    U: FnMut(&str) -> Option<UnitState>,
    C: FnMut(&str, CompanionKind) -> bool,
{
    match event.source {
        Source::Coredump => classify_coredump_noise(event, is_live, &mut unit_state),
        Source::Unit => classify_unit_noise(event, is_live, &mut unit_state, &mut has_companion),
        Source::Oomd => classify_oomd_noise(event, is_live, &mut unit_state),
        Source::Oom => classify_oom_noise(event, is_live, &mut unit_state),
        Source::Crashpad | Source::Gpu | Source::Wrapper => None,
    }
}

fn classify_coredump_noise<U>(
    event: &Event,
    is_live: bool,
    unit_state: &mut U,
) -> Option<NoiseReason>
where
    U: FnMut(&str) -> Option<UnitState>,
{
    if event
        .signal
        .as_deref()
        .is_some_and(is_non_crash_coredump_signal)
    {
        return Some(NoiseReason::NonCrashSignal);
    }

    let cmdline = field(&event.fields, "COREDUMP_CMDLINE").unwrap_or_default();
    if is_browser_program(&event.program) && is_headless_browser_cmdline(&cmdline) {
        return Some(NoiseReason::HeadlessBrowser);
    }

    // Only inspect `COREDUMP_USER_UNIT` (never system-manager cgroup leaves
    // like `session-*.scope`, which `systemctl --user` would report not-found).
    if let Some(unit) = field(&event.fields, "COREDUMP_USER_UNIT")
        && !unit.is_empty()
        && !is_app_unit(&unit)
        && unit != "init.scope"
        && !unit.starts_with("session-")
        && is_transient_unit(&unit, is_live, unit_state)
    {
        return Some(NoiseReason::TransientUnit);
    }

    if event.signal.as_deref().is_some_and(is_sigbus)
        && is_appimage_unmount_sigbus(event.exe.as_deref(), &cmdline)
    {
        return Some(NoiseReason::AppImageUnmountSigbus);
    }

    None
}

fn classify_unit_noise<U, C>(
    event: &Event,
    is_live: bool,
    unit_state: &mut U,
    has_companion: &mut C,
) -> Option<NoiseReason>
where
    U: FnMut(&str) -> Option<UnitState>,
    C: FnMut(&str, CompanionKind) -> bool,
{
    let unit_result = field(&event.fields, "UNIT_RESULT");
    if let Some(result) = unit_result.as_deref() {
        let companion = match result {
            "core-dump" => Some(CompanionKind::Coredump),
            "oom-kill" => Some(CompanionKind::Oomd),
            _ => None,
        };
        if let Some(kind) = companion
            && has_companion(&event.program, kind)
        {
            return Some(NoiseReason::DuplicateUnitResult);
        }
    }

    // Scopes are process containers (apps, sessions, sandboxes), not managed
    // services. Actual crashes inside app scopes are captured by coredump,
    // crashpad, oomd, or host OOM — except an app scope killed by a cgroup OOM
    // without a companion oomd event, which would otherwise be lost because
    // kernel cgroup OOM lines are filtered.
    if event.program.ends_with(".scope") {
        if is_app_unit(&event.program) && unit_result.as_deref() == Some("oom-kill") {
            return None;
        }
        return Some(NoiseReason::ScopeUnitFailure);
    }

    if !is_app_unit(&event.program) && is_transient_unit(&event.program, is_live, unit_state) {
        return Some(NoiseReason::TransientUnit);
    }

    None
}

fn classify_oomd_noise<U>(event: &Event, is_live: bool, unit_state: &mut U) -> Option<NoiseReason>
where
    U: FnMut(&str) -> Option<UnitState>,
{
    if !is_app_unit(&event.program) && is_transient_unit(&event.program, is_live, unit_state) {
        return Some(NoiseReason::TransientUnit);
    }
    None
}

fn classify_oom_noise<U>(event: &Event, is_live: bool, unit_state: &mut U) -> Option<NoiseReason>
where
    U: FnMut(&str) -> Option<UnitState>,
{
    let message = field(&event.fields, "MESSAGE").unwrap_or_default();
    if !message.contains("Memory cgroup out of memory:") {
        return None;
    }
    // Only drop cgroup OOM kills when the preceding `oom-kill:` kernel line
    // confirms a non-app transient user unit or non-user container cgroup.
    // Persistent user services (e.g. `MemoryMax=` with `OOMPolicy=continue`),
    // desktop app scopes, login sessions, and unattributed cgroup OOMs fail
    // open so no real failure is silently lost.
    if let Some(unit) = field(&event.fields, "OOM_USER_UNIT") {
        if !unit.is_empty()
            && !is_app_unit(&unit)
            && unit != "init.scope"
            && !unit.starts_with("session-")
            && is_transient_unit(&unit, is_live, unit_state)
        {
            return Some(NoiseReason::CgroupOom);
        }
        return None;
    }
    if let Some(memcg) = field(&event.fields, "OOM_MEMCG")
        && is_container_memcg(&memcg)
    {
        return Some(NoiseReason::CgroupOom);
    }
    None
}

/// True for confirmed container/VM cgroups (systemd `.scope` units for container
/// runtimes, `machine.slice`, and cgroupfs container roots), never persistent
/// `system.slice/*.service` units like `docker-backup.service` or `lxcfs.service`.
fn is_container_memcg(memcg: &str) -> bool {
    let mut segments = memcg.split('/').filter(|seg| !seg.is_empty());
    let first = segments.next();
    for seg in first.into_iter().chain(segments) {
        if seg.ends_with(".service") {
            continue;
        }
        if seg == "machine.slice"
            || seg == "kubepods.slice"
            || (seg.starts_with("kubepods-") && seg.ends_with(".slice"))
            || seg.starts_with("lxc.payload.")
            || seg.starts_with("lxc.monitor.")
        {
            return true;
        }
        if let Some(stem) = seg.strip_suffix(".scope")
            && ["docker-", "libpod-", "podman-", "crio-", "containerd-"]
                .iter()
                .any(|prefix| stem.strip_prefix(prefix).is_some_and(|id| !id.is_empty()))
        {
            return true;
        }
    }
    // Cgroupfs root-level container directories (`/docker/<id>`, `/kubepods/...`, `/lxc/<name>`).
    matches!(first, Some("docker" | "kubepods" | "lxc"))
}

fn normalize_signal(signal: &str) -> &str {
    let trimmed = signal.trim();
    trimmed.strip_prefix("SIG").unwrap_or(trimmed)
}

fn is_non_crash_coredump_signal(signal: &str) -> bool {
    matches!(normalize_signal(signal), "QUIT" | "XFSZ")
}

fn is_sigbus(signal: &str) -> bool {
    normalize_signal(signal) == "BUS"
}

fn is_app_unit(unit: &str) -> bool {
    APP_UNIT_PREFIXES.iter().any(|p| unit.starts_with(p))
}

fn is_browser_program(program: &str) -> bool {
    let lower = program.to_ascii_lowercase();
    BROWSER_BINARIES.iter().any(|name| *name == lower)
}

/// Auto-generated `systemd-run` names (`run-p<pid>-i<inv>.scope|service`).
fn is_systemd_run_auto_unit(unit: &str) -> bool {
    let Some(stem) = unit
        .strip_suffix(".scope")
        .or_else(|| unit.strip_suffix(".service"))
    else {
        return false;
    };
    let Some(rest) = stem.strip_prefix("run-p") else {
        return false;
    };
    let Some((pid, inv)) = rest.split_once("-i") else {
        return false;
    };
    !pid.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && !inv.is_empty()
        && inv.bytes().all(|b| b.is_ascii_digit())
}

fn is_transient_unit<U>(unit: &str, is_live: bool, unit_state: &mut U) -> bool
where
    U: FnMut(&str) -> Option<UnitState>,
{
    // Scope units cannot be backed by unit files on disk (`systemd.scope(5)`):
    // every non-app scope is programmatically created and transient.
    if unit.ends_with(".scope") || is_systemd_run_auto_unit(unit) {
        return true;
    }
    match unit_state(unit) {
        Some(UnitState::Transient) => true,
        // A just-failed `--collect` transient service disappears immediately on
        // live events; during catchup/replay, `NotFound` may be an uninstalled
        // persistent service so fail open.
        Some(UnitState::NotFound) => is_live,
        Some(UnitState::Persistent) | None => false,
    }
}

fn is_headless_browser_cmdline(cmdline: &str) -> bool {
    split_cmdline(cmdline).into_iter().skip(1).any(|tok| {
        tok == "--headless" || tok.starts_with("--headless=") || tok == "--ozone-platform=headless"
    })
}

fn is_appimage_unmount_sigbus(exe: Option<&str>, cmdline: &str) -> bool {
    let Some(exe) = exe else {
        return false;
    };
    // Only drop AppImage SIGBUS when the kernel itself already reported a
    // detached mount-relative `COREDUMP_EXE` (`/<relpath>`) while argv[0] still
    // points into `.../.mount_<dir>/<relpath>`. Do not infer unmount from
    // post-hoc filesystem absence, since a genuine SIGBUS crash closes the
    // AppImage runtime's keepalive pipe and removes the mount before the daemon
    // evaluates the event.
    if parse_appimage_path(exe).is_some() {
        return false;
    }
    split_cmdline(cmdline)
        .first()
        .and_then(|argv0| parse_appimage_path(argv0))
        .is_some_and(|(_, _, relpath)| exe.strip_prefix('/') == Some(relpath))
}

/// Quote-aware command-line splitter handling systemd-coredump's whole-line
/// `$'...'` wrapper as well as shell-quoted arguments so flags inside quoted
/// values (e.g. `--url "https://example/?q= --headless"`) stay a single token.
fn split_cmdline(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let unwrapped = if let Some(inner) = trimmed.strip_prefix("$'") {
        inner.strip_suffix('\'').unwrap_or(inner)
    } else {
        trimmed
    };
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = unwrapped.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    current.push(c);
                }
            }
            Some('"') => {
                if c == '"' {
                    quote = None;
                } else if c == '\\'
                    && let Some(&next) = chars.peek()
                    && matches!(next, '"' | '\\' | '$' | '`')
                {
                    current.push(chars.next().unwrap_or(next));
                } else {
                    current.push(c);
                }
            }
            Some(_) => unreachable!(),
            None => {
                if c.is_ascii_whitespace() {
                    if in_word {
                        words.push(std::mem::take(&mut current));
                        in_word = false;
                    }
                } else if c == '\'' || c == '"' {
                    quote = Some(c);
                    in_word = true;
                } else if c == '\\' {
                    in_word = true;
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                } else {
                    in_word = true;
                    current.push(c);
                }
            }
        }
    }
    if in_word {
        words.push(current);
    }
    words
}

fn parse_systemctl_unit_state(output: &str) -> UnitState {
    if output.lines().any(|line| line == "Transient=yes") {
        UnitState::Transient
    } else if output.lines().any(|line| line == "LoadState=not-found") {
        UnitState::NotFound
    } else {
        UnitState::Persistent
    }
}

fn query_systemctl_unit_state(unit: &str) -> Option<UnitState> {
    let output = Command::new("systemctl")
        .args(["--user", "show", "-p", "LoadState", "-p", "Transient", "--"])
        .arg(unit)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| parse_systemctl_unit_state(&String::from_utf8_lossy(&output.stdout)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Map, Value};

    fn make_event(
        source: Source,
        program: &str,
        exe: Option<&str>,
        signal: Option<&str>,
        extra: &[(&str, &str)],
    ) -> Event {
        let mut fields = Map::new();
        for (k, v) in extra {
            fields.insert((*k).into(), Value::String((*v).into()));
        }
        Event {
            source,
            fields,
            program: program.into(),
            exe: exe.map(str::to_owned),
            pid: Some(42),
            signal: signal.map(str::to_owned),
            bundle_path: None,
            uid: Some(1000),
            journal_cursor: None,
        }
    }

    #[test]
    fn coredump_signals_and_units_table() {
        let cases = [
            // Non-crash signals dropped; real signals kept.
            (
                "dd",
                "/usr/bin/dd",
                "SIGQUIT",
                "",
                true,
                Some(UnitState::Persistent),
                Some(NoiseReason::NonCrashSignal),
            ),
            (
                "dd",
                "/usr/bin/dd",
                "XFSZ",
                "",
                true,
                Some(UnitState::Persistent),
                Some(NoiseReason::NonCrashSignal),
            ),
            (
                "brave",
                "/opt/brave-bin/brave",
                "SIGSEGV",
                "app-org.chromium.Chromium-123.scope",
                true,
                Some(UnitState::Transient),
                None,
            ),
            // Non-app scopes are always transient without systemctl, even on replay.
            (
                "bash",
                "/usr/bin/bash",
                "SIGABRT",
                "t3code-codex-44625f48.scope",
                false,
                None,
                Some(NoiseReason::TransientUnit),
            ),
            // Desktop app scopes are always kept.
            (
                "app",
                "/usr/bin/app",
                "SIGSEGV",
                "flatpak-org.mozilla.firefox-1234.scope",
                true,
                Some(UnitState::Transient),
                None,
            ),
            (
                "app",
                "/usr/bin/app",
                "SIGSEGV",
                "snap.firefox.firefox-1234.scope",
                true,
                Some(UnitState::Transient),
                None,
            ),
            // Persistent service kept; NotFound dropped live, kept on replay.
            (
                "svc",
                "/usr/bin/svc",
                "SIGABRT",
                "my-daemon.service",
                true,
                Some(UnitState::Persistent),
                None,
            ),
            (
                "job",
                "/usr/bin/job",
                "SIGABRT",
                "oneshot-job.service",
                true,
                Some(UnitState::NotFound),
                Some(NoiseReason::TransientUnit),
            ),
            (
                "svc",
                "/usr/bin/svc",
                "SIGABRT",
                "removed-svc.service",
                false,
                Some(UnitState::NotFound),
                None,
            ),
            // Systemctl failure fails open.
            (
                "svc",
                "/usr/bin/svc",
                "SIGABRT",
                "unknown.service",
                true,
                None,
                None,
            ),
            // init.scope and session scopes are never treated as transient noise.
            (
                "vim",
                "/usr/bin/vim",
                "SIGSEGV",
                "session-2.scope",
                true,
                Some(UnitState::NotFound),
                None,
            ),
        ];
        for (prog, exe, sig, unit, is_live, state, expected) in cases {
            let extra = if unit.is_empty() {
                vec![]
            } else {
                vec![("COREDUMP_USER_UNIT", unit)]
            };
            let ev = make_event(Source::Coredump, prog, Some(exe), Some(sig), &extra);
            assert_eq!(
                classify_noise(&ev, is_live, |_| state, |_, _| false),
                expected,
                "{prog}/{sig}/{unit} live={is_live}"
            );
        }

        // System cgroup without COREDUMP_USER_UNIT must never query systemctl --user.
        let tty = make_event(
            Source::Coredump,
            "vim",
            Some("/usr/bin/vim"),
            Some("SIGSEGV"),
            &[(
                "COREDUMP_CGROUP",
                "/user.slice/user-1000.slice/session-2.scope",
            )],
        );
        assert_eq!(
            classify_noise(
                &tty,
                true,
                |_| panic!("must not query systemctl --user for system cgroups"),
                |_, _| false,
            ),
            None
        );
    }

    #[test]
    fn unit_failures_dedupe_only_with_confirmed_companion_and_keep_app_services() {
        // core-dump / oom-kill only dropped when primary event was actually captured.
        for (result, expected_kind) in [
            ("core-dump", CompanionKind::Coredump),
            ("oom-kill", CompanionKind::Oomd),
        ] {
            let ev = make_event(
                Source::Unit,
                "my-service.service",
                None,
                None,
                &[("UNIT_RESULT", result)],
            );
            assert_eq!(
                classify_noise(
                    &ev,
                    true,
                    |_| Some(UnitState::Persistent),
                    |_, k| k == expected_kind,
                ),
                Some(NoiseReason::DuplicateUnitResult),
                "{result} with companion"
            );
            assert_eq!(
                classify_noise(&ev, true, |_| Some(UnitState::Persistent), |_, _| false),
                None,
                "{result} without companion must be kept"
            );
        }

        // App scope timeout is dropped, while an app scope oom-kill without a
        // companion oomd event is preserved (and deduplicated when a companion exists).
        let app_scope = make_event(
            Source::Unit,
            "app-org.chromium.Chromium-998045.scope",
            None,
            None,
            &[("UNIT_RESULT", "timeout")],
        );
        assert_eq!(
            classify_noise(
                &app_scope,
                true,
                |_| Some(UnitState::Persistent),
                |_, _| false
            ),
            Some(NoiseReason::ScopeUnitFailure)
        );
        let app_scope_oom = make_event(
            Source::Unit,
            "app-org.chromium.Chromium-998045.scope",
            None,
            None,
            &[("UNIT_RESULT", "oom-kill")],
        );
        assert_eq!(
            classify_noise(
                &app_scope_oom,
                true,
                |_| Some(UnitState::Transient),
                |_, _| false
            ),
            None
        );
        assert_eq!(
            classify_noise(
                &app_scope_oom,
                true,
                |_| Some(UnitState::Transient),
                |_, k| k == CompanionKind::Oomd
            ),
            Some(NoiseReason::DuplicateUnitResult)
        );
        let agent_scope_oom = make_event(
            Source::Unit,
            "t3code-claude-a1879451.scope",
            None,
            None,
            &[("UNIT_RESULT", "oom-kill")],
        );
        assert_eq!(
            classify_noise(
                &agent_scope_oom,
                true,
                |_| Some(UnitState::Transient),
                |_, _| false
            ),
            Some(NoiseReason::ScopeUnitFailure)
        );

        let app_service = make_event(
            Source::Unit,
            "app-firefox@1a2b3c4d5e6f7890.service",
            None,
            None,
            &[("UNIT_RESULT", "exit-code")],
        );
        assert_eq!(
            classify_noise(
                &app_service,
                true,
                |_| Some(UnitState::Transient),
                |_, _| false
            ),
            None
        );

        let run_job = make_event(
            Source::Unit,
            "run-p934561-i923062.service",
            None,
            None,
            &[("UNIT_RESULT", "exit-code")],
        );
        assert_eq!(
            classify_noise(
                &run_job,
                false,
                |_| panic!("auto run-p*-i* should short-circuit"),
                |_, _| false,
            ),
            Some(NoiseReason::TransientUnit)
        );
    }

    #[test]
    fn headless_filter_requires_browser_and_respects_quotes() {
        let cases: &[(&str, &str, Option<NoiseReason>)] = &[
            (
                "chromium",
                "$'/usr/lib/chromium/chromium --ozone-platform=wayland --headless --ozone-platform=headless'",
                Some(NoiseReason::HeadlessBrowser),
            ),
            (
                "brave",
                "/opt/brave-bin/brave --type=gpu-process --headless=new",
                Some(NoiseReason::HeadlessBrowser),
            ),
            // Non-browsers passing --headless must never be dropped.
            ("nvim", "/usr/bin/nvim --headless -c q", None),
            (
                "soffice.bin",
                "/usr/lib/libreoffice/program/soffice.bin --headless",
                None,
            ),
            // Quoted URL/arg containing `--headless` is not a standalone flag.
            (
                "chromium",
                r#"/usr/lib/chromium/chromium --url "https://example.com/?q= --headless""#,
                None,
            ),
            // Regular desktop web app kept.
            (
                "chromium",
                "$'/usr/lib/chromium/chromium --ozone-platform=wayland --app=http://127.0.0.1:7380/'",
                None,
            ),
        ];
        for (prog, cmd, expected) in cases {
            let ev = make_event(
                Source::Coredump,
                prog,
                Some(&format!("/usr/bin/{prog}")),
                Some("SIGTRAP"),
                &[("COREDUMP_CMDLINE", cmd)],
            );
            assert_eq!(
                classify_noise(&ev, true, |_| Some(UnitState::Persistent), |_, _| false),
                *expected,
                "{prog}: {cmd}"
            );
        }
    }

    #[test]
    fn appimage_unmount_sigbus_only_drops_kernel_detached_mount() {
        // Non-detached AppImage SIGBUS must be kept (a real crash can remove the mount on exit).
        let mounted = make_event(
            Source::Coredump,
            "t3code",
            Some("/tmp/.mount_T3-CodojoGFM/t3code"),
            Some("SIGBUS"),
            &[("COREDUMP_USER_UNIT", "app-com.t3tools.T3Code-841606.scope")],
        );
        assert_eq!(
            classify_noise(&mounted, true, |_| Some(UnitState::Transient), |_, _| false),
            None
        );

        // Detached exe matching exact AppImage relpath -> dropped even on replay.
        let detached = make_event(
            Source::Coredump,
            "t3code",
            Some("/t3code"),
            Some("SIGBUS"),
            &[
                ("COREDUMP_USER_UNIT", "app-com.t3tools.T3Code-824806.scope"),
                (
                    "COREDUMP_CMDLINE",
                    "$'/tmp/.mount_T3-CodapnAff/t3code --type=utility'",
                ),
            ],
        );
        assert_eq!(
            classify_noise(
                &detached,
                false,
                |_| Some(UnitState::Transient),
                |_, _| false
            ),
            Some(NoiseReason::AppImageUnmountSigbus)
        );

        // Mismatched non-AppImage exe with AppImage argv[0] -> NOT dropped.
        let unrelated_exe = make_event(
            Source::Coredump,
            "helper",
            Some("/usr/bin/helper"),
            Some("SIGBUS"),
            &[(
                "COREDUMP_CMDLINE",
                "/tmp/.mount_T3-CodapnAff/t3code --helper",
            )],
        );
        assert_eq!(
            classify_noise(
                &unrelated_exe,
                true,
                |_| Some(UnitState::Persistent),
                |_, _| false
            ),
            None
        );

        // Real AppImage SIGSEGV is never treated as unmount noise.
        let segv = make_event(
            Source::Coredump,
            "t3code",
            Some("/tmp/.mount_T3-CodojoGFM/t3code"),
            Some("SIGSEGV"),
            &[("COREDUMP_USER_UNIT", "app-com.t3tools.T3Code-841606.scope")],
        );
        assert_eq!(
            classify_noise(&segv, true, |_| Some(UnitState::Transient), |_, _| false),
            None
        );
    }

    #[test]
    fn oom_and_oomd_filtering() {
        // Cgroup OOM in a transient user scope -> dropped.
        let transient_cgroup_oom = make_event(
            Source::Oom,
            "pkg-manifest",
            None,
            Some("OOM kill"),
            &[
                (
                    "MESSAGE",
                    "Memory cgroup out of memory: Killed process 42 (pkg-manifest)",
                ),
                (
                    "OOM_MEMCG",
                    "/user.slice/user-1000.slice/user@1000.service/app.slice/run-p787636-i809360.scope",
                ),
                ("OOM_USER_UNIT", "run-p787636-i809360.scope"),
            ],
        );
        assert_eq!(
            classify_noise(
                &transient_cgroup_oom,
                true,
                |_| Some(UnitState::Persistent),
                |_, _| false
            ),
            Some(NoiseReason::CgroupOom)
        );

        // Cgroup OOM in a non-user container cgroup -> dropped.
        let container_cgroup_oom = make_event(
            Source::Oom,
            "pacman",
            None,
            Some("OOM kill"),
            &[
                (
                    "MESSAGE",
                    "Memory cgroup out of memory: Killed process 42 (pacman)",
                ),
                ("OOM_MEMCG", "/machine.slice/libpod-1234.scope/container"),
            ],
        );
        assert_eq!(
            classify_noise(
                &container_cgroup_oom,
                true,
                |_| Some(UnitState::Persistent),
                |_, _| false
            ),
            Some(NoiseReason::CgroupOom)
        );

        // Persistent system services (even with container-like prefixes) -> kept!
        for memcg in [
            "/system.slice/worker.service",
            "/system.slice/docker-backup.service",
            "/system.slice/lxcfs.service",
            "/system.slice/kubepods-backup.service",
            "/system.slice/lxc.payload.collector.service",
        ] {
            let system_service_oom = make_event(
                Source::Oom,
                "worker",
                None,
                Some("OOM kill"),
                &[
                    (
                        "MESSAGE",
                        "Memory cgroup out of memory: Killed process 42 (worker)",
                    ),
                    ("OOM_MEMCG", memcg),
                ],
            );
            assert_eq!(
                classify_noise(
                    &system_service_oom,
                    true,
                    |_| Some(UnitState::Persistent),
                    |_, _| false
                ),
                None,
                "{memcg}"
            );
        }

        // Systemd container scope under system.slice -> dropped.
        let docker_scope_oom = make_event(
            Source::Oom,
            "worker",
            None,
            Some("OOM kill"),
            &[
                (
                    "MESSAGE",
                    "Memory cgroup out of memory: Killed process 42 (worker)",
                ),
                ("OOM_MEMCG", "/system.slice/docker-0123456789abcdef.scope"),
            ],
        );
        assert_eq!(
            classify_noise(
                &docker_scope_oom,
                true,
                |_| Some(UnitState::Persistent),
                |_, _| false
            ),
            Some(NoiseReason::CgroupOom)
        );

        // Persistent user service (e.g. MemoryMax + OOMPolicy=continue) -> kept!
        let persistent_service_oom = make_event(
            Source::Oom,
            "worker",
            None,
            Some("OOM kill"),
            &[
                (
                    "MESSAGE",
                    "Memory cgroup out of memory: Killed process 42 (worker)",
                ),
                (
                    "OOM_MEMCG",
                    "/user.slice/user-1000.slice/user@1000.service/app.slice/my-worker.service",
                ),
                ("OOM_USER_UNIT", "my-worker.service"),
            ],
        );
        assert_eq!(
            classify_noise(
                &persistent_service_oom,
                true,
                |_| Some(UnitState::Persistent),
                |_, _| false
            ),
            None
        );

        // Desktop app scope cgroup OOM and unattributed cgroup OOM -> fail open (kept).
        let app_cgroup_oom = make_event(
            Source::Oom,
            "brave",
            None,
            Some("OOM kill"),
            &[
                (
                    "MESSAGE",
                    "Memory cgroup out of memory: Killed process 42 (brave)",
                ),
                (
                    "OOM_MEMCG",
                    "/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.chromium.Chromium-123.scope",
                ),
                ("OOM_USER_UNIT", "app-org.chromium.Chromium-123.scope"),
            ],
        );
        assert_eq!(
            classify_noise(
                &app_cgroup_oom,
                true,
                |_| Some(UnitState::Transient),
                |_, _| false
            ),
            None
        );
        let unattributed_cgroup_oom = make_event(
            Source::Oom,
            "worker",
            None,
            Some("OOM kill"),
            &[(
                "MESSAGE",
                "Memory cgroup out of memory: Killed process 42 (worker)",
            )],
        );
        assert_eq!(
            classify_noise(
                &unattributed_cgroup_oom,
                true,
                |_| Some(UnitState::Persistent),
                |_, _| false
            ),
            None
        );

        let host_oom = make_event(
            Source::Oom,
            "brave",
            None,
            Some("OOM kill"),
            &[("MESSAGE", "Out of memory: Killed process 42 (brave)")],
        );
        assert_eq!(
            classify_noise(
                &host_oom,
                true,
                |_| Some(UnitState::Persistent),
                |_, _| false
            ),
            None
        );

        let agent_oomd = make_event(
            Source::Oomd,
            "t3code-claude-a1879451.scope",
            None,
            Some("oomd"),
            &[],
        );
        assert_eq!(
            classify_noise(&agent_oomd, false, |_| None, |_, _| false),
            Some(NoiseReason::TransientUnit)
        );

        let app_oomd = make_event(
            Source::Oomd,
            "app-org.chromium.Chromium-2768.scope",
            None,
            Some("oomd"),
            &[],
        );
        assert_eq!(
            classify_noise(
                &app_oomd,
                true,
                |_| Some(UnitState::Transient),
                |_, _| false
            ),
            None
        );
    }

    #[test]
    fn parses_systemctl_unit_state_lines() {
        assert_eq!(
            parse_systemctl_unit_state("LoadState=loaded\nTransient=no\n"),
            UnitState::Persistent
        );
        assert_eq!(
            parse_systemctl_unit_state("LoadState=loaded\nTransient=yes\n"),
            UnitState::Transient
        );
        assert_eq!(
            parse_systemctl_unit_state("LoadState=not-found\nTransient=no\n"),
            UnitState::NotFound
        );
    }
}
