//! Desktop notifications and safe terminal command construction.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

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

/// Returns true when desktop notifications are disabled: always under unit
/// tests (`cfg!(test)`), or whenever `MEND_NO_NOTIFY` is set to a truthy value.
pub fn is_suppressed() -> bool {
    cfg!(test)
        || std::env::var("MEND_NO_NOTIFY")
            .ok()
            .is_some_and(|v| is_truthy_env_value(&v))
}

fn is_truthy_env_value(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && !matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        )
}

/// Send a critical notification on a background thread; actions are always
/// passed as argv elements. `on_done` receives whether delivery succeeded, so
/// callers can record state only for notifications that were actually shown.
pub fn send(
    summary: &str,
    body: &str,
    action: Option<&[String]>,
    on_done: impl FnOnce(bool) + Send + 'static,
) {
    if is_suppressed() {
        on_done(false);
        return;
    }
    let summary = summary.to_owned();
    let body = body.to_owned();
    let action = action.map(<[String]>::to_vec);
    std::thread::spawn(move || on_done(send_blocking(&summary, &body, action.as_deref())));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendOutcome {
    Delivered,
    FailedBeforeSend,
    FailedAfterStart,
    NotStarted,
}

/// Send a notification and wait for the notifier; for short-lived CLI
/// processes that would otherwise exit before a background send finishes.
/// When an action is supplied with plain `notify-send`, this waits until the
/// notification is closed.
pub fn send_blocking(summary: &str, body: &str, action: Option<&[String]>) -> bool {
    if is_suppressed() {
        return false;
    }
    let omarchy = crate::util::which("omarchy-notification-send");
    let omarchy_wait = omarchy
        .as_ref()
        .and_then(|_| crate::util::which("omarchy-notification-wait"));
    let notify_send = crate::util::which("notify-send");
    let gdbus = crate::util::which("gdbus");
    send_blocking_with(
        omarchy.as_deref(),
        omarchy_wait.as_deref(),
        notify_send.as_deref(),
        gdbus.as_deref(),
        summary,
        body,
        action,
    )
}

fn send_blocking_with(
    omarchy_sender: Option<&Path>,
    omarchy_wait: Option<&Path>,
    notify_send: Option<&Path>,
    gdbus: Option<&Path>,
    summary: &str,
    body: &str,
    action: Option<&[String]>,
) -> bool {
    let action = action.filter(|v| !v.is_empty());
    if let Some(sender) = omarchy_sender {
        let effective_body = if action.is_some() {
            Cow::Borrowed(body)
        } else {
            actionless_body(body)
        };
        match send_with_omarchy(sender, omarchy_wait, summary, &effective_body, action) {
            SendOutcome::Delivered => return true,
            SendOutcome::FailedAfterStart => return false,
            SendOutcome::NotStarted | SendOutcome::FailedBeforeSend => {}
        }
    }
    if let Some(sender) = notify_send {
        match send_with_notify_send(sender, summary, body, action) {
            SendOutcome::Delivered => return true,
            SendOutcome::FailedAfterStart => return false,
            SendOutcome::NotStarted | SendOutcome::FailedBeforeSend => {}
        }
    }
    if let Some(gdbus) = gdbus {
        let fallback_body = actionless_body(body);
        return send_with_gdbus(gdbus, summary, &fallback_body);
    }
    false
}

/// Strips click-to-debug / click-to-inspect instructions when the chosen
/// notification backend cannot attach an action.
fn actionless_body(body: &str) -> Cow<'_, str> {
    const NEEDLE: &[u8] = b"click to ";
    let Some(pos) = body
        .as_bytes()
        .windows(NEEDLE.len())
        .position(|w| w.eq_ignore_ascii_case(NEEDLE))
    else {
        return Cow::Borrowed(body);
    };
    let prefix = body[..pos]
        .trim_end()
        .trim_end_matches(['—', '–', '-', ':', ','])
        .trim_end();
    if prefix.is_empty() {
        Cow::Borrowed("Run `mend debug` to inspect")
    } else {
        Cow::Owned(prefix.to_owned())
    }
}

fn safe_omarchy_positional(value: &str) -> Cow<'_, str> {
    if value.starts_with('-') {
        Cow::Owned(format!(" {value}"))
    } else {
        Cow::Borrowed(value)
    }
}

fn omarchy_notify_args(summary: &str, body: &str, action: Option<&[String]>) -> Vec<String> {
    let mut args = vec![
        "--urgency".into(),
        "critical".into(),
        "--glyph".into(),
        "\u{f16a1}".into(),
        safe_omarchy_positional(summary).into_owned(),
        safe_omarchy_positional(body).into_owned(),
    ];
    if let Some(argv) = action {
        args.push("--exec".into());
        args.extend_from_slice(argv);
    }
    args
}

fn is_confirmed_omarchy_presend_failure(status: std::process::ExitStatus, stderr: &str) -> bool {
    let Some(code) = status.code() else {
        // Killed by a signal: delivery outcome is unknown.
        return false;
    };
    if matches!(code, 126 | 127) {
        return true;
    }
    let lower = stderr.to_ascii_lowercase();
    [
        "unknown option",
        "unrecognized option",
        "invalid option",
        "illegal option",
        "unknown flag",
        "unexpected argument",
        "usage:",
        "missing value for",
        "unknown urgency",
        "--exec needs",
        "--exec takes",
        "command not found",
        "no such file or directory",
        "syntax error",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn send_with_omarchy(
    sender: &Path,
    wait: Option<&Path>,
    summary: &str,
    body: &str,
    action: Option<&[String]>,
) -> SendOutcome {
    if let Some(wait) = wait {
        let _ = Command::new(wait).status();
    }
    match Command::new(sender)
        .args(omarchy_notify_args(summary, body, action))
        .output()
    {
        Ok(output) if output.status.success() => SendOutcome::Delivered,
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if is_confirmed_omarchy_presend_failure(output.status, &stderr) {
                SendOutcome::FailedBeforeSend
            } else {
                SendOutcome::FailedAfterStart
            }
        }
        Err(_) => SendOutcome::NotStarted,
    }
}

fn send_with_notify_send(
    sender: &Path,
    summary: &str,
    body: &str,
    action: Option<&[String]>,
) -> SendOutcome {
    let Some(argv) = action else {
        let plain_body = actionless_body(body);
        return match Command::new(sender)
            .args([
                "--app-name=mend",
                "--urgency=critical",
                "--",
                summary,
                &plain_body,
            ])
            .output()
        {
            Ok(output) if output.status.success() => SendOutcome::Delivered,
            Ok(_) => SendOutcome::FailedAfterStart,
            Err(_) => SendOutcome::NotStarted,
        };
    };
    let mut command = Command::new(sender);
    command.args([
        "--app-name=mend",
        "--urgency=critical",
        "-A",
        "default=Debug",
        "--wait",
        "--",
        summary,
        body,
    ]);
    match command.output() {
        Ok(output) if output.status.success() => {
            if String::from_utf8_lossy(&output.stdout).trim() == "default" {
                spawn_detached_action(argv);
            }
            SendOutcome::Delivered
        }
        Ok(_) => {
            let fallback_body = actionless_body(body);
            match Command::new(sender)
                .args([
                    "--app-name=mend",
                    "--urgency=critical",
                    "--",
                    summary,
                    &fallback_body,
                ])
                .output()
            {
                Ok(output) if output.status.success() => SendOutcome::Delivered,
                Ok(_) | Err(_) => SendOutcome::FailedAfterStart,
            }
        }
        Err(_) => SendOutcome::NotStarted,
    }
}

/// Escape `$` as `$$` for `systemd-run` command arguments so literal `$` / `${NAME}`
/// tokens survive systemd's environment expansion on all systemd versions (including
/// systemd < 254, which predates `--expand-environment=no`).
fn escape_systemd_run_arg(arg: &str) -> String {
    if arg.contains('$') {
        arg.replace('$', "$$")
    } else {
        arg.to_owned()
    }
}

fn detached_action_argv(argv: &[String], systemd_run: Option<&Path>) -> Vec<String> {
    let Some(systemd_run) = systemd_run else {
        return argv.to_vec();
    };
    let mut wrapped = vec![
        systemd_run.to_string_lossy().into_owned(),
        "--user".into(),
        "--no-block".into(),
        "--collect".into(),
        "--quiet".into(),
    ];
    for key in [
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "PATH",
        "MEND_HOME",
        "MEND_TERMINAL",
        "TERMINAL",
    ] {
        if let Ok(value) = std::env::var(key)
            && !value.is_empty()
            && !value.contains('\0')
        {
            wrapped.push(format!("--setenv={key}={value}"));
        }
    }
    wrapped.push("--".into());
    wrapped.extend(argv.iter().map(|arg| escape_systemd_run_arg(arg)));
    wrapped
}

fn spawn_detached_action(argv: &[String]) {
    if argv.is_empty() {
        return;
    }
    let systemd_run =
        crate::util::which("systemd-run").filter(|_| crate::agent::has_systemd_user_session());
    spawn_detached_action_with(argv, systemd_run.as_deref());
}

fn spawn_detached_action_with(argv: &[String], systemd_run: Option<&Path>) {
    use std::os::unix::process::CommandExt as _;

    if argv.is_empty() {
        return;
    }
    if systemd_run.is_some() {
        let launch = detached_action_argv(argv, systemd_run);
        let handed_off = Command::new(&launch[0])
            .args(&launch[1..])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if handed_off {
            return;
        }
    }
    // Direct fallback (non-systemd sessions or transient-unit handoff failure):
    // detach process group so signals to a foreground daemon don't hit the terminal,
    // and reap the child in a lightweight thread so it never becomes a zombie.
    if let Ok(mut child) = Command::new(&argv[0])
        .args(&argv[1..])
        .process_group(0)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

fn send_with_gdbus(gdbus: &Path, summary: &str, body: &str) -> bool {
    Command::new(gdbus)
        .args(gdbus_notify_args(summary, body))
        .output()
        .is_ok_and(|output| output.status.success())
}

fn gdbus_notify_args(summary: &str, body: &str) -> Vec<String> {
    vec![
        "call".into(),
        "--session".into(),
        "--dest".into(),
        "org.freedesktop.Notifications".into(),
        "--object-path".into(),
        "/org/freedesktop/Notifications".into(),
        "--method".into(),
        "org.freedesktop.Notifications.Notify".into(),
        "--".into(),
        "mend".into(),
        "0".into(),
        r#""""#.into(),
        gvariant_string(summary),
        gvariant_string(body),
        "[]".into(),
        "{'urgency': <byte 2>}".into(),
        "-1".into(),
    ]
}

fn gvariant_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\0' => {}
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Build a terminal-launch command without interpreting any argument in a shell.
pub fn terminal_argv(cmd: &[String]) -> Vec<String> {
    terminal_argv_for_launch(cmd, false)
}

/// Build a terminal-launch command for running an agent, honoring `MEND_TERMINAL`
/// when set and ensuring single-instance terminals block when `wait` is true.
pub fn terminal_argv_for_launch(cmd: &[String], wait: bool) -> Vec<String> {
    let explicit = std::env::var_os("MEND_TERMINAL").filter(|v| !v.is_empty());
    terminal_argv_with_override(cmd, explicit.as_deref(), wait)
}

fn resolve_explicit_terminal(terminal: &std::ffi::OsStr) -> Option<std::path::PathBuf> {
    let raw_path = Path::new(terminal);
    if terminal.to_string_lossy().contains('/') {
        (raw_path.is_absolute() && crate::util::is_executable_file(raw_path))
            .then(|| raw_path.to_path_buf())
    } else {
        terminal.to_str().and_then(crate::util::which)
    }
}

fn terminal_argv_with_override(
    cmd: &[String],
    explicit_terminal: Option<&std::ffi::OsStr>,
    wait: bool,
) -> Vec<String> {
    if let Some(terminal) = explicit_terminal
        && let Some(path) = resolve_explicit_terminal(terminal)
    {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        return build_terminal_argv_for_launch(name, &path, cmd, wait);
    }
    // When `wait` is false, honor `xdg-terminal-exec` first so desktop defaults win.
    // When `wait` is true, `xdg-terminal-exec` cannot pass single-instance blocking
    // flags to terminals like ghostty/gnome-terminal/wezterm, so prefer `$TERMINAL`
    // and known terminals first and fall back to `xdg-terminal-exec` last.
    if !wait && let Some(terminal) = crate::util::which("xdg-terminal-exec") {
        return build_terminal_argv_for_launch("xdg-terminal-exec", &terminal, cmd, wait);
    }
    if let Some(terminal) = std::env::var_os("TERMINAL").filter(|v| !v.is_empty())
        && let Some(path) = resolve_explicit_terminal(&terminal)
    {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        return build_terminal_argv_for_launch(name, &path, cmd, wait);
    }
    for name in TERMINALS {
        if let Some(path) = crate::util::which(name) {
            return build_terminal_argv_for_launch(name, &path, cmd, wait);
        }
    }
    if wait && let Some(terminal) = crate::util::which("xdg-terminal-exec") {
        return build_terminal_argv_for_launch("xdg-terminal-exec", &terminal, cmd, wait);
    }
    cmd.to_vec()
}

#[cfg(test)]
fn build_terminal_argv(name: &str, path: &Path, cmd: &[String]) -> Vec<String> {
    build_terminal_argv_for_launch(name, path, cmd, false)
}

fn build_terminal_argv_for_launch(
    name: &str,
    path: &Path,
    cmd: &[String],
    wait: bool,
) -> Vec<String> {
    let mut argv = vec![path.to_string_lossy().into_owned()];
    match name {
        "xdg-terminal-exec" => {}
        "ghostty" => {
            if wait {
                argv.push("--gtk-single-instance=false".into());
            }
            argv.push("-e".into());
        }
        "wezterm" => {
            argv.push("start".into());
            if wait {
                argv.push("--always-new-process".into());
            }
            argv.push("--".into());
        }
        "gnome-terminal" => {
            if wait {
                argv.push("--wait".into());
            }
            argv.push("--".into());
        }
        "konsole" => {
            if wait {
                argv.push("--separate".into());
            }
            argv.push("-e".into());
        }
        "xfce4-terminal" => {
            if wait {
                argv.push("--disable-server".into());
            }
            argv.push("-x".into());
        }
        _ => argv.push("-e".into()),
    }
    argv.extend_from_slice(cmd);
    argv
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_script(dir: &Path, name: &str, content: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        // Write the script in a child process so the test process never holds a
        // write fd to an executable file across a parallel thread's fork() (ETXTBSY).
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
    }

    #[test]
    fn build_terminal_argv_formats_each_terminal_convention() {
        let cmd = vec!["mend".into(), "debug".into(), "42".into()];

        assert_eq!(
            build_terminal_argv(
                "xdg-terminal-exec",
                Path::new("/usr/bin/xdg-terminal-exec"),
                &cmd
            ),
            vec!["/usr/bin/xdg-terminal-exec", "mend", "debug", "42"]
        );

        for name in [
            "alacritty",
            "foot",
            "kitty",
            "ghostty",
            "konsole",
            "xterm",
            "custom-term",
        ] {
            let bin = format!("/usr/bin/{name}");
            assert_eq!(
                build_terminal_argv(name, Path::new(&bin), &cmd),
                vec![bin.as_str(), "-e", "mend", "debug", "42"],
                "unexpected argv for {name}"
            );
        }

        assert_eq!(
            build_terminal_argv("xfce4-terminal", Path::new("/usr/bin/xfce4-terminal"), &cmd),
            vec!["/usr/bin/xfce4-terminal", "-x", "mend", "debug", "42"]
        );

        assert_eq!(
            build_terminal_argv("wezterm", Path::new("/usr/bin/wezterm"), &cmd),
            vec!["/usr/bin/wezterm", "start", "--", "mend", "debug", "42"]
        );

        assert_eq!(
            build_terminal_argv("gnome-terminal", Path::new("/usr/bin/gnome-terminal"), &cmd),
            vec!["/usr/bin/gnome-terminal", "--", "mend", "debug", "42"]
        );

        assert_eq!(
            build_terminal_argv_for_launch("ghostty", Path::new("/usr/bin/ghostty"), &cmd, true),
            vec![
                "/usr/bin/ghostty",
                "--gtk-single-instance=false",
                "-e",
                "mend",
                "debug",
                "42"
            ]
        );
        assert_eq!(
            build_terminal_argv_for_launch(
                "gnome-terminal",
                Path::new("/usr/bin/gnome-terminal"),
                &cmd,
                true
            ),
            vec![
                "/usr/bin/gnome-terminal",
                "--wait",
                "--",
                "mend",
                "debug",
                "42"
            ]
        );
        assert_eq!(
            build_terminal_argv_for_launch("wezterm", Path::new("/usr/bin/wezterm"), &cmd, true),
            vec![
                "/usr/bin/wezterm",
                "start",
                "--always-new-process",
                "--",
                "mend",
                "debug",
                "42"
            ]
        );
    }

    #[test]
    fn notify_send_retries_without_action_and_wait_on_nonzero_exit() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("calls.log");
        let script = write_script(
            dir.path(),
            "notify-send",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"-A\" ] || [ \"$arg\" = \"--wait\" ]; then\n    exit 1\n  fi\ndone\nexit 0\n",
                log.display()
            ),
        );
        let action = vec!["/bin/true".into()];
        assert_eq!(
            send_with_notify_send(
                &script,
                "Process crashed: app",
                "SIGSEGV — click to debug with your agent",
                Some(&action),
            ),
            SendOutcome::Delivered
        );
        let recorded = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<_> = recorded.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("-A default=Debug --wait --"));
        assert!(lines[0].contains("click to debug"));
        assert_eq!(
            lines[1],
            "--app-name=mend --urgency=critical -- Process crashed: app SIGSEGV"
        );
        assert!(!lines[1].to_ascii_lowercase().contains("click"));
    }

    #[test]
    fn notify_send_without_action_skips_debug_button_and_guards_dash_args() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("calls.log");
        let script = write_script(
            dir.path(),
            "notify-send",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 0\n",
                log.display()
            ),
        );
        assert_eq!(
            send_with_notify_send(&script, "--hint=evil", "-u low", None),
            SendOutcome::Delivered
        );
        let args: Vec<_> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            args,
            vec![
                "--app-name=mend",
                "--urgency=critical",
                "--",
                "--hint=evil",
                "-u low",
            ]
        );
    }

    #[test]
    fn omarchy_notify_guards_leading_dashes_without_altering_normal_text() {
        let normal = omarchy_notify_args("Process crashed: app", "SIGSEGV", None);
        assert_eq!(
            normal,
            vec![
                "--urgency",
                "critical",
                "--glyph",
                "\u{f16a1}",
                "Process crashed: app",
                "SIGSEGV",
            ]
        );

        let action = vec!["mend".into(), "debug".into(), "1".into()];
        let hostile = omarchy_notify_args("--exec", "--urgency=low", Some(&action));
        assert_eq!(
            hostile,
            vec![
                "--urgency",
                "critical",
                "--glyph",
                "\u{f16a1}",
                " --exec",
                " --urgency=low",
                "--exec",
                "mend",
                "debug",
                "1",
            ]
        );

        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("omarchy.log");
        let sender = write_script(
            dir.path(),
            "omarchy-notification-send",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 0\n",
                log.display()
            ),
        );
        assert_eq!(
            send_with_omarchy(&sender, None, "--exec", "-p", None),
            SendOutcome::Delivered
        );
        let recorded: Vec<_> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(recorded[4], " --exec");
        assert_eq!(recorded[5], " -p");
    }

    #[test]
    fn notify_send_spawns_action_when_default_clicked() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("clicked");
        let sender = write_script(
            dir.path(),
            "notify-send",
            "#!/bin/sh\nprintf 'default\\n'\nexit 0\n",
        );
        let action_script = write_script(
            dir.path(),
            "action.sh",
            &format!("#!/bin/sh\nprintf 'ok' > '{}'\n", marker.display()),
        );
        let action = vec![action_script.to_string_lossy().into_owned()];
        assert_eq!(
            send_with_notify_send(&sender, "Process crashed: app", "SIGSEGV", Some(&action),),
            SendOutcome::Delivered
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !marker.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "ok");
    }

    #[test]
    fn notify_send_returns_false_when_both_attempts_fail() {
        let dir = tempfile::tempdir().unwrap();
        let script = write_script(dir.path(), "notify-send", "#!/bin/sh\nexit 1\n");
        let action = vec!["/bin/true".into()];
        assert_eq!(
            send_with_notify_send(&script, "Summary", "Body", Some(&action)),
            SendOutcome::FailedAfterStart
        );
        assert_eq!(
            send_with_notify_send(&script, "Summary", "Body", None),
            SendOutcome::FailedAfterStart
        );
    }

    #[test]
    fn gdbus_fallback_builds_and_invokes_freedesktop_notify() {
        let args = gdbus_notify_args("App \"quoted\" crashed", "Line 1\nLine 2\\end");
        assert_eq!(
            args,
            vec![
                "call",
                "--session",
                "--dest",
                "org.freedesktop.Notifications",
                "--object-path",
                "/org/freedesktop/Notifications",
                "--method",
                "org.freedesktop.Notifications.Notify",
                "--",
                "mend",
                "0",
                r#""""#,
                r#""App \"quoted\" crashed""#,
                r#""Line 1\nLine 2\\end""#,
                "[]",
                "{'urgency': <byte 2>}",
                "-1",
            ]
        );

        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("gdbus.log");
        let script = write_script(
            dir.path(),
            "gdbus",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 0\n",
                log.display()
            ),
        );
        assert!(send_with_gdbus(&script, "Crash", "Details"));
        let recorded: Vec<_> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(recorded, gdbus_notify_args("Crash", "Details"));

        let failing = write_script(dir.path(), "gdbus-fail", "#!/bin/sh\nexit 1\n");
        assert!(!send_with_gdbus(&failing, "Crash", "Details"));
    }

    #[test]
    fn send_blocking_falls_through_only_on_launch_failure_and_strips_click_for_gdbus() {
        let dir = tempfile::tempdir().unwrap();
        let notify_log = dir.path().join("notify.log");
        let gdbus_log = dir.path().join("gdbus.log");
        let omarchy_ok = write_script(dir.path(), "omarchy-ok", "#!/bin/sh\nexit 0\n");
        let omarchy_fail = write_script(dir.path(), "omarchy-fail", "#!/bin/sh\nexit 1\n");
        let missing_bin = dir.path().join("does-not-exist");
        let notify_ok = write_script(
            dir.path(),
            "notify-send",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n",
                notify_log.display()
            ),
        );
        let gdbus_ok = write_script(
            dir.path(),
            "gdbus",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 0\n",
                gdbus_log.display()
            ),
        );
        let action = vec!["/bin/true".into()];

        // 1. Successful omarchy stops immediately without falling through.
        assert!(send_blocking_with(
            Some(&omarchy_ok),
            None,
            Some(&notify_ok),
            Some(&gdbus_ok),
            "Process crashed: app",
            "SIGSEGV — click to debug with your agent",
            Some(&action),
        ));
        assert!(!notify_log.exists());
        assert!(!gdbus_log.exists());

        // 2. Omarchy started and exited non-zero (may already have shown a popup): do NOT retry.
        assert!(!send_blocking_with(
            Some(&omarchy_fail),
            None,
            Some(&notify_ok),
            Some(&gdbus_ok),
            "Process crashed: app",
            "SIGSEGV — click to debug with your agent",
            Some(&action),
        ));
        assert!(!notify_log.exists());
        assert!(!gdbus_log.exists());

        // 3. Omarchy failed to start: falls through to notify-send and keeps click instructions.
        assert!(send_blocking_with(
            Some(&missing_bin),
            None,
            Some(&notify_ok),
            Some(&gdbus_ok),
            "Process crashed: app",
            "SIGSEGV — click to debug with your agent",
            Some(&action),
        ));
        let notify_recorded = std::fs::read_to_string(&notify_log).unwrap();
        assert!(notify_recorded.contains("click to debug with your agent"));
        assert!(!gdbus_log.exists());

        // 4. Both omarchy and notify-send fail to start: falls through to gdbus without click text.
        assert!(send_blocking_with(
            Some(&missing_bin),
            None,
            Some(&missing_bin),
            Some(&gdbus_ok),
            "Regression: app crashed again",
            "Previously marked resolved — click to debug",
            Some(&action),
        ));
        let gdbus_recorded = std::fs::read_to_string(&gdbus_log).unwrap();
        assert!(gdbus_recorded.contains("\"Previously marked resolved\""));
        assert!(!gdbus_recorded.to_ascii_lowercase().contains("click"));
    }

    #[test]
    fn omarchy_presend_failures_fall_through_while_unknown_poststart_failures_do_not_retry() {
        let dir = tempfile::tempdir().unwrap();
        let notify_log = dir.path().join("notify.log");
        let notify_ok = write_script(
            dir.path(),
            "notify-send",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n",
                notify_log.display()
            ),
        );
        let omarchy_incompatible = write_script(
            dir.path(),
            "omarchy-incompatible",
            "#!/bin/sh\necho 'Unknown option: --glyph' >&2\nexit 1\n",
        );
        let omarchy_missing_dep = write_script(
            dir.path(),
            "omarchy-missing-dep",
            "#!/bin/sh\necho 'jq: command not found' >&2\nexit 127\n",
        );
        let omarchy_timeout = write_script(
            dir.path(),
            "omarchy-timeout",
            "#!/bin/sh\necho 'Call failed: Connection timed out' >&2\nexit 1\n",
        );
        let omarchy_signaled =
            write_script(dir.path(), "omarchy-signaled", "#!/bin/sh\nkill -TERM $$\n");
        let action = vec!["/bin/true".into()];

        // 1. Incompatible Omarchy CLI flags -> confirmed pre-send failure -> falls through.
        assert_eq!(
            send_with_omarchy(
                &omarchy_incompatible,
                None,
                "Summary",
                "Body",
                Some(&action)
            ),
            SendOutcome::FailedBeforeSend
        );
        assert!(send_blocking_with(
            Some(&omarchy_incompatible),
            None,
            Some(&notify_ok),
            None,
            "Process crashed: app",
            "SIGSEGV — click to debug with your agent",
            Some(&action),
        ));
        assert_eq!(
            std::fs::read_to_string(&notify_log)
                .unwrap()
                .lines()
                .count(),
            1
        );

        // 2. Incomplete Omarchy install (missing helper, exit 127) -> falls through.
        assert_eq!(
            send_with_omarchy(&omarchy_missing_dep, None, "Summary", "Body", Some(&action)),
            SendOutcome::FailedBeforeSend
        );
        assert!(send_blocking_with(
            Some(&omarchy_missing_dep),
            None,
            Some(&notify_ok),
            None,
            "Process crashed: app",
            "SIGSEGV — click to debug with your agent",
            Some(&action),
        ));
        assert_eq!(
            std::fs::read_to_string(&notify_log)
                .unwrap()
                .lines()
                .count(),
            2
        );

        // 3. Unknown failure after start (e.g. D-Bus timeout or signal) -> do NOT retry.
        assert_eq!(
            send_with_omarchy(&omarchy_timeout, None, "Summary", "Body", Some(&action)),
            SendOutcome::FailedAfterStart
        );
        assert_eq!(
            send_with_omarchy(&omarchy_signaled, None, "Summary", "Body", Some(&action)),
            SendOutcome::FailedAfterStart
        );
        assert!(!send_blocking_with(
            Some(&omarchy_timeout),
            None,
            Some(&notify_ok),
            None,
            "Process crashed: app",
            "SIGSEGV — click to debug with your agent",
            Some(&action),
        ));
        assert!(!send_blocking_with(
            Some(&omarchy_signaled),
            None,
            Some(&notify_ok),
            None,
            "Process crashed: app",
            "SIGSEGV — click to debug with your agent",
            Some(&action),
        ));
        assert_eq!(
            std::fs::read_to_string(&notify_log)
                .unwrap()
                .lines()
                .count(),
            2
        );
    }

    #[test]
    fn actionless_body_removes_click_instructions_across_wordings() {
        assert_eq!(
            actionless_body("SIGSEGV — click to debug with your agent"),
            "SIGSEGV"
        );
        assert_eq!(
            actionless_body("Renderer/GPU crash — click to debug"),
            "Renderer/GPU crash"
        );
        assert_eq!(
            actionless_body("Previously marked resolved — click to debug"),
            "Previously marked resolved"
        );
        assert_eq!(
            actionless_body("Driver/device incident — click to inspect"),
            "Driver/device incident"
        );
        assert_eq!(
            actionless_body("Crash #42. Click to debug with your agent."),
            "Crash #42."
        );
        assert_eq!(
            actionless_body("Click to debug"),
            "Run `mend debug` to inspect"
        );
        assert_eq!(
            actionless_body("Memory pressure, not a bug in the app"),
            "Memory pressure, not a bug in the app"
        );
    }

    #[test]
    fn notifications_are_suppressed_in_unit_tests_and_by_truthy_env_values() {
        assert!(is_suppressed());
        assert!(!send_blocking(
            "local update broke a patch",
            "Run: mend rebase local/lifecycle",
            None,
        ));
        for truthy in ["1", "true", "TRUE", "yes", "on", " 1 "] {
            assert!(is_truthy_env_value(truthy), "{truthy:?} should be truthy");
        }
        for falsy in ["", "   ", "0", "false", "FALSE", "no", "off", " Off "] {
            assert!(!is_truthy_env_value(falsy), "{falsy:?} should be falsy");
        }
    }

    #[test]
    fn detached_action_argv_wraps_with_systemd_run_when_available() {
        let cmd = vec![
            "/opt/${TERM}/alacritty".into(),
            "-e".into(),
            "mend".into(),
            "debug".into(),
            "42".into(),
        ];
        assert_eq!(detached_action_argv(&cmd, None), cmd);
        let wrapped = detached_action_argv(&cmd, Some(Path::new("/usr/bin/systemd-run")));
        assert_eq!(
            &wrapped[..5],
            &[
                "/usr/bin/systemd-run",
                "--user",
                "--no-block",
                "--collect",
                "--quiet",
            ]
        );
        assert!(
            !wrapped
                .iter()
                .any(|a| a.starts_with("--expand-environment"))
        );
        let sep = wrapped.iter().position(|a| a == "--").unwrap();
        assert_eq!(
            &wrapped[sep + 1..],
            &["/opt/$${TERM}/alacritty", "-e", "mend", "debug", "42"]
        );
    }

    #[test]
    fn spawn_detached_action_falls_back_on_missing_or_failing_systemd_run() {
        let dir = tempfile::tempdir().unwrap();

        // Missing systemd-run binary falls back to direct spawn.
        let marker_missing = dir.path().join("ran-missing");
        let cmd_missing = vec![
            "/bin/sh".into(),
            "-c".into(),
            "printf ok > \"$1\"".into(),
            "sh".into(),
            marker_missing.to_string_lossy().into_owned(),
        ];
        let bogus_systemd_run = dir.path().join("nonexistent-systemd-run");
        spawn_detached_action_with(&cmd_missing, Some(&bogus_systemd_run));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !marker_missing.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(std::fs::read_to_string(&marker_missing).unwrap(), "ok");

        // Runtime-failing systemd-run (exit 1) also falls back to direct spawn.
        let failing_systemd_run =
            write_script(dir.path(), "fake-systemd-run", "#!/bin/sh\nexit 1\n");
        let marker_failed = dir.path().join("ran-failed");
        let cmd_failed = vec![
            "/bin/sh".into(),
            "-c".into(),
            "printf fallback > \"$1\"".into(),
            "sh".into(),
            marker_failed.to_string_lossy().into_owned(),
        ];
        spawn_detached_action_with(&cmd_failed, Some(&failing_systemd_run));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !marker_failed.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(std::fs::read_to_string(&marker_failed).unwrap(), "fallback");
    }

    #[test]
    fn explicit_terminal_validation_and_xfce4_wait_flag() {
        let dir = tempfile::tempdir().unwrap();
        let non_exec = dir.path().join("plain-file");
        std::fs::write(&non_exec, "not executable").unwrap();
        let valid_exec = write_script(dir.path(), "my-term", "#!/bin/sh\nexit 0\n");

        assert!(resolve_explicit_terminal(std::ffi::OsStr::new("relative/term")).is_none());
        assert!(resolve_explicit_terminal(non_exec.as_os_str()).is_none());
        assert_eq!(
            resolve_explicit_terminal(valid_exec.as_os_str()),
            Some(valid_exec)
        );

        let cmd = vec!["mend".into(), "debug".into(), "42".into()];
        assert_eq!(
            build_terminal_argv_for_launch("konsole", Path::new("/usr/bin/konsole"), &cmd, false),
            vec!["/usr/bin/konsole", "-e", "mend", "debug", "42"]
        );
        assert_eq!(
            build_terminal_argv_for_launch("konsole", Path::new("/usr/bin/konsole"), &cmd, true),
            vec![
                "/usr/bin/konsole",
                "--separate",
                "-e",
                "mend",
                "debug",
                "42",
            ]
        );
        assert_eq!(
            build_terminal_argv_for_launch(
                "xfce4-terminal",
                Path::new("/usr/bin/xfce4-terminal"),
                &cmd,
                true
            ),
            vec![
                "/usr/bin/xfce4-terminal",
                "--disable-server",
                "-x",
                "mend",
                "debug",
                "42",
            ]
        );
    }
}
