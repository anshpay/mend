//! Desktop notifications and safe terminal command construction.

use std::process::Command;

/// Send a critical notification on a background thread; actions are always
/// passed as argv elements. `on_done` receives whether delivery succeeded, so
/// callers can record state only for notifications that were actually shown.
pub fn send(
    summary: &str,
    body: &str,
    action: Option<&[String]>,
    on_done: impl FnOnce(bool) + Send + 'static,
) {
    let summary = summary.to_owned();
    let body = body.to_owned();
    let action = action.map(<[String]>::to_vec);
    std::thread::spawn(move || on_done(send_blocking(&summary, &body, action.as_deref())));
}

/// Send a notification and wait for the notifier; for short-lived CLI
/// processes that would otherwise exit before a background send finishes.
/// With plain `notify-send` this waits until the notification is closed.
pub fn send_blocking(summary: &str, body: &str, action: Option<&[String]>) -> bool {
    let Some(sender) = crate::util::which("omarchy-notification-send")
        .or_else(|| crate::util::which("notify-send"))
    else {
        return false;
    };
    let action = action.filter(|v| !v.is_empty());
    let mut command = Command::new(&sender);
    if sender
        .file_name()
        .is_some_and(|n| n == "omarchy-notification-send")
    {
        if let Some(wait) = crate::util::which("omarchy-notification-wait") {
            let _ = Command::new(wait).status();
        }
        command.args(["--urgency", "critical", "--glyph", "\u{f16a1}"]);
        command.arg(summary).arg(body);
        if let Some(argv) = action {
            command.arg("--exec").args(argv);
        }
        return command.status().is_ok_and(|s| s.success());
    }
    command.args([
        "--app-name=mend",
        "--urgency=critical",
        "-A",
        "default=Debug",
        "--wait",
        summary,
        body,
    ]);
    match command.output() {
        Ok(output) if output.status.success() => {
            if let Some(argv) = action
                && String::from_utf8_lossy(&output.stdout).trim() == "default"
            {
                let _ = Command::new(&argv[0]).args(&argv[1..]).spawn();
            }
            true
        }
        _ => false,
    }
}

/// Build a terminal-launch command without interpreting any argument in a shell.
pub fn terminal_argv(cmd: &[String]) -> Vec<String> {
    if let Some(terminal) = crate::util::which("xdg-terminal-exec") {
        return std::iter::once(terminal.to_string_lossy().into_owned())
            .chain(cmd.iter().cloned())
            .collect();
    }
    if let Some(terminal) = std::env::var_os("TERMINAL").filter(|v| !v.is_empty()) {
        let mut argv = vec![terminal.to_string_lossy().into_owned(), "-e".into()];
        argv.extend_from_slice(cmd);
        return argv;
    }
    for name in ["alacritty", "foot", "kitty", "ghostty"] {
        if let Some(path) = crate::util::which(name) {
            let mut argv = vec![path.to_string_lossy().into_owned(), "-e".into()];
            argv.extend_from_slice(cmd);
            return argv;
        }
    }
    cmd.to_vec()
}
