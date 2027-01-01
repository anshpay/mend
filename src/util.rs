//! Small helpers shared across modules.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

pub fn exit_reason(status: &std::process::ExitStatus) -> (Option<String>, Option<i64>) {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = status.code() {
        (None, Some(code.into()))
    } else {
        (status.signal().map(signal_name), None)
    }
}

pub fn safe_filename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// RFC 3339-ish local-agnostic UTC timestamp for display, without a date crate.
pub fn format_unix(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

pub fn sha256_bytes(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Owning package and installed version of a file, across supported backends.
/// Returns `None` when the file is unowned or no backend is available.
pub fn owning_package(path: &Path) -> Option<(String, String)> {
    crate::pkg::owning_package(path)
}

/// Installed version of a package, across supported backends.
pub fn package_version(pkg: &str) -> Option<String> {
    crate::pkg::package_version(pkg)
}

/// Installed versions for multiple packages in a batch query across supported backends.
pub fn package_versions_batch(pkgs: &[&str]) -> std::collections::HashMap<String, String> {
    crate::pkg::package_versions_batch(pkgs)
}

/// List files owned by a package across supported backends.
pub fn list_package_files(pkg: &str) -> Result<Vec<PathBuf>> {
    crate::pkg::list_package_files(pkg)
}

pub fn is_executable_file(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
        return false;
    }
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: c_path is a valid NUL-terminated path string.
    unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
}

pub fn which(bin: &str) -> Option<std::path::PathBuf> {
    if bin.is_empty() {
        return None;
    }
    if bin.contains('/') {
        let candidate = PathBuf::from(bin);
        return is_executable_file(&candidate).then_some(candidate);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(bin))
        .find(|p| is_executable_file(p))
}

/// Conventional name of a signal number, e.g. `SIGSEGV`.
pub fn signal_name(signal: i32) -> String {
    match signal {
        libc::SIGHUP => "SIGHUP",
        libc::SIGINT => "SIGINT",
        libc::SIGQUIT => "SIGQUIT",
        libc::SIGILL => "SIGILL",
        libc::SIGTRAP => "SIGTRAP",
        libc::SIGABRT => "SIGABRT",
        libc::SIGBUS => "SIGBUS",
        libc::SIGFPE => "SIGFPE",
        libc::SIGKILL => "SIGKILL",
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGPIPE => "SIGPIPE",
        libc::SIGALRM => "SIGALRM",
        libc::SIGTERM => "SIGTERM",
        libc::SIGXCPU => "SIGXCPU",
        libc::SIGXFSZ => "SIGXFSZ",
        libc::SIGSYS => "SIGSYS",
        _ => return format!("SIG{signal}"),
    }
    .to_owned()
}

pub fn current_uid() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

/// Send a desktop notification. Never goes through a shell: every field is a
/// discrete argv word. `action` is an argv to run when the notification is
/// clicked; best-effort (the click is honoured where the server supports it).
/// When no action is provided, waits briefly for delivery so short-lived CLI
/// commands do not exit before the notification is sent.
pub fn notify(summary: &str, body: &str, action: Option<&[String]>) {
    if crate::daemon::notify::is_suppressed() {
        return;
    }
    if action.is_none_or(<[String]>::is_empty) {
        let summary = summary.to_owned();
        let body = body.to_owned();
        let _ = run_bounded_wait(Duration::from_secs(3), move || {
            crate::daemon::notify::send_blocking(&summary, &body, None)
        });
    } else {
        crate::daemon::notify::send(summary, body, action, |_| {});
    }
}

fn run_bounded_wait<T: Send + 'static>(
    timeout: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(work());
    });
    rx.recv_timeout(timeout).ok()
}

/// Wrap untrusted crash data in a fence that cannot be closed by its contents.
pub fn fenced(content: &str, language: &str) -> String {
    let (longest_run, _) = content
        .chars()
        .fold((0usize, 0usize), |(longest, current), ch| {
            let current = if ch == '`' { current + 1 } else { 0 };
            (longest.max(current), current)
        });
    let fence = "`".repeat(longest_run.max(2) + 1);
    format!("{fence}{language}\n{content}\n{fence}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_versions_batch_empty_input_returns_empty() {
        assert!(package_versions_batch(&[]).is_empty());
        assert!(package_versions_batch(&[""]).is_empty());
    }

    #[test]
    fn run_bounded_wait_returns_fast_work_and_times_out_slow_work() {
        let fast = run_bounded_wait(Duration::from_secs(1), || 42);
        assert_eq!(fast, Some(42));

        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let slow = run_bounded_wait(Duration::from_millis(30), move || {
            let _ = release_rx.recv();
            99
        });
        assert_eq!(slow, None);
        let _ = release_tx.send(());
    }
}
