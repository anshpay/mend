use super::{Report, Status, Thread};
use crate::{db::Crash, signature::Frame};
use anyhow::{Context, Result, anyhow};
use std::{
    io::Read,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const MAX_OUTPUT: usize = 512 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(45);

pub(super) fn symbolize(crash: &Crash, consent: bool) -> Report {
    if !consent {
        return Report {
            status: Some(Status::Omitted),
            notes: vec!["Core-derived data was omitted because consent was not given.".into()],
            ..Report::default()
        };
    }
    match run(crash) {
        Ok(report) => report,
        Err(error) => Report {
            reason: crash.signal.clone(),
            notes: vec![format!("Could not symbolize core: {error:#}")],
            ..Report::default()
        },
    }
}

fn run(crash: &Crash) -> Result<Report> {
    let selector = selector(crash)?;
    let private_dir = tempfile::Builder::new()
        .prefix("mend-core-")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in("/var/tmp")
        .or_else(|_| {
            tempfile::Builder::new()
                .prefix("mend-core-")
                .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .tempdir()
        })
        .context("create private temporary core directory")?;
    let core_path = private_dir.path().join("core");
    let dump = run_bounded(
        Command::new("coredumpctl")
            .arg("dump")
            .args(&selector)
            .arg(format!("--output={}", core_path.display())),
        COMMAND_TIMEOUT,
    )
    .context("run coredumpctl dump")?;
    if !dump.status.success() {
        return Err(anyhow!("coredumpctl dump failed: {}", dump.stdout));
    }
    std::fs::set_permissions(
        &core_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .context("restrict extracted core permissions")?;

    let executable = crash
        .exe
        .as_deref()
        .context("crash has no executable path")?;
    let mut gdb = Command::new("gdb");
    gdb.args([
        "--batch",
        "-nx",
        "-q",
        executable,
        core_path
            .to_str()
            .context("temporary core path is not UTF-8")?,
    ])
    .args(["-ex", "set debuginfod enabled on"])
    .args(["-ex", "thread apply all bt full"])
    .args(["-ex", "info sharedlibrary"])
    .args(["-ex", "info proc mappings"])
    .args(["-ex", "info files"])
    .env(
        "DEBUGINFOD_URLS",
        std::env::var("DEBUGINFOD_URLS")
            .unwrap_or_else(|_| "https://debuginfod.archlinux.org".into()),
    );
    let output = match run_bounded(&mut gdb, COMMAND_TIMEOUT) {
        Err(err)
            if err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            return Ok(info_fallback(
                crash,
                &selector,
                "gdb is not installed; showing coredumpctl info instead.",
            ));
        }
        result => result.context("run gdb")?,
    };
    if !output.status.success() && output.stdout.trim().is_empty() {
        return Err(anyhow!("gdb failed: {}", output.stdout));
    }
    Ok(parse_gdb(&output.stdout, crash.signal.as_deref()))
}

/// coredumpctl match arguments that select exactly this crash's dump.
pub(crate) fn selector(crash: &Crash) -> Result<Vec<String>> {
    if let Some(path) = crash.bundle_path.as_deref() {
        return Ok(vec![format!("COREDUMP_FILENAME={path}")]);
    }
    let details: serde_json::Value = crash
        .details
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    if let Some(timestamp) = details.get("COREDUMP_TIMESTAMP").and_then(|v| {
        v.as_str()
            .map(str::to_owned)
            .or_else(|| v.as_u64().map(|n| n.to_string()))
    }) {
        let pid = details
            .get("COREDUMP_PID")
            .and_then(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
            })
            .or_else(|| crash.pid.map(|n| n.to_string()))
            .context("crash has no PID")?;
        return Ok(vec![
            format!("COREDUMP_PID={pid}"),
            format!("COREDUMP_TIMESTAMP={timestamp}"),
        ]);
    }
    Err(anyhow!(
        "no unique COREDUMP_FILENAME or COREDUMP_TIMESTAMP was recorded; refusing an ambiguous PID lookup"
    ))
}

fn info_fallback(crash: &Crash, selector: &[String], reason: &str) -> Report {
    let mut cmd = Command::new("coredumpctl");
    cmd.arg("info").args(selector);
    match run_bounded(&mut cmd, Duration::from_secs(10)) {
        Ok(out) => Report {
            reason: crash.signal.clone(),
            status: Some(Status::None),
            raw: Some(out.stdout),
            notes: vec![reason.into()],
            ..Report::default()
        },
        Err(err) => Report {
            reason: crash.signal.clone(),
            notes: vec![reason.into(), format!("coredumpctl info failed: {err}")],
            ..Report::default()
        },
    }
}

fn parse_gdb(text: &str, reason: Option<&str>) -> Report {
    let mut threads = Vec::new();
    let mut current: Option<Thread> = None;
    let mut saw_thread_header = false;
    let current_thread_id = text.lines().find_map(parse_current_thread);
    let mappings: Vec<_> = text.lines().filter_map(parse_mapping).collect();
    let mut shared = mappings
        .iter()
        .map(|(_, _, module)| module.clone())
        .collect::<Vec<_>>();
    shared.sort();
    shared.dedup();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("Thread ") || trimmed.starts_with("[Switching to Thread ") {
            saw_thread_header = true;
            if let Some(thread) = current.take() {
                threads.push(thread);
            }
            let id = trimmed
                .trim_start_matches("* ")
                .strip_prefix("Thread ")
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse().ok());
            let crashing = line.starts_with('*')
                || current_thread_id.is_some_and(|current| id == Some(current))
                || current_thread_id.is_none() && id == Some(1);
            current = Some(Thread {
                id,
                name: trimmed
                    .split_once("(LWP ")
                    .and_then(|(_, s)| s.split(')').next())
                    .map(|s| format!("LWP {s}")),
                crashing,
                frames: Vec::new(),
            });
        }
        if let Some(mut frame) = parse_frame(trimmed) {
            if let Some(address) = frame.address
                && let Some((base, module)) = mappings
                    .iter()
                    .find(|(start, end, _)| *start <= address && address < *end)
                    .map(|(start, _, name)| (*start, name.clone()))
            {
                frame.module_offset = Some(address.saturating_sub(base));
                if frame.module.is_none() {
                    frame.module = Some(module.rsplit('/').next().unwrap_or(&module).to_owned());
                }
            }
            if current.is_none() {
                current = Some(Thread {
                    crashing: threads.is_empty(),
                    ..Thread::default()
                });
            }
            if let Some(thread) = current.as_mut() {
                thread.frames.push(frame);
            }
        }
    }
    if let Some(thread) = current {
        threads.push(thread);
    }
    if saw_thread_header {
        threads.retain(|thread| thread.id.is_some() || thread.name.is_some());
    }
    // gdb reports the selected/current thread as thread 1 for a core; retain a
    // fallback when its output omitted the selection marker.
    if !threads.iter().any(|t| t.crashing)
        && let Some(thread) = threads.first_mut()
    {
        thread.crashing = true;
    }
    let frames = threads.iter().flat_map(|t| &t.frames).collect::<Vec<_>>();
    let status = if frames.is_empty() {
        Status::None
    } else if frames.iter().all(|f| f.function.is_some()) {
        Status::Full
    } else {
        Status::Partial
    };
    Report { reason: reason.map(str::to_owned), status: Some(status), threads, modules: shared, notes: vec!["Native stack trace collected with gdb; missing symbols are shown as ?? and raw addresses are retained.".into()], ..Report::default() }
}

fn parse_current_thread(line: &str) -> Option<u64> {
    let rest = line.trim().strip_prefix("[Current thread is ")?;
    rest.split_whitespace().next()?.parse().ok()
}

fn parse_frame(line: &str) -> Option<Frame> {
    let rest = line.strip_prefix('#')?.trim();
    let (_, rest) = rest.split_once(char::is_whitespace)?;
    let rest = rest.trim_start();
    // `0xADDR in ` is absent when the pc is at the start of a source line.
    let (addr, rest) = match rest.strip_prefix("0x").and_then(|s| s.split_once(" in ")) {
        Some((hex, tail)) if hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
            (u64::from_str_radix(hex, 16).ok(), tail.trim_start())
        }
        _ => (None, rest),
    };
    // The trailer is ` at FILE:LINE` or ` from LIBRARY`; the last one wins
    // because argument values may contain either word.
    let at = rest.rfind(" at ");
    let from = rest.rfind(" from ");
    let (head, source, module) = match (at, from) {
        (Some(a), f) if f.is_none_or(|f| a > f) => (&rest[..a], Some(rest[a + 4..].trim()), None),
        (_, Some(f)) => (&rest[..f], None, Some(rest[f + 6..].trim())),
        _ => (rest, None, None),
    };
    let head = head.trim_end();
    // The name is everything before the final balanced `(...)` argument list.
    let function = head.strip_suffix(')').and_then(|body| {
        let mut depth = 1usize;
        let start = body.char_indices().rev().find_map(|(i, c)| {
            match c {
                ')' => depth += 1,
                '(' => depth -= 1,
                _ => {}
            }
            (depth == 0).then_some(i)
        })?;
        Some(body[..start].trim().to_owned())
    });
    let function = function.filter(|f| !f.is_empty() && f != "??");
    let module = module.map(|path| {
        let path = path.trim_end_matches(']');
        path.rsplit('/').next().unwrap_or(path).to_owned()
    });
    let (source_file, line_no) = match source {
        Some(src) => match src.rsplit_once(':') {
            Some((file, n)) if n.bytes().all(|b| b.is_ascii_digit()) && !n.is_empty() => {
                (Some(file.to_owned()), n.parse().ok())
            }
            _ => (Some(src.to_owned()), None),
        },
        None => (None, None),
    };
    Some(Frame {
        module,
        function,
        module_offset: None,
        address: addr,
        source_file,
        line: line_no,
        ..Frame::default()
    })
}

fn parse_mapping(line: &str) -> Option<(u64, u64, String)> {
    let mut fields = line.split_whitespace();
    let start = fields
        .next()?
        .strip_prefix("0x")
        .and_then(|s| u64::from_str_radix(s, 16).ok())?;
    let end = fields
        .next()?
        .strip_prefix("0x")
        .and_then(|s| u64::from_str_radix(s, 16).ok())?;
    let module = fields.last()?.to_owned();
    module.starts_with('/').then_some((start, end, module))
}

fn run_bounded(command: &mut Command, timeout: Duration) -> Result<BoundedOutput> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn command")?;
    let stdout = child.stdout.take().context("capture stdout")?;
    let stderr = child.stderr.take().context("capture stderr")?;
    let out_reader = thread::spawn(move || read_limited(stdout));
    let err_reader = thread::spawn(move || read_limited(stderr));
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().context("wait for command")? {
            break status;
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(anyhow!(
                "command timed out after {} seconds",
                timeout.as_secs()
            ));
        }
        thread::sleep(Duration::from_millis(50));
    };
    let stdout = out_reader
        .join()
        .map_err(|_| anyhow!("stdout reader panicked"))??;
    let stderr = err_reader
        .join()
        .map_err(|_| anyhow!("stderr reader panicked"))??;
    Ok(BoundedOutput {
        status,
        stdout: if stderr.is_empty() {
            stdout
        } else {
            format!("{stdout}\n{stderr}")
        },
    })
}

fn read_limited(mut reader: impl Read) -> Result<String> {
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let remaining = MAX_OUTPUT.saturating_sub(bytes.len());
        bytes.extend_from_slice(&buf[..n.min(remaining)]);
    }
    let mut out = String::from_utf8_lossy(&bytes).into_owned();
    if bytes.len() >= MAX_OUTPUT {
        out.push_str("\n[output truncated]");
    }
    Ok(out)
}
struct BoundedOutput {
    status: std::process::ExitStatus,
    stdout: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gdb_frame_shapes() {
        let f = parse_frame("#0  foo (x=1) at t.c:3").unwrap();
        assert_eq!(f.function.as_deref(), Some("foo"));
        assert_eq!(
            (f.address, f.source_file.as_deref(), f.line),
            (None, Some("t.c"), Some(3))
        );

        let f = parse_frame("#1  0x00ab in (anonymous namespace)::f (a=0x1) at x.cc:9").unwrap();
        assert_eq!(f.function.as_deref(), Some("(anonymous namespace)::f"));
        assert_eq!(f.address, Some(0xab));

        let f = parse_frame(
            "#2  0x10 in std::vector<int, std::allocator<int> >::push_back (this=0x1, v=@0x2: 3) at v.h:12",
        )
        .unwrap();
        assert_eq!(
            f.function.as_deref(),
            Some("std::vector<int, std::allocator<int> >::push_back")
        );

        let f =
            parse_frame("#3  0x20 in Foo::operator() (this=0x1) from /usr/lib/libx.so").unwrap();
        assert_eq!(f.function.as_deref(), Some("Foo::operator()"));
        assert_eq!(f.module.as_deref(), Some("libx.so"));

        assert_eq!(parse_frame("#4  0x30 in ?? ()").unwrap().function, None);
    }
    #[test]
    fn parses_gdb_all_thread_backtrace_and_addresses() {
        let report = parse_gdb(
            "[Current thread is 1 (Thread 0x123 (LWP 99))]\nThread 1 (Thread 0x123 (LWP 99)):\n#0  0x00001234 in gtk_widget_snapshot () at /src/gtk.c:91\n#1  0x00002345 in ?? () from /usr/lib/libgtk.so\nThread 10 (Thread 0x456 (LWP 100)):\n#0  0x00001fff in worker ()\nStart Addr End Addr Size Offset objfile\n0x1000 0x3000 0x2000 0 /usr/lib/libgtk.so\n",
            Some("SIGSEGV"),
        );
        assert!(report.threads[0].crashing);
        assert!(!report.threads[1].crashing);
        assert_eq!(
            report.threads[0].frames[0].function.as_deref(),
            Some("gtk_widget_snapshot")
        );
        assert_eq!(report.threads[0].frames[0].address, Some(0x1234));
        assert_eq!(report.threads[0].frames[0].module_offset, Some(0x234));
        assert_eq!(report.status, Some(Status::Partial));
    }

    #[test]
    fn selectors_require_a_unique_dump_identity() {
        let crash = Crash {
            pid: Some(7),
            bundle_path: None,
            details: None,
            ..Crash::default()
        };
        assert!(selector(&crash).is_err());
        let crash = Crash {
            details: Some(r#"{"COREDUMP_TIMESTAMP":12345}"#.into()),
            ..crash
        };
        assert_eq!(
            selector(&crash).unwrap(),
            ["COREDUMP_PID=7", "COREDUMP_TIMESTAMP=12345"]
        );
        let crash = Crash {
            bundle_path: Some("/var/lib/systemd/coredump/core.x".into()),
            ..crash
        };
        assert_eq!(
            selector(&crash).unwrap(),
            ["COREDUMP_FILENAME=/var/lib/systemd/coredump/core.x"]
        );
    }
}
