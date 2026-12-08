use super::{Report, Status, Thread};
use crate::{db::Crash, signature::Frame};
use anyhow::{Context, Result, anyhow};
use std::{
    io::Read,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const MAX_OUTPUT: usize = 2 * 1024 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(45);
const DEFAULT_DEBUGINFOD_URL: &str = "https://debuginfod.archlinux.org";
const GDB_COMMANDS: &[&str] = &[
    "set width 0",
    "set debuginfod enabled on",
    "bt full",
    "thread apply all bt 5",
    "info proc mappings",
    "info sharedlibrary",
];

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
        return Err(anyhow!(
            "coredumpctl dump failed: {}",
            dump.combined_error()
        ));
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
    let core_str = core_path
        .to_str()
        .context("temporary core path is not UTF-8")?;
    let mut gdb = Command::new("gdb");
    gdb.args(gdb_args(executable, core_str))
        .env("DEBUGINFOD_URLS", resolve_debuginfod_urls());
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
    interpret_gdb_output(&output, crash.signal.as_deref())
}

fn gdb_args<'a>(executable: &'a str, core_path: &'a str) -> Vec<&'a str> {
    let mut args = vec!["--batch", "-nx", "-q", executable, core_path];
    for cmd in GDB_COMMANDS {
        args.push("-ex");
        args.push(cmd);
    }
    args
}

fn interpret_gdb_output(output: &BoundedOutput, signal: Option<&str>) -> Result<Report> {
    if !output.status.success() && output.stdout.trim().is_empty() {
        return Err(anyhow!("gdb failed: {}", output.combined_error()));
    }
    Ok(parse_gdb(&output.stdout, signal))
}

fn resolve_debuginfod_urls() -> String {
    resolve_debuginfod_urls_from(
        std::env::var("DEBUGINFOD_URLS").ok(),
        Path::new("/etc/debuginfod"),
    )
}

fn resolve_debuginfod_urls_from(env_val: Option<String>, urls_dir: &Path) -> String {
    if let Some(val) = env_val {
        return val.trim().to_owned();
    }
    if let Ok(entries) = std::fs::read_dir(urls_dir) {
        let mut paths: Vec<_> = entries
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "urls") && path.is_file())
            .collect();
        paths.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        let mut urls = Vec::new();
        for path in paths {
            let Ok(content) = std::fs::read_to_string(&path) else {
                continue;
            };
            for line in content.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                for token in line.split_whitespace() {
                    if token.starts_with('#') {
                        break;
                    }
                    urls.push(token.to_owned());
                }
            }
        }
        if !urls.is_empty() {
            return urls.join(" ");
        }
    }
    DEFAULT_DEBUGINFOD_URL.to_owned()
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
            raw: Some(
                match (out.stdout.trim().is_empty(), out.stderr.trim().is_empty()) {
                    (false, true) => out.stdout,
                    (true, false) => out.stderr,
                    (true, true) => String::new(),
                    (false, false) => format!("{}\n{}", out.stdout, out.stderr),
                },
            ),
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
    let mut threads: Vec<Thread> = Vec::new();
    let mut pre_header_frames: Vec<Frame> = Vec::new();
    let mut current: Option<Thread> = None;
    let mut saw_thread_header = false;
    let current_thread_id = text.lines().find_map(parse_current_thread);
    let current_thread_name = text.lines().find_map(parse_current_thread_name);
    let mappings: Vec<_> = text.lines().filter_map(parse_mapping).collect();
    let mut shared = mappings
        .iter()
        .map(|(_, _, module)| module.clone())
        .collect::<Vec<_>>();
    shared.sort();
    shared.dedup();
    for line in text.lines() {
        let trimmed = line.trim_start();
        let without_star = trimmed.trim_start_matches("* ");
        let switching_rest = switching_to_thread_rest(trimmed);
        if without_star.starts_with("Thread ") || switching_rest.is_some() {
            saw_thread_header = true;
            if let Some(thread) = current.take() {
                threads.push(thread);
            }
            let id = without_star
                .strip_prefix("Thread ")
                .or(switching_rest)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse().ok());
            let crashing = line.starts_with('*')
                || current_thread_id.is_some_and(|current| id == Some(current))
                || (current_thread_id.is_none() && id == Some(1));
            current = Some(Thread {
                id,
                name: trimmed
                    .split_once("(LWP ")
                    .and_then(|(_, s)| s.split(')').next())
                    .map(|s| format!("LWP {s}")),
                crashing,
                frames: Vec::new(),
            });
            continue;
        }
        if let Some((frame_num, mut frame)) = parse_frame_numbered(trimmed) {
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
            if let Some(thread) = current.as_mut() {
                thread.frames.push(frame);
            } else {
                // Frames before any `Thread N` header come from gdb's crash
                // preamble (#0) and/or `bt full` on the crashing thread. When a
                // new `#0` starts (e.g. `bt full` after the 1-frame preamble),
                // replace the preamble so `#0` is not duplicated.
                if frame_num == 0 && !pre_header_frames.is_empty() {
                    pre_header_frames.clear();
                }
                pre_header_frames.push(frame);
            }
        }
    }
    if let Some(thread) = current {
        threads.push(thread);
    }

    // Deduplicate threads with the same ID (or same LWP name when ID is absent),
    // keeping whichever trace captured more frames.
    let mut deduped: Vec<Thread> = Vec::with_capacity(threads.len());
    for thread in threads {
        if let Some(existing) = deduped.iter_mut().find(|t| {
            (thread.id.is_some() && t.id == thread.id)
                || (thread.name.is_some()
                    && t.name == thread.name
                    && (t.id.is_none() || thread.id.is_none()))
        }) {
            existing.crashing |= thread.crashing;
            if existing.id.is_none() {
                existing.id = thread.id;
            }
            if existing.name.is_none() {
                existing.name = thread.name;
            }
            if thread.frames.len() > existing.frames.len() {
                existing.frames = thread.frames;
            }
            continue;
        }
        deduped.push(thread);
    }
    threads = deduped;

    if saw_thread_header {
        threads.retain(|thread| thread.id.is_some() || thread.name.is_some());
    }

    // Merge the crashing thread's `bt full` frames (captured before `thread apply
    // all bt 5`) into the crashing thread, keeping the richer frame list. If
    // `thread apply all bt 5` was truncated before emitting the crashing thread
    // (or omitted headers entirely), retain `pre_header_frames` as the crashing thread.
    if !pre_header_frames.is_empty() {
        if let Some(crashing_thread) = threads.iter_mut().find(|t| t.crashing) {
            if crashing_thread.name.is_none() {
                crashing_thread.name = current_thread_name;
            }
            if pre_header_frames.len() > crashing_thread.frames.len() {
                crashing_thread.frames = pre_header_frames;
            }
        } else {
            threads.insert(
                0,
                Thread {
                    id: current_thread_id,
                    name: current_thread_name,
                    crashing: true,
                    frames: pre_header_frames,
                },
            );
        }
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

fn switching_to_thread_rest(trimmed: &str) -> Option<&str> {
    const PREFIX: &str = "[Switching to thread ";
    if trimmed.len() >= PREFIX.len()
        && trimmed.as_bytes()[..PREFIX.len()].eq_ignore_ascii_case(PREFIX.as_bytes())
    {
        Some(&trimmed[PREFIX.len()..])
    } else {
        None
    }
}

fn parse_current_thread(line: &str) -> Option<u64> {
    let rest = line.trim().strip_prefix("[Current thread is ")?;
    rest.split_whitespace().next()?.parse().ok()
}

fn parse_current_thread_name(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if !trimmed.starts_with("[Current thread is ") {
        return None;
    }
    trimmed
        .split_once("(LWP ")
        .and_then(|(_, s)| s.split(')').next())
        .map(|s| format!("LWP {s}"))
}

#[cfg_attr(not(test), allow(dead_code))]
fn parse_frame(line: &str) -> Option<Frame> {
    parse_frame_numbered(line).map(|(_, frame)| frame)
}

fn parse_frame_numbered(line: &str) -> Option<(usize, Frame)> {
    let rest = line.strip_prefix('#')?.trim();
    let (num_str, rest) = rest.split_once(char::is_whitespace)?;
    let frame_num = num_str.parse::<usize>().ok()?;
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
    Some((
        frame_num,
        Frame {
            module,
            function,
            module_offset: None,
            address: addr,
            source_file,
            line: line_no,
            ..Frame::default()
        },
    ))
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
        stdout,
        stderr,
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
    stderr: String,
}

impl BoundedOutput {
    fn combined_error(&self) -> String {
        match (self.stderr.trim(), self.stdout.trim()) {
            ("", out) => out.to_owned(),
            (err, "") => err.to_owned(),
            (err, out) => format!("{err}\n{out}"),
        }
    }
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

    #[test]
    fn parses_reordered_mappings_bt_full_and_bounded_all_threads() {
        let gdb_output = "\
Program terminated with signal SIGSEGV, Segmentation fault.
#0  0x00001234 in crash_fn () at /src/app.c:10
[Current thread is 1 (Thread 0x123 (LWP 99))]
process 99
Mapped address spaces:
Start Addr End Addr Size Offset Perms objfile
0x1000 0x3000 0x2000 0x0 r-xp /usr/lib/libapp.so
From To Syms Read Shared Object Library
0x1000 0x3000 Yes /usr/lib/libapp.so
Symbols from \"/usr/bin/app\".
#0  0x00001234 in crash_fn () at /src/app.c:10
        ptr = 0x0
#1  0x00001300 in frame_1 () at /src/app.c:20
No locals.
#2  0x00001400 in frame_2 () at /src/app.c:30
#3  0x00001500 in frame_3 () at /src/app.c:40
#4  0x00001600 in frame_4 () at /src/app.c:50
#5  0x00001700 in frame_5 () at /src/app.c:60
#6  0x00001800 in main () at /src/app.c:70

Thread 2 (Thread 0x456 (LWP 100)):
#0  0x00002000 in worker () at /src/worker.c:5
#1  0x00002100 in start_thread ()

Thread 1 (Thread 0x123 (LWP 99)):
#0  0x00001234 in crash_fn () at /src/app.c:10
#1  0x00001300 in frame_1 () at /src/app.c:20
#2  0x00001400 in frame_2 () at /src/app.c:30
#3  0x00001500 in frame_3 () at /src/app.c:40
#4  0x00001600 in frame_4 () at /src/app.c:50
(More stack frames follow...)
";
        let report = parse_gdb(gdb_output, Some("SIGSEGV"));
        assert_eq!(report.threads.len(), 2);
        let crashing = report.threads.iter().find(|t| t.crashing).unwrap();
        assert_eq!(crashing.id, Some(1));
        assert_eq!(crashing.name.as_deref(), Some("LWP 99"));
        // Kept all 7 frames from `bt full` without duplicating preamble #0 or
        // losing frames 5-6 to the 5-frame summary in `thread apply all bt 5`.
        assert_eq!(crashing.frames.len(), 7);
        assert_eq!(crashing.frames[0].function.as_deref(), Some("crash_fn"));
        assert_eq!(crashing.frames[0].module.as_deref(), Some("libapp.so"));
        assert_eq!(crashing.frames[0].module_offset, Some(0x234));
        assert_eq!(crashing.frames[6].function.as_deref(), Some("main"));
        assert_eq!(crashing.frames[6].module_offset, Some(0x800));

        let other = report.threads.iter().find(|t| !t.crashing).unwrap();
        assert_eq!(other.id, Some(2));
        assert_eq!(other.frames.len(), 2);
        assert_eq!(other.frames[0].module_offset, Some(0x1000));
        assert_eq!(report.status, Some(Status::Full));
    }

    #[test]
    fn preserves_crashing_thread_when_all_threads_backtrace_is_truncated() {
        let gdb_output = "\
[Current thread is 1 (Thread 0x123 (LWP 99))]
Start Addr End Addr Size Offset objfile
0x1000 0x3000 0x2000 0 /usr/lib/libapp.so
#0  0x00001234 in crash_fn () at /src/app.c:10
#1  0x00001300 in frame_1 () at /src/app.c:20
#2  0x00001400 in frame_2 () at /src/app.c:30
#3  0x00001500 in frame_3 () at /src/app.c:40
#4  0x00001600 in frame_4 () at /src/app.c:50
#5  0x00001700 in main () at /src/app.c:60

Thread 50 (Thread 0x999 (LWP 250)):
#0  0x00002000 in bg_worker ()
[output truncated]
";
        let report = parse_gdb(gdb_output, Some("SIGABRT"));
        assert_eq!(report.threads.len(), 2);
        assert!(report.threads[0].crashing);
        assert_eq!(report.threads[0].id, Some(1));
        assert_eq!(report.threads[0].name.as_deref(), Some("LWP 99"));
        assert_eq!(report.threads[0].frames.len(), 6);
        assert_eq!(report.threads[0].frames[0].module_offset, Some(0x234));
        assert!(!report.threads[1].crashing);
        assert_eq!(report.threads[1].id, Some(50));
    }

    #[test]
    fn resolves_debuginfod_urls_from_env_files_or_fallback() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("02-extra.urls"),
            "# trailing priority\nhttps://debuginfod.local.example  # inline comment\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("01-distro.urls"),
            "\n# distro servers\nhttps://debuginfod.fedoraproject.org/ https://debuginfod.elfutils.org/\n",
        )
        .unwrap();
        // Non-.urls files and directories must be ignored.
        std::fs::write(dir.path().join("README"), "https://ignored.example\n").unwrap();
        std::fs::create_dir(dir.path().join("nested.urls")).unwrap();

        // Explicit env var wins over directory entries, including empty/whitespace opt-outs.
        assert_eq!(
            resolve_debuginfod_urls_from(Some(" https://override.example ".into()), dir.path()),
            "https://override.example"
        );
        assert_eq!(
            resolve_debuginfod_urls_from(Some("".into()), dir.path()),
            ""
        );
        assert_eq!(
            resolve_debuginfod_urls_from(Some("   ".into()), dir.path()),
            ""
        );
        assert_eq!(
            resolve_debuginfod_urls_from(None, dir.path()),
            "https://debuginfod.fedoraproject.org/ https://debuginfod.elfutils.org/ https://debuginfod.local.example"
        );

        // Comments-only or missing directory falls back to Arch default.
        let empty_dir = tempfile::tempdir().unwrap();
        std::fs::write(empty_dir.path().join("empty.urls"), "# only comments\n  \n").unwrap();
        assert_eq!(
            resolve_debuginfod_urls_from(None, empty_dir.path()),
            DEFAULT_DEBUGINFOD_URL
        );
        assert_eq!(
            resolve_debuginfod_urls_from(None, &empty_dir.path().join("does-not-exist")),
            DEFAULT_DEBUGINFOD_URL
        );
    }

    #[test]
    fn gdb_args_set_width_zero_order_backtraces_first_and_omit_info_files() {
        assert_eq!(MAX_OUTPUT, 2 * 1024 * 1024);
        let args = gdb_args("/usr/bin/app", "/var/tmp/core");
        assert_eq!(
            args,
            vec![
                "--batch",
                "-nx",
                "-q",
                "/usr/bin/app",
                "/var/tmp/core",
                "-ex",
                "set width 0",
                "-ex",
                "set debuginfod enabled on",
                "-ex",
                "bt full",
                "-ex",
                "thread apply all bt 5",
                "-ex",
                "info proc mappings",
                "-ex",
                "info sharedlibrary",
            ]
        );
        assert!(!args.contains(&"info files"));
    }

    #[test]
    fn failing_gdb_with_empty_stdout_and_stderr_returns_error() {
        let out = run_bounded(
            Command::new("/bin/sh").args(["-c", "echo 'core file mismatch' >&2; exit 1"]),
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(out.stderr.contains("core file mismatch"));

        let err = interpret_gdb_output(&out, Some("SIGSEGV")).unwrap_err();
        assert!(err.to_string().contains("core file mismatch"), "{err:#}");
    }

    #[test]
    fn parses_switching_to_thread_case_insensitively() {
        let gdb_output = "\
[Current thread is 2 (Thread 0x456 (LWP 200))]
[Switching to thread 2 (Thread 0x456 (LWP 200))]
#0  0x00001234 in crash_here () at /src/main.c:42
[Switching to Thread 0x789 (LWP 300)]
#0  0x00002000 in bg_loop () at /src/bg.c:10
Start Addr End Addr Size Offset Perms objfile
0x1000 0x3000 0x2000 0x0 r-xp /usr/bin/app
";
        let report = parse_gdb(gdb_output, Some("SIGABRT"));
        assert_eq!(report.threads.len(), 2);
        assert!(report.threads[0].crashing);
        assert_eq!(report.threads[0].id, Some(2));
        assert_eq!(report.threads[0].name.as_deref(), Some("LWP 200"));
        assert_eq!(
            report.threads[0].frames[0].function.as_deref(),
            Some("crash_here")
        );
        assert_eq!(report.threads[0].frames[0].module_offset, Some(0x234));

        assert!(!report.threads[1].crashing);
        assert_eq!(report.threads[1].name.as_deref(), Some("LWP 300"));
        assert_eq!(
            report.threads[1].frames[0].function.as_deref(),
            Some("bg_loop")
        );
    }
}
