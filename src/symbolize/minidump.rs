use super::{Report, Status, Thread};
use crate::signature::Frame;
use anyhow::{Context, Result};
use minidump::{Minidump, MinidumpCrashpadInfo, Module};
use minidump_processor::ProcessState;
use minidump_unwind::{Symbolizer, simple_symbol_supplier};
use std::{
    future::Future,
    path::Path,
    pin::pin,
    process::Command,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll, Waker},
    time::{Duration, SystemTime},
};

const MAX_SYMBOLS: usize = 20;
const MAX_FETCH_WORKERS: usize = 6;
const MAX_SYMBOL_BYTES: &str = "67108864";
const MISS_TTL: Duration = Duration::from_secs(24 * 60 * 60);

pub(super) fn symbolize(path: &str) -> Report {
    match process(path) {
        Ok(report) => report,
        Err(error) => Report {
            notes: vec![format!(
                "Could not decode minidump {}: {error:#}",
                Path::new(path).display()
            )],
            ..Report::default()
        },
    }
}

fn process(path: &str) -> Result<Report> {
    let dump = Minidump::read_path(path).context("read minidump")?;
    let cache = crate::paths::data_dir().join("cache/symbols");
    std::fs::create_dir_all(&cache)
        .with_context(|| format!("create symbol cache {}", cache.display()))?;
    let enable_fetch = std::env::var("MEND_SYMBOL_FETCH")
        .map(|v| v != "0" && v != "false")
        .unwrap_or(true);
    let initial = run_processor(&dump, &cache).context("process minidump with cached symbols")?;
    let mut note = None;
    let state = if enable_fetch {
        let urls = std::env::var("MEND_SYMBOL_URLS")
            .unwrap_or_else(|_| "https://symbols.electronjs.org,https://chromium-browser-symsrv.commondatastorage.googleapis.com".into());
        match fetch_crashing_thread_symbols(&initial, &cache, &urls) {
            Ok((true, misses)) => {
                if misses > 0 {
                    note = Some(format!(
                        "Downloaded available symbols; {misses} symbol lookup(s) were unavailable."
                    ));
                }
                run_processor(&dump, &cache).context("process minidump with fetched symbols")?
            }
            Ok((false, _)) => {
                note = Some(
                    "curl is unavailable; using local symbols and module offsets only.".into(),
                );
                initial
            }
            Err(error) => {
                note = Some(format!(
                    "Symbol fetching failed; using local symbols: {error:#}"
                ));
                initial
            }
        }
    } else {
        note = Some("Network symbol fetching is disabled (MEND_SYMBOL_FETCH=0); using local cache and module offsets.".into());
        initial
    };
    Ok(report_from_state(&state, &dump, note))
}

fn run_processor(dump: &minidump::MmapMinidump, cache: &Path) -> Result<ProcessState> {
    let supplier = Symbolizer::new(simple_symbol_supplier(vec![cache.to_path_buf()]));
    // The simple supplier performs synchronous filesystem work; this future does not
    // depend on timers or I/O reactors, so polling needs no async runtime.
    let future = minidump_processor::process_minidump(dump, &supplier);
    let mut future = pin!(future);
    let mut context = TaskContext::from_waker(Waker::noop());
    loop {
        match Future::poll(future.as_mut(), &mut context) {
            Poll::Ready(result) => return result.context("unwind minidump"),
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SymbolKey {
    debug_file: String,
    debug_id: String,
    filename: String,
}

fn symbol_key(module: &dyn Module) -> Option<SymbolKey> {
    let debug_file = module.debug_file()?;
    let debug_file = debug_leaf(&debug_file)?;
    let debug_id = module.debug_identifier()?.breakpad().to_string();
    if !safe_component(&debug_id) {
        return None;
    }
    let stem = debug_file
        .get(..debug_file.len().saturating_sub(4))
        .filter(|_| debug_file.to_ascii_lowercase().ends_with(".pdb"))
        .unwrap_or(debug_file);
    Some(SymbolKey {
        debug_file: debug_file.to_owned(),
        debug_id,
        filename: format!("{stem}.sym"),
    })
}

fn debug_leaf(path: &str) -> Option<&str> {
    if path
        .split(['/', '\\'])
        .any(|part| part == "." || part == "..")
    {
        return None;
    }
    let leaf = path.rsplit(['/', '\\']).next()?;
    safe_component(leaf).then_some(leaf)
}

fn safe_component(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DownloadOutcome {
    Found,
    NotFound,
    Offline,
    CurlMissing,
}

fn fetch_crashing_thread_symbols(
    state: &ProcessState,
    cache: &Path,
    urls: &str,
) -> Result<(bool, usize)> {
    let Some(index) = state.requesting_thread else {
        return Ok((true, 0));
    };
    let Some(thread) = state.threads.get(index) else {
        return Ok((true, 0));
    };
    let mut keys = Vec::new();
    for frame in &thread.frames {
        if let Some(module) = frame.module.as_ref()
            && let Some(key) = symbol_key(module)
            && !keys.contains(&key)
        {
            keys.push(key);
            if keys.len() == MAX_SYMBOLS {
                break;
            }
        }
    }
    let servers = parse_symbol_servers(urls);
    fetch_symbol_keys_with(&keys, cache, &servers, download_with_curl)
}

fn parse_symbol_servers(urls: &str) -> Vec<&str> {
    urls.split(',')
        .map(str::trim)
        .filter(|s| s.starts_with("https://"))
        .collect()
}

fn fetch_symbol_keys_with<F>(
    keys: &[SymbolKey],
    cache: &Path,
    servers: &[&str],
    download: F,
) -> Result<(bool, usize)>
where
    F: Fn(&str, &SymbolKey, &Path, &Path) -> Result<DownloadOutcome> + Sync,
{
    let servers: Vec<&str> = servers
        .iter()
        .copied()
        .map(str::trim)
        .filter(|s| s.starts_with("https://"))
        .collect();
    let mut pre_misses = 0usize;
    let mut pending = Vec::new();
    for key in keys {
        let dir = cache.join(&key.debug_file).join(&key.debug_id);
        let target = dir.join(&key.filename);
        if target.is_file() {
            continue;
        }
        let marker = dir.join(format!("{}.miss", key.filename));
        if marker_is_fresh(&marker) {
            pre_misses += 1;
            continue;
        }
        if servers.is_empty() {
            continue;
        }
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("create symbol cache directory {}", dir.display()))?;
        pending.push((key, dir, target, marker));
    }
    if pending.is_empty() || servers.is_empty() {
        return Ok((true, pre_misses));
    }

    let next_index = AtomicUsize::new(0);
    let curl_missing = AtomicBool::new(false);
    let failed = AtomicBool::new(false);
    let misses = AtomicUsize::new(pre_misses);
    let fatal_error: Mutex<Option<anyhow::Error>> = Mutex::new(None);
    let worker_count = pending.len().min(MAX_FETCH_WORKERS);

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                loop {
                    if curl_missing.load(Ordering::Acquire) || failed.load(Ordering::Acquire) {
                        break;
                    }
                    let idx = next_index.fetch_add(1, Ordering::Relaxed);
                    let Some((key, dir, target, marker)) = pending.get(idx) else {
                        break;
                    };
                    let mut found = false;
                    let mut offline = false;
                    let mut aborted = false;
                    for server in &servers {
                        if curl_missing.load(Ordering::Acquire) || failed.load(Ordering::Acquire) {
                            aborted = true;
                            break;
                        }
                        match download(server, key, dir, target) {
                            Ok(DownloadOutcome::Found) => {
                                found = true;
                                break;
                            }
                            Ok(DownloadOutcome::NotFound) => {}
                            Ok(DownloadOutcome::Offline) => {
                                offline = true;
                            }
                            Ok(DownloadOutcome::CurlMissing) => {
                                curl_missing.store(true, Ordering::Release);
                                aborted = true;
                                break;
                            }
                            Err(error) => {
                                let mut guard =
                                    fatal_error.lock().unwrap_or_else(|e| e.into_inner());
                                if guard.is_none() {
                                    *guard = Some(error);
                                }
                                failed.store(true, Ordering::Release);
                                aborted = true;
                                break;
                            }
                        }
                    }
                    if aborted {
                        break;
                    }
                    if !found {
                        if !offline
                            && let Err(error) =
                                std::fs::write(marker, []).context("write symbol miss marker")
                        {
                            let mut guard = fatal_error.lock().unwrap_or_else(|e| e.into_inner());
                            if guard.is_none() {
                                *guard = Some(error);
                            }
                            failed.store(true, Ordering::Release);
                            break;
                        }
                        misses.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
    });

    if let Some(error) = fatal_error.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(error);
    }
    if curl_missing.load(Ordering::Acquire) {
        return Ok((false, misses.load(Ordering::Relaxed)));
    }
    Ok((true, misses.load(Ordering::Relaxed)))
}

fn curl_args(temp_path: &Path, url: &str) -> Vec<std::ffi::OsString> {
    vec![
        "--fail".into(),
        "--silent".into(),
        "--show-error".into(),
        "--proto".into(),
        "=https".into(),
        "--proto-redir".into(),
        "=https".into(),
        "--location".into(),
        "--max-time".into(),
        "15".into(),
        "--max-filesize".into(),
        MAX_SYMBOL_BYTES.into(),
        "--write-out".into(),
        "%{http_code}".into(),
        "-o".into(),
        temp_path.as_os_str().to_os_string(),
        "--".into(),
        url.into(),
    ]
}

fn parse_http_status(stdout: &[u8]) -> Option<u16> {
    std::str::from_utf8(stdout).ok()?.trim().parse::<u16>().ok()
}

fn classify_curl_failure(status: std::process::ExitStatus, stdout: &[u8]) -> DownloadOutcome {
    // curl exits 22 for any HTTP >= 400 response. Only definitive missing
    // statuses (404/410) should cache a `.miss` marker; transient errors such
    // as 429 or 5xx remain `Offline` so future retries are not suppressed.
    if status.code() == Some(22) && matches!(parse_http_status(stdout), Some(404 | 410)) {
        DownloadOutcome::NotFound
    } else {
        DownloadOutcome::Offline
    }
}

fn download_with_curl(
    server: &str,
    key: &SymbolKey,
    dir: &Path,
    target: &Path,
) -> Result<DownloadOutcome> {
    download_with_curl_bin(Path::new("curl"), server, key, dir, target)
}

fn download_with_curl_bin(
    curl: &Path,
    server: &str,
    key: &SymbolKey,
    dir: &Path,
    target: &Path,
) -> Result<DownloadOutcome> {
    let url = symbol_url(server, key);
    let temp = tempfile::NamedTempFile::new_in(dir).context("create temporary symbol file")?;
    let result = Command::new(curl)
        .args(curl_args(temp.path(), &url))
        .output();
    match result {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(DownloadOutcome::CurlMissing)
        }
        Err(error) => Err(error).context("run curl"),
        Ok(output) if output.status.success() && temp.path().metadata()?.len() > 0 => {
            temp.persist(target)
                .context("atomically install downloaded symbols")?;
            Ok(DownloadOutcome::Found)
        }
        Ok(output) => Ok(classify_curl_failure(output.status, &output.stdout)),
    }
}

fn symbol_url(server: &str, key: &SymbolKey) -> String {
    // Electron and Chromium expose the standard Breakpad path and uncompressed
    // .sym payloads; debug identifiers use Breakpad's canonical uppercase form.
    format!(
        "{}/{}/{}/{}",
        server.trim_end_matches('/'),
        key.debug_file,
        key.debug_id,
        key.filename
    )
}

fn marker_is_fresh(path: &Path) -> bool {
    std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .is_some_and(miss_age_is_fresh)
}

fn miss_age_is_fresh(age: Duration) -> bool {
    age < MISS_TTL
}

fn report_from_state(
    state: &ProcessState,
    dump: &minidump::MmapMinidump,
    note: Option<String>,
) -> Report {
    let mut threads = Vec::new();
    for (index, stack) in state.threads.iter().enumerate() {
        let crashing = state.requesting_thread == Some(index);
        let frames = stack
            .frames
            .iter()
            .map(|f| {
                let module_name = f
                    .module
                    .as_ref()
                    .map(|m| m.name.rsplit('/').next().unwrap_or(&m.name).to_owned());
                let module_offset = f
                    .module
                    .as_ref()
                    .map(|m| f.instruction.saturating_sub(m.raw.base_of_image));
                Frame {
                    module: module_name,
                    function: f.function_name.clone(),
                    module_offset,
                    address: Some(f.instruction),
                    source_file: f.source_file_name.clone(),
                    line: f.source_line,
                    build_id: f.module.as_ref().and_then(module_build_id),
                }
            })
            .collect();
        threads.push(Thread {
            id: Some(stack.thread_id as u64),
            name: stack.thread_name.clone(),
            crashing,
            frames,
        });
    }
    let mut modules = state
        .modules
        .iter()
        .map(|m| {
            module_build_id(m)
                .map(|id| format!("{} [build-id {id}]", m.name))
                .unwrap_or_else(|| m.name.clone())
        })
        .collect::<Vec<_>>();
    modules.sort();
    modules.dedup();
    let (process_type, product, version) = dump
        .get_stream::<MinidumpCrashpadInfo>()
        .ok()
        .map(|info| {
            let annotations = &info.simple_annotations;
            (
                annotations.get("ptype").cloned(),
                annotations.get("prod").cloned(),
                annotations.get("ver").cloned(),
            )
        })
        .unwrap_or_default();
    let frame_count: usize = threads.iter().map(|t| t.frames.len()).sum();
    let symbol_count: usize = threads
        .iter()
        .flat_map(|t| &t.frames)
        .filter(|f| f.function.is_some())
        .count();
    let status = if frame_count == 0 || symbol_count == 0 {
        Status::None
    } else if symbol_count == frame_count {
        Status::Full
    } else {
        Status::Partial
    };
    let reason = state
        .exception_info
        .as_ref()
        .map(|e| format!("{:?} at {:#x}", e.reason, e.address.0));
    let mut notes = vec![format!(
        "Decoded Crashpad minidump; {} modules, {} threads.",
        modules.len(),
        threads.len()
    )];
    if let Some(note) = note {
        notes.push(note);
    }
    if modules.len() > 40 {
        modules.truncate(40);
        notes.push("Module list limited to the first 40 entries.".into());
    }
    Report {
        reason,
        status: Some(status),
        threads,
        modules,
        process_type,
        product,
        version,
        notes,
        ..Report::default()
    }
}

fn module_build_id(module: &minidump::MinidumpModule) -> Option<String> {
    module
        .codeview_info
        .as_ref()
        .map(|codeview| match codeview {
            minidump::CodeView::Elf(info) => {
                info.build_id.iter().map(|b| format!("{b:02x}")).collect()
            }
            minidump::CodeView::Pdb70(info) => format!("{:?}-{}", info.signature, info.age),
            minidump::CodeView::Pdb20(info) => format!("{:08x}-{}", info.signature, info.age),
            minidump::CodeView::Unknown(bytes) => {
                bytes.iter().take(16).map(|b| format!("{b:02x}")).collect()
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_urls_use_breakpad_layout_and_reject_path_traversal() {
        let key = SymbolKey {
            debug_file: "libsample.pdb".into(),
            debug_id: "ABCDEF0123456789ABCDEF0123456789A".into(),
            filename: "libsample.sym".into(),
        };
        assert_eq!(
            symbol_url("https://symbols.example/", &key),
            "https://symbols.example/libsample.pdb/ABCDEF0123456789ABCDEF0123456789A/libsample.sym"
        );
        assert!(!safe_component("../escape"));
        assert_eq!(debug_leaf("/usr/lib/libsample.so"), Some("libsample.so"));
        assert_eq!(debug_leaf("../escape"), None);
    }

    #[test]
    fn miss_markers_expire_after_a_day() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("miss");
        std::fs::write(&marker, []).unwrap();
        assert!(marker_is_fresh(&marker));
        assert!(miss_age_is_fresh(MISS_TTL - Duration::from_secs(1)));
        assert!(!miss_age_is_fresh(MISS_TTL));
    }

    #[test]
    fn report_keeps_raw_instruction_addresses_and_prioritizes_crashing_thread() {
        let report = Report {
            threads: vec![
                Thread {
                    id: Some(1),
                    name: None,
                    crashing: false,
                    frames: vec![],
                },
                Thread {
                    id: Some(2),
                    name: None,
                    crashing: true,
                    frames: vec![Frame {
                        address: Some(0x1234),
                        function: Some("draw".into()),
                        ..Frame::default()
                    }],
                },
            ],
            ..Report::default()
        };
        let output = report.render();
        assert!(output.find("crashing thread").unwrap() < output.find("thread 1").unwrap());
        assert!(output.contains("@ 0x1234"));
    }

    fn make_key(name: &str) -> SymbolKey {
        SymbolKey {
            debug_file: format!("{name}.so"),
            debug_id: format!("ID_{name}"),
            filename: format!("{name}.so.sym"),
        }
    }

    #[test]
    fn parallel_fetch_handles_empty_keys() {
        let dir = tempfile::tempdir().unwrap();
        let calls = AtomicUsize::new(0);
        let (ok, misses) =
            fetch_symbol_keys_with(&[], dir.path(), &["https://s1.example"], |_, _, _, _| {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(DownloadOutcome::Found)
            })
            .unwrap();
        assert!(ok);
        assert_eq!(misses, 0);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn parallel_fetch_filters_cached_files_and_fresh_miss_markers() {
        let dir = tempfile::tempdir().unwrap();
        let cached = make_key("cached");
        let missed = make_key("missed");
        let fresh = make_key("fresh");

        let cached_dir = dir.path().join(&cached.debug_file).join(&cached.debug_id);
        std::fs::create_dir_all(&cached_dir).unwrap();
        std::fs::write(cached_dir.join(&cached.filename), b"MODULE linux").unwrap();

        let missed_dir = dir.path().join(&missed.debug_file).join(&missed.debug_id);
        std::fs::create_dir_all(&missed_dir).unwrap();
        std::fs::write(missed_dir.join(format!("{}.miss", missed.filename)), []).unwrap();

        let fetched = Mutex::new(Vec::new());
        let (ok, misses) = fetch_symbol_keys_with(
            &[cached, missed, fresh.clone()],
            dir.path(),
            &["https://s1.example"],
            |_, key, d, target| {
                fetched.lock().unwrap().push(key.debug_file.clone());
                let temp = tempfile::NamedTempFile::new_in(d)?;
                std::fs::write(temp.path(), b"MODULE linux")?;
                temp.persist(target)?;
                Ok(DownloadOutcome::Found)
            },
        )
        .unwrap();

        assert!(ok);
        assert_eq!(misses, 1);
        assert_eq!(*fetched.lock().unwrap(), vec!["fresh.so"]);
        assert!(
            dir.path()
                .join(&fresh.debug_file)
                .join(&fresh.debug_id)
                .join(&fresh.filename)
                .is_file()
        );
    }

    #[test]
    fn parallel_fetch_tries_servers_and_writes_miss_markers_only_when_online() {
        let dir = tempfile::tempdir().unwrap();
        let keys: Vec<_> = (0..10).map(|i| make_key(&format!("mod{i}"))).collect();
        let (ok, misses) = fetch_symbol_keys_with(
            &keys,
            dir.path(),
            &["https://s1.example", "https://s2.example"],
            |server, key, d, target| {
                if key.debug_file == "mod0.so" || key.debug_file == "mod1.so" {
                    // Available only on fallback server.
                    if server == "https://s2.example" {
                        let temp = tempfile::NamedTempFile::new_in(d)?;
                        std::fs::write(temp.path(), b"MODULE linux")?;
                        temp.persist(target)?;
                        return Ok(DownloadOutcome::Found);
                    }
                    return Ok(DownloadOutcome::NotFound);
                }
                if key.debug_file == "mod2.so" {
                    // Offline/transient error on one server must suppress `.miss` marker.
                    return Ok(DownloadOutcome::Offline);
                }
                Ok(DownloadOutcome::NotFound)
            },
        )
        .unwrap();

        assert!(ok);
        // 2 found (mod0, mod1), 8 missed (mod2..mod9).
        assert_eq!(misses, 8);
        for k in &keys[..2] {
            let p = dir.path().join(&k.debug_file).join(&k.debug_id);
            assert!(p.join(&k.filename).is_file());
            assert!(!p.join(format!("{}.miss", k.filename)).exists());
        }
        // mod2 had offline error: no .miss marker written.
        let mod2_dir = dir.path().join(&keys[2].debug_file).join(&keys[2].debug_id);
        assert!(!mod2_dir.join(format!("{}.miss", keys[2].filename)).exists());
        // mod3..mod9 returned 404 on all servers: .miss markers written.
        for k in &keys[3..] {
            let p = dir.path().join(&k.debug_file).join(&k.debug_id);
            assert!(p.join(format!("{}.miss", k.filename)).is_file());
        }
    }

    #[test]
    fn parallel_fetch_short_circuits_when_curl_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let keys: Vec<_> = (0..12).map(|i| make_key(&format!("m{i}"))).collect();
        let calls = AtomicUsize::new(0);
        let (ok, _misses) = fetch_symbol_keys_with(
            &keys,
            dir.path(),
            &["https://s1.example", "https://s2.example"],
            |_, _, _, _| {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(DownloadOutcome::CurlMissing)
            },
        )
        .unwrap();

        assert!(!ok);
        assert!(calls.load(Ordering::Relaxed) <= MAX_FETCH_WORKERS);
        for k in &keys {
            let marker = dir
                .path()
                .join(&k.debug_file)
                .join(&k.debug_id)
                .join(format!("{}.miss", k.filename));
            assert!(!marker.exists());
        }
    }

    #[test]
    fn parallel_fetch_propagates_fatal_error() {
        let dir = tempfile::tempdir().unwrap();
        let keys: Vec<_> = (0..8).map(|i| make_key(&format!("e{i}"))).collect();
        let err =
            fetch_symbol_keys_with(&keys, dir.path(), &["https://s1.example"], |_, _, _, _| {
                Err(anyhow::anyhow!("boom"))
            })
            .unwrap_err();
        assert!(err.to_string().contains("boom"));
    }

    #[test]
    fn empty_or_non_https_servers_return_early_without_writing_miss_markers() {
        assert_eq!(
            parse_symbol_servers(
                "http://insecure.example, file:///etc/passwd, --config=/tmp/evil, https://valid.example, "
            ),
            vec!["https://valid.example"]
        );
        assert!(parse_symbol_servers("").is_empty());

        let dir = tempfile::tempdir().unwrap();
        let pre_missed = make_key("pre");
        let fresh = make_key("fresh");
        let pre_dir = dir
            .path()
            .join(&pre_missed.debug_file)
            .join(&pre_missed.debug_id);
        std::fs::create_dir_all(&pre_dir).unwrap();
        std::fs::write(pre_dir.join(format!("{}.miss", pre_missed.filename)), []).unwrap();

        let calls = AtomicUsize::new(0);
        let (ok, misses) = fetch_symbol_keys_with(
            &[pre_missed, fresh.clone()],
            dir.path(),
            &["http://not-https.example", "--inject"],
            |_, _, _, _| {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(DownloadOutcome::NotFound)
            },
        )
        .unwrap();
        assert!(ok);
        assert_eq!(misses, 1);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        let fresh_marker = dir
            .path()
            .join(&fresh.debug_file)
            .join(&fresh.debug_id)
            .join(format!("{}.miss", fresh.filename));
        assert!(
            !fresh_marker.exists(),
            "empty/filtered server list must never write .miss markers"
        );
    }

    #[test]
    fn curl_args_include_double_dash_before_url_and_capture_http_code() {
        let args = curl_args(
            Path::new("/tmp/sym.tmp"),
            "https://symbols.example/a/b/c.sym",
        );
        let len = args.len();
        assert_eq!(args[len - 2], "--");
        assert_eq!(args[len - 1], "https://symbols.example/a/b/c.sym");
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--write-out" && w[1] == "%{http_code}")
        );
    }

    #[test]
    fn curl_exit_22_maps_only_definitive_missing_http_statuses_to_not_found() {
        use std::os::unix::process::ExitStatusExt;

        let exit_22 = std::process::ExitStatus::from_raw(22 << 8);
        let exit_28 = std::process::ExitStatus::from_raw(28 << 8);

        assert_eq!(
            classify_curl_failure(exit_22, b"404"),
            DownloadOutcome::NotFound
        );
        assert_eq!(
            classify_curl_failure(exit_22, b"410\n"),
            DownloadOutcome::NotFound
        );
        for transient in [
            b"429".as_slice(),
            b"500",
            b"502",
            b"503",
            b"504",
            b"408",
            b"000",
            b"",
        ] {
            assert_eq!(
                classify_curl_failure(exit_22, transient),
                DownloadOutcome::Offline,
                "status {:?} should be treated as transient Offline",
                String::from_utf8_lossy(transient)
            );
        }
        assert_eq!(
            classify_curl_failure(exit_28, b"404"),
            DownloadOutcome::Offline
        );

        // End-to-end with fake curl scripts: 503 must not create a `.miss` marker, 404 must.
        let dir = tempfile::tempdir().unwrap();
        let make_curl = |name: &str, http_code: &str| {
            let script = dir.path().join(name);
            let body = format!("#!/bin/sh\nprintf '%s' '{http_code}'\nexit 22\n");
            let status = Command::new("/bin/sh")
                .args([
                    "-c",
                    "printf '%s' \"$1\" > \"$2\" && chmod 755 \"$2\"",
                    "sh",
                    &body,
                ])
                .arg(&script)
                .status()
                .unwrap();
            assert!(status.success());
            script
        };
        let curl_503 = make_curl("curl-503", "503");
        let curl_404 = make_curl("curl-404", "404");

        let cache = dir.path().join("cache");
        let key_503 = make_key("transient");
        let (ok, misses) = fetch_symbol_keys_with(
            std::slice::from_ref(&key_503),
            &cache,
            &["https://s1.example"],
            |server, key, d, target| download_with_curl_bin(&curl_503, server, key, d, target),
        )
        .unwrap();
        assert!(ok);
        assert_eq!(misses, 1);
        let marker_503 = cache
            .join(&key_503.debug_file)
            .join(&key_503.debug_id)
            .join(format!("{}.miss", key_503.filename));
        assert!(
            !marker_503.exists(),
            "transient 503 must not write a .miss marker"
        );

        let key_404 = make_key("missing");
        let (ok, misses) = fetch_symbol_keys_with(
            std::slice::from_ref(&key_404),
            &cache,
            &["https://s1.example"],
            |server, key, d, target| download_with_curl_bin(&curl_404, server, key, d, target),
        )
        .unwrap();
        assert!(ok);
        assert_eq!(misses, 1);
        let marker_404 = cache
            .join(&key_404.debug_file)
            .join(&key_404.debug_id)
            .join(format!("{}.miss", key_404.filename));
        assert!(marker_404.is_file(), "404 must write a .miss marker");
    }
}
