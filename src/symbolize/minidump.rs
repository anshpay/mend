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
    task::{Context as TaskContext, Poll, Waker},
    time::{Duration, SystemTime},
};

const MAX_SYMBOLS: usize = 20;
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
    let servers: Vec<_> = urls
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let mut misses = 0;
    for key in keys {
        let dir = cache.join(&key.debug_file).join(&key.debug_id);
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("create symbol cache directory {}", dir.display()))?;
        let target = dir.join(&key.filename);
        if target.is_file() {
            continue;
        }
        let marker = dir.join(format!("{}.miss", key.filename));
        if marker_is_fresh(&marker) {
            misses += 1;
            continue;
        }
        let mut found = false;
        let mut offline = false;
        for server in &servers {
            let url = symbol_url(server, &key);
            let temp =
                tempfile::NamedTempFile::new_in(&dir).context("create temporary symbol file")?;
            let result = Command::new("curl")
                .args([
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--location",
                    "--max-time",
                    "15",
                    "--max-filesize",
                    MAX_SYMBOL_BYTES,
                    "-o",
                ])
                .arg(temp.path())
                .arg(&url)
                .output();
            match result {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok((false, misses));
                }
                Err(error) => return Err(error).context("run curl"),
                Ok(output) if output.status.success() && temp.path().metadata()?.len() > 0 => {
                    temp.persist(&target)
                        .context("atomically install downloaded symbols")?;
                    found = true;
                    break;
                }
                // curl exits 22 for an HTTP error (e.g. 404): the server has no
                // symbols. Anything else (offline, timeout) may succeed later.
                Ok(output) if output.status.code() == Some(22) => {}
                Ok(_) => offline = true,
            }
        }
        if !found {
            if !offline {
                std::fs::write(&marker, []).context("write symbol miss marker")?;
            }
            misses += 1;
        }
    }
    Ok((true, misses))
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
}
