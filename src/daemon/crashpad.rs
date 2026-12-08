//! Chromium Crashpad report directories, watched with inotify.

use anyhow::{Context, Result};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use super::Event;
use crate::db::Source;

pub(super) fn spawn(tx: Sender<Event>) {
    thread::Builder::new()
        .name("mend-crashpad".into())
        .spawn(move || {
            let roots = [
                crate::paths::xdg_config_home(),
                crate::paths::home_dir().join(".var/app"),
            ];
            let daemon_start = SystemTime::now();
            let mut seen = HashSet::new();
            let mut seen_order = VecDeque::new();
            let mut delay = Duration::from_secs(1);
            loop {
                let started = Instant::now();
                match watch_crashpad(&tx, &roots, daemon_start, &mut seen, &mut seen_order) {
                    Ok(()) => eprintln!("mend: Crashpad watcher stopped unexpectedly"),
                    Err(error) => eprintln!("mend: Crashpad watcher: {error:#}"),
                }
                if started.elapsed() > Duration::from_secs(60) {
                    delay = Duration::from_secs(1);
                }
                thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_secs(60));
            }
        })
        .ok();
}

const INITIAL_WATCH_RETRY_DELAY: Duration = Duration::from_secs(1);
const MAX_WATCH_RETRY_DELAY: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy)]
struct WatchRetry {
    next_attempt: Instant,
    delay: Duration,
}

trait WatchAdder {
    fn add_watch(
        &mut self,
        dir: &Path,
        mask: inotify::WatchMask,
    ) -> std::io::Result<inotify::WatchDescriptor>;
}

impl WatchAdder for inotify::Inotify {
    fn add_watch(
        &mut self,
        dir: &Path,
        mask: inotify::WatchMask,
    ) -> std::io::Result<inotify::WatchDescriptor> {
        self.watches().add(dir, mask)
    }
}

fn is_retryable_watch_error(error: &std::io::Error) -> bool {
    !matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

fn schedule_watch_retry(
    retries: &mut HashMap<PathBuf, WatchRetry>,
    dir: PathBuf,
    now: Instant,
    delay: Duration,
) {
    retries.entry(dir).or_insert(WatchRetry {
        next_attempt: now + delay,
        delay,
    });
}

fn should_restart_watcher(
    watch_paths: &HashMap<inotify::WatchDescriptor, Vec<PathBuf>>,
    retries: &HashMap<PathBuf, WatchRetry>,
) -> bool {
    watch_paths.is_empty() && retries.is_empty()
}

fn next_retry_timeout_ms(retries: &HashMap<PathBuf, WatchRetry>, now: Instant) -> libc::c_int {
    let Some(earliest) = retries.values().map(|r| r.next_attempt).min() else {
        return -1;
    };
    let remaining = earliest.saturating_duration_since(now);
    let ms = remaining.as_millis();
    if ms == 0 && earliest > now {
        1
    } else {
        ms.min(libc::c_int::MAX as u128) as libc::c_int
    }
}

fn watch_crashpad(
    tx: &Sender<Event>,
    roots: &[PathBuf],
    daemon_start: SystemTime,
    seen: &mut HashSet<String>,
    seen_order: &mut VecDeque<String>,
) -> Result<()> {
    let mut watcher = inotify::Inotify::init().context("initialize inotify")?;
    let mut watched = HashSet::<PathBuf>::new();
    let mut watch_paths = HashMap::<inotify::WatchDescriptor, Vec<PathBuf>>::new();
    let mut retries = HashMap::<PathBuf, WatchRetry>::new();
    let mut sink = DumpSink {
        tx,
        daemon_start,
        seen,
        seen_order,
    };
    let now = Instant::now();
    for root in roots.iter().filter(|root| root.is_dir()) {
        add_crashpad_watches_with_retries(
            &mut watcher,
            root,
            roots,
            &mut watched,
            &mut watch_paths,
            Some(&mut retries),
            now,
            INITIAL_WATCH_RETRY_DELAY,
            Some(&mut sink),
        );
    }
    if should_restart_watcher(&watch_paths, &retries) {
        anyhow::bail!("no Crashpad configuration roots exist");
    }
    let mut buf = [0u8; 4096];
    loop {
        let timeout_ms = next_retry_timeout_ms(&retries, Instant::now());
        let mut pollfd = libc::pollfd {
            fd: watcher.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pollfd` points to one valid `libc::pollfd` entry for the call.
        let rc = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("poll inotify fd");
        }
        if rc > 0 && (pollfd.revents & libc::POLLIN) != 0 {
            match watcher.read_events(&mut buf) {
                Ok(events) => {
                    for event in events {
                        handle_inotify_event_with_retries(
                            &mut watcher,
                            &event,
                            roots,
                            &mut watched,
                            &mut watch_paths,
                            Some(&mut retries),
                            &mut sink,
                        );
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(err) => return Err(err).context("read inotify events"),
            }
        }
        retry_due_watches(
            &mut watcher,
            roots,
            &mut watched,
            &mut watch_paths,
            &mut retries,
            Some(&mut sink),
            Instant::now(),
        );
        if should_restart_watcher(&watch_paths, &retries) {
            anyhow::bail!("no active Crashpad watches or retries remain");
        }
    }
}

fn retry_due_watches<W: WatchAdder>(
    watcher: &mut W,
    roots: &[PathBuf],
    watched: &mut HashSet<PathBuf>,
    watch_paths: &mut HashMap<inotify::WatchDescriptor, Vec<PathBuf>>,
    retries: &mut HashMap<PathBuf, WatchRetry>,
    mut sink: Option<&mut DumpSink<'_>>,
    now: Instant,
) {
    let due: Vec<(PathBuf, Duration)> = retries
        .iter()
        .filter(|&(_, retry)| retry.next_attempt <= now)
        .map(|(dir, retry)| (dir.clone(), retry.delay))
        .collect();
    for (dir, prev_delay) in due {
        retries.remove(&dir);
        if !dir.is_dir() || watched.contains(&dir) {
            continue;
        }
        let next_delay = (prev_delay * 2).min(MAX_WATCH_RETRY_DELAY);
        add_crashpad_watches_with_retries(
            watcher,
            &dir,
            roots,
            watched,
            watch_paths,
            Some(retries),
            now,
            next_delay,
            sink.as_deref_mut(),
        );
    }
}

struct DumpSink<'a> {
    tx: &'a Sender<Event>,
    daemon_start: SystemTime,
    seen: &'a mut HashSet<String>,
    seen_order: &'a mut VecDeque<String>,
}

impl DumpSink<'_> {
    fn maybe_emit(&mut self, path: &Path) {
        self.maybe_emit_inner(path, false);
    }

    /// Initial-scan emission requires stronger completion proof (no active
    /// writer and intact MDMP structure when applicable) so an in-progress dump
    /// stays provisional and never consumes a later `CLOSE_WRITE` or `MOVED_TO`.
    fn maybe_emit_initial_scan(&mut self, path: &Path) {
        self.maybe_emit_inner(path, true);
    }

    fn maybe_emit_inner(&mut self, path: &Path, initial_scan: bool) {
        if !is_dump_candidate(path) || path.parent().is_some_and(is_staging_dump_dir) {
            return;
        }
        let Some(event) = crashpad_event(path, self.daemon_start) else {
            return;
        };
        let Some(bundle) = event.bundle_path.as_deref() else {
            return;
        };
        let Some(stem) = Path::new(bundle).file_stem() else {
            return;
        };
        let key = stem.to_string_lossy().into_owned();
        if self.seen.contains(&key) {
            return;
        }
        if file_has_active_writer(path) {
            return;
        }
        if initial_scan && !mdmp_structure_complete(path) {
            return;
        }
        if !stable_nonempty_file(path) {
            return;
        }
        if file_has_active_writer(path) || (initial_scan && !mdmp_structure_complete(path)) {
            return;
        }
        if remember_crashpad_report(key, self.seen, self.seen_order) {
            let _ = self.tx.send(event);
        }
    }
}

/// Checks via a transient Linux read lease (`F_SETLEASE(F_RDLCK)`) whether any
/// process currently holds `path` open for writing. `EAGAIN` confirms an active
/// writer; unsupported filesystems return `false` so callers fall back to size
/// stability and structure validation.
fn file_has_active_writer(path: &Path) -> bool {
    use std::os::unix::fs::OpenOptionsExt;

    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    else {
        return false;
    };
    let fd = file.as_raw_fd();

    // Direct any transient lease-break SIGIO strictly to this thread and block
    // it for the microseconds the probe runs so SIGIO can never kill the daemon.
    // Linux ABI (<asm-generic/fcntl.h>): F_SETOWN_EX = 15, F_OWNER_TID = 0.
    const F_SETOWN_EX: libc::c_int = 15;
    const F_OWNER_TID: libc::c_int = 0;
    #[repr(C)]
    struct FOwnerEx {
        r#type: libc::c_int,
        pid: libc::pid_t,
    }

    // SAFETY: `gettid` syscall takes no pointers; `FOwnerEx` and `sigset_t`
    // are valid stack values for the duration of the libc calls.
    unsafe {
        let tid = libc::syscall(libc::SYS_gettid) as libc::pid_t;
        let owner = FOwnerEx {
            r#type: F_OWNER_TID,
            pid: tid,
        };
        let _ = libc::fcntl(fd, F_SETOWN_EX, &owner);

        let mut sigio_set: libc::sigset_t = std::mem::zeroed();
        let mut old_set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut sigio_set);
        libc::sigaddset(&mut sigio_set, libc::SIGIO);
        let masked = libc::pthread_sigmask(libc::SIG_BLOCK, &sigio_set, &mut old_set) == 0;
        let was_blocked = masked && libc::sigismember(&old_set, libc::SIGIO) == 1;

        let rc = libc::fcntl(fd, libc::F_SETLEASE, libc::F_RDLCK);
        let mut active_writer = false;
        if rc == 0 {
            let _ = libc::fcntl(fd, libc::F_SETLEASE, libc::F_UNLCK);
        } else if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
            active_writer = true;
        }
        drop(file);

        if masked {
            if !was_blocked {
                let zero = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                };
                if libc::sigtimedwait(&sigio_set, std::ptr::null_mut(), &zero) == libc::SIGIO {
                    active_writer = true;
                }
            }
            let _ = libc::pthread_sigmask(libc::SIG_SETMASK, &old_set, std::ptr::null_mut());
        }
        active_writer
    }
}

/// For real minidump files (`MDMP` magic), confirms that the 32-byte header,
/// stream directory, and every stream extent fit within the current file size.
fn mdmp_structure_complete(path: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};

    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let Ok(file_len) = file.metadata().map(|m| m.len()) else {
        return false;
    };
    if file_len == 0 {
        return false;
    }
    let mut header = [0u8; 32];
    let mut read_len = 0usize;
    while read_len < header.len() {
        match file.read(&mut header[read_len..]) {
            Ok(0) => break,
            Ok(n) => read_len += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    if read_len < 4 || &header[..4] != b"MDMP" {
        return true;
    }
    if read_len < 32 {
        return false;
    }
    let stream_count = u32::from_le_bytes(header[8..12].try_into().unwrap()) as u64;
    let stream_dir_rva = u32::from_le_bytes(header[12..16].try_into().unwrap()) as u64;
    if stream_count == 0 || stream_count > 4096 {
        return false;
    }
    let Some(dir_bytes_len) = stream_count.checked_mul(12) else {
        return false;
    };
    let Some(dir_end) = stream_dir_rva.checked_add(dir_bytes_len) else {
        return false;
    };
    if dir_end > file_len {
        return false;
    }
    if file.seek(SeekFrom::Start(stream_dir_rva)).is_err() {
        return false;
    }
    let mut dir_buf = vec![0u8; dir_bytes_len as usize];
    if file.read_exact(&mut dir_buf).is_err() {
        return false;
    }
    for entry in dir_buf.as_chunks::<12>().0 {
        let data_size = u32::from_le_bytes(entry[4..8].try_into().unwrap()) as u64;
        let rva = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as u64;
        if data_size > 0 {
            let Some(end) = rva.checked_add(data_size) else {
                return false;
            };
            if end > file_len {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
fn handle_inotify_event(
    watcher: &mut inotify::Inotify,
    event: &inotify::Event<&std::ffi::OsStr>,
    roots: &[PathBuf],
    watched: &mut HashSet<PathBuf>,
    watch_paths: &mut HashMap<inotify::WatchDescriptor, Vec<PathBuf>>,
    sink: &mut DumpSink<'_>,
) {
    handle_inotify_event_with_retries(watcher, event, roots, watched, watch_paths, None, sink);
}

fn handle_inotify_event_with_retries(
    watcher: &mut inotify::Inotify,
    event: &inotify::Event<&std::ffi::OsStr>,
    roots: &[PathBuf],
    watched: &mut HashSet<PathBuf>,
    watch_paths: &mut HashMap<inotify::WatchDescriptor, Vec<PathBuf>>,
    mut retries: Option<&mut HashMap<PathBuf, WatchRetry>>,
    sink: &mut DumpSink<'_>,
) {
    if event.mask.contains(inotify::EventMask::IGNORED) {
        if let Some(old_paths) = watch_paths.remove(&event.wd) {
            for old_path in old_paths {
                watched.remove(&old_path);
            }
        }
        return;
    }
    if event.mask.intersects(
        inotify::EventMask::CREATE | inotify::EventMask::MOVED_TO | inotify::EventMask::CLOSE_WRITE,
    ) && let Some(name) = event.name
    {
        let Some(bases) = watch_paths.get(&event.wd).cloned() else {
            return;
        };
        for base in bases {
            let path = base.join(name);
            if path.is_dir() {
                add_crashpad_watches_with_retries(
                    watcher,
                    &path,
                    roots,
                    watched,
                    watch_paths,
                    retries.as_deref_mut(),
                    Instant::now(),
                    INITIAL_WATCH_RETRY_DELAY,
                    Some(sink),
                );
            } else if event
                .mask
                .intersects(inotify::EventMask::CLOSE_WRITE | inotify::EventMask::MOVED_TO)
            {
                sink.maybe_emit(&path);
            }
        }
    }
}

fn remember_crashpad_report(
    key: String,
    seen: &mut HashSet<String>,
    seen_order: &mut VecDeque<String>,
) -> bool {
    if !seen.insert(key.clone()) {
        return false;
    }
    seen_order.push_back(key);
    if seen_order.len() > 4096
        && let Some(old) = seen_order.pop_front()
    {
        seen.remove(&old);
    }
    true
}

fn stable_nonempty_file(path: &Path) -> bool {
    stable_nonempty_file_with(path, Duration::from_millis(50), 3)
}

fn stable_nonempty_file_with(path: &Path, interval: Duration, max_retries: usize) -> bool {
    let Ok(mut prev) = path.metadata().map(|m| m.len()) else {
        return false;
    };
    for _ in 0..=max_retries {
        thread::sleep(interval);
        let Ok(curr) = path.metadata().map(|m| m.len()) else {
            return false;
        };
        if curr > 0 && curr == prev {
            return true;
        }
        prev = curr;
    }
    false
}

fn is_dump_candidate(path: &Path) -> bool {
    path.extension().is_some_and(|e| e == "dmp")
}

fn is_dump_leaf(dir: &Path) -> bool {
    matches!(
        dir.file_name().and_then(|n| n.to_str()),
        Some("pending" | "completed" | "new")
    ) && dir.parent().is_some_and(|parent| {
        matches!(
            parent.file_name().and_then(|n| n.to_str()),
            Some("Crashpad" | "Crash Reports")
        )
    })
}

fn watch_mask_for_dir(dir: &Path) -> inotify::WatchMask {
    if is_dump_leaf(dir) {
        inotify::WatchMask::CREATE | inotify::WatchMask::MOVED_TO | inotify::WatchMask::CLOSE_WRITE
    } else {
        inotify::WatchMask::CREATE | inotify::WatchMask::MOVED_TO
    }
}

fn crashpad_event(path: &Path, daemon_start: SystemTime) -> Option<Event> {
    if !is_dump_candidate(path) || !path.is_file() {
        return None;
    }
    let modified = path.metadata().ok()?.modified().ok()?;
    if modified + Duration::from_secs(3) < daemon_start {
        return None;
    }
    let app = path
        .ancestors()
        .find(|p| {
            matches!(
                p.file_name().and_then(|n| n.to_str()),
                Some("Crashpad" | "Crash Reports")
            )
        })?
        .parent()?
        .file_name()?
        .to_str()?;
    let mut fields = Map::new();
    fields.insert(
        "COREDUMP_FILENAME".into(),
        Value::String(path.display().to_string()),
    );
    Some(Event {
        source: Source::Crashpad,
        program: app.to_owned(),
        exe: None,
        pid: None,
        signal: None,
        bundle_path: Some(path.display().to_string()),
        uid: Some(crate::util::current_uid()),
        journal_cursor: None,
        fields,
    })
}

fn is_staging_dump_dir(dir: &Path) -> bool {
    is_dump_leaf(dir) && dir.file_name().and_then(|n| n.to_str()) == Some("new")
}

#[cfg(test)]
fn add_crashpad_watches(
    watcher: &mut inotify::Inotify,
    dir: &Path,
    roots: &[PathBuf],
    watched: &mut HashSet<PathBuf>,
    paths: &mut HashMap<inotify::WatchDescriptor, Vec<PathBuf>>,
    sink: Option<&mut DumpSink<'_>>,
) {
    add_crashpad_watches_with_retries(
        watcher,
        dir,
        roots,
        watched,
        paths,
        None,
        Instant::now(),
        INITIAL_WATCH_RETRY_DELAY,
        sink,
    );
}

#[allow(clippy::too_many_arguments)]
fn add_crashpad_watches_with_retries<W: WatchAdder>(
    watcher: &mut W,
    dir: &Path,
    roots: &[PathBuf],
    watched: &mut HashSet<PathBuf>,
    paths: &mut HashMap<inotify::WatchDescriptor, Vec<PathBuf>>,
    mut retries: Option<&mut HashMap<PathBuf, WatchRetry>>,
    now: Instant,
    retry_delay: Duration,
    mut sink: Option<&mut DumpSink<'_>>,
) {
    if !dir.is_dir() {
        return;
    }
    if watched.contains(dir) {
        return;
    }
    let wd = match watcher.add_watch(dir, watch_mask_for_dir(dir)) {
        Ok(wd) => wd,
        Err(error) => {
            eprintln!("mend: Crashpad watch {}: {error}", dir.display());
            if is_retryable_watch_error(&error)
                && let Some(retries) = retries.as_deref_mut()
            {
                schedule_watch_retry(retries, dir.to_path_buf(), now, retry_delay);
            }
            return;
        }
    };
    let dir_buf = dir.to_path_buf();
    let aliases = paths.entry(wd).or_default();
    if !aliases.contains(&dir_buf) {
        aliases.push(dir_buf.clone());
    }
    watched.insert(dir_buf);
    if let Some(retries) = retries.as_deref_mut() {
        retries.remove(dir);
    }
    if is_dump_leaf(dir) {
        // Crashpad writes reports in `new/` before moving them to `pending/` or
        // `completed/`. Leave `new/` provisional on both initial scan and live
        // events so staged files never consume their later publication move.
        if !is_staging_dump_dir(dir)
            && let Some(sink) = sink.as_deref_mut()
        {
            match std::fs::read_dir(dir) {
                Ok(entries) => {
                    for entry in entries {
                        match entry {
                            Ok(entry) => {
                                let p = entry.path();
                                if p.is_file() {
                                    sink.maybe_emit_initial_scan(&p);
                                }
                            }
                            Err(error) => {
                                eprintln!(
                                    "mend: Crashpad read entry in {}: {error}",
                                    dir.display()
                                );
                            }
                        }
                    }
                }
                Err(error) => {
                    eprintln!("mend: Crashpad read {}: {error}", dir.display());
                }
            }
        }
        return;
    }
    if roots.contains(&dir.to_path_buf()) {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) => {
                eprintln!("mend: Crashpad read {}: {error}", dir.display());
                return;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    eprintln!("mend: Crashpad read entry in {}: {error}", dir.display());
                    continue;
                }
            };
            let p = entry.path();
            if p.is_dir() {
                add_crashpad_watches_with_retries(
                    watcher,
                    &p,
                    roots,
                    watched,
                    paths,
                    retries.as_deref_mut(),
                    now,
                    retry_delay,
                    sink.as_deref_mut(),
                );
            }
        }
        return;
    }
    let flatpak_root = crate::paths::home_dir().join(".var/app");
    if dir.parent() == Some(flatpak_root.as_path()) {
        add_crashpad_watches_with_retries(
            watcher,
            &dir.join("config"),
            roots,
            watched,
            paths,
            retries,
            now,
            retry_delay,
            sink,
        );
        return;
    }
    if dir.file_name().is_some_and(|name| name == "config")
        && dir.ancestors().any(|p| p == flatpak_root)
    {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) => {
                eprintln!("mend: Crashpad read {}: {error}", dir.display());
                return;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    eprintln!("mend: Crashpad read entry in {}: {error}", dir.display());
                    continue;
                }
            };
            let app = entry.path();
            if app.is_dir() {
                add_crashpad_watches_with_retries(
                    watcher,
                    &app,
                    roots,
                    watched,
                    paths,
                    retries.as_deref_mut(),
                    now,
                    retry_delay,
                    sink.as_deref_mut(),
                );
            }
        }
        return;
    }
    if dir.file_name().is_some_and(|n| {
        n != "Crashpad" && n != "Crash Reports" && n != "pending" && n != "completed" && n != "new"
    }) {
        for name in ["Crashpad", "Crash Reports"] {
            add_crashpad_watches_with_retries(
                watcher,
                &dir.join(name),
                roots,
                watched,
                paths,
                retries.as_deref_mut(),
                now,
                retry_delay,
                sink.as_deref_mut(),
            );
        }
    }
    if dir
        .file_name()
        .is_some_and(|n| n == "Crashpad" || n == "Crash Reports")
    {
        for name in ["pending", "completed", "new"] {
            add_crashpad_watches_with_retries(
                watcher,
                &dir.join(name),
                roots,
                watched,
                paths,
                retries.as_deref_mut(),
                now,
                retry_delay,
                sink.as_deref_mut(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crashpad_temp_tree_watches_and_reports_dump() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("TestApp/Crashpad/pending");
        std::fs::create_dir_all(&app).unwrap();
        let mut watcher = inotify::Inotify::init().unwrap();
        let mut watched = HashSet::new();
        // Validate the same directory construction and event mask used by the live watcher.
        watcher
            .watches()
            .add(
                &app,
                inotify::WatchMask::CREATE | inotify::WatchMask::MOVED_TO,
            )
            .unwrap();
        std::fs::write(app.join("fake.dmp"), b"dump").unwrap();
        let mut buf = [0u8; 1024];
        let events = watcher.read_events_blocking(&mut buf).unwrap();
        assert!(
            events
                .into_iter()
                .any(|e| e.name.is_some_and(|n| n == "fake.dmp"))
        );
        let dump = app.join("fake.dmp");
        let event = crashpad_event(&dump, SystemTime::now() - Duration::from_secs(1)).unwrap();
        assert_eq!(event.program, "TestApp");
        assert_eq!(event.bundle_path.as_deref(), dump.to_str());
        assert!(crashpad_event(&app.join("fake.dmp.lock"), SystemTime::now()).is_none());
        let stale = app.join("stale.dmp");
        std::fs::write(&stale, b"old dump").unwrap();
        let old_time = SystemTime::now() - Duration::from_secs(10);
        std::fs::File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old_time))
            .unwrap();
        assert!(crashpad_event(&stale, SystemTime::now()).is_none());
        watched.insert(app);
    }

    #[test]
    fn crashpad_report_deduplication_is_bounded() {
        let mut seen = HashSet::new();
        let mut order = VecDeque::new();
        assert!(remember_crashpad_report(
            "uuid".into(),
            &mut seen,
            &mut order
        ));
        assert!(!remember_crashpad_report(
            "uuid".into(),
            &mut seen,
            &mut order
        ));
        for i in 0..4095 {
            assert!(remember_crashpad_report(
                format!("report-{i}"),
                &mut seen,
                &mut order
            ));
        }
        assert_eq!(order.len(), 4096);
        assert!(!remember_crashpad_report(
            "uuid".into(),
            &mut seen,
            &mut order
        ));
        assert!(remember_crashpad_report(
            "report-new".into(),
            &mut seen,
            &mut order
        ));
        assert_eq!(order.len(), 4096);
        assert!(remember_crashpad_report(
            "uuid".into(),
            &mut seen,
            &mut order
        ));
    }

    #[test]
    fn watch_mask_excludes_close_write_on_parents_and_includes_on_leaf_dirs() {
        let parent_mask = inotify::WatchMask::CREATE | inotify::WatchMask::MOVED_TO;
        let leaf_mask = inotify::WatchMask::CREATE
            | inotify::WatchMask::MOVED_TO
            | inotify::WatchMask::CLOSE_WRITE;

        for parent in [
            "/home/user/.config",
            "/home/user/.config/chromium",
            "/home/user/.config/new",
            "/home/user/.var/app",
            "/home/user/.var/app/com.discordapp.Discord",
            "/home/user/.var/app/com.discordapp.Discord/config",
            "/home/user/.config/chromium/Crashpad",
            "/home/user/.config/chromium/Crash Reports",
        ] {
            let mask = watch_mask_for_dir(Path::new(parent));
            assert_eq!(mask, parent_mask, "unexpected mask for parent {parent}");
            assert!(!mask.contains(inotify::WatchMask::CLOSE_WRITE));
        }

        for leaf in [
            "/home/user/.config/chromium/Crashpad/pending",
            "/home/user/.config/chromium/Crashpad/completed",
            "/home/user/.config/chromium/Crashpad/new",
            "/home/user/.config/chromium/Crash Reports/pending",
            "/home/user/.config/chromium/Crash Reports/completed",
            "/home/user/.config/chromium/Crash Reports/new",
            "/home/user/.var/app/com.discordapp.Discord/config/discord/Crashpad/pending",
        ] {
            let mask = watch_mask_for_dir(Path::new(leaf));
            assert_eq!(mask, leaf_mask, "unexpected mask for leaf {leaf}");
            assert!(mask.contains(inotify::WatchMask::CLOSE_WRITE));
        }
    }

    #[test]
    fn dump_candidate_rejects_non_dmp_before_waiting() {
        assert!(is_dump_candidate(Path::new(
            "/home/user/.config/App/Crashpad/pending/1234.dmp"
        )));
        for rejected in [
            "/home/user/.config/App/Crashpad/pending/1234.dmp.lock",
            "/home/user/.config/App/Crashpad/pending/settings.dat",
            "/home/user/.config/App/Crashpad/pending/metadata",
            "/home/user/.config/App/Crashpad/pending/.dmp",
            "/home/user/.config/App/Preferences",
            "/home/user/.config/App/Crashpad/pending/1234.DMP",
        ] {
            assert!(
                !is_dump_candidate(Path::new(rejected)),
                "expected {rejected} to be rejected"
            );
        }
    }

    #[test]
    fn parent_dir_watches_do_not_wake_on_close_write() {
        let tmp = tempfile::tempdir().unwrap();
        let app_dir = tmp.path().join("TestApp");
        let leaf_dir = app_dir.join("Crashpad/pending");
        std::fs::create_dir_all(&leaf_dir).unwrap();
        let prefs = app_dir.join("Preferences");
        let dump = leaf_dir.join("report.dmp");
        std::fs::write(&prefs, b"v1").unwrap();
        std::fs::write(&dump, b"d1").unwrap();

        let mut watcher = inotify::Inotify::init().unwrap();
        let roots = vec![tmp.path().to_path_buf()];
        let mut watched = HashSet::new();
        let mut watch_paths = HashMap::new();
        add_crashpad_watches(
            &mut watcher,
            tmp.path(),
            &roots,
            &mut watched,
            &mut watch_paths,
            None,
        );

        // Overwriting an existing file in the parent app dir must not emit CLOSE_WRITE.
        std::fs::write(&prefs, b"v2").unwrap();
        let mut buf = [0u8; 4096];
        let parent_events: Vec<_> = match watcher.read_events(&mut buf) {
            Ok(events) => events.map(|e| e.name.map(|n| n.to_os_string())).collect(),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Vec::new(),
            Err(err) => panic!("unexpected inotify error: {err}"),
        };
        assert!(
            parent_events.is_empty(),
            "parent dir woke on CLOSE_WRITE: {parent_events:?}"
        );

        // Overwriting a dump in the leaf dir must emit CLOSE_WRITE.
        std::fs::write(&dump, b"d2").unwrap();
        let leaf_events: Vec<_> = watcher
            .read_events(&mut buf)
            .unwrap()
            .filter(|e| e.mask.contains(inotify::EventMask::CLOSE_WRITE))
            .filter_map(|e| e.name.map(|n| n.to_string_lossy().into_owned()))
            .collect();
        assert_eq!(leaf_events, vec!["report.dmp"]);
    }

    #[test]
    fn ignored_event_clears_watch_state_so_recreated_dir_is_rewatched() {
        let tmp = tempfile::tempdir().unwrap();
        let crashpad = tmp.path().join("TestApp/Crashpad");
        let pending = crashpad.join("pending");
        std::fs::create_dir_all(&pending).unwrap();

        let mut watcher = inotify::Inotify::init().unwrap();
        let roots = vec![tmp.path().to_path_buf()];
        let mut watched = HashSet::new();
        let mut watch_paths = HashMap::new();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut seen = HashSet::new();
        let mut seen_order = VecDeque::new();
        let daemon_start = SystemTime::now() - Duration::from_secs(1);
        let mut sink = DumpSink {
            tx: &tx,
            daemon_start,
            seen: &mut seen,
            seen_order: &mut seen_order,
        };
        add_crashpad_watches(
            &mut watcher,
            tmp.path(),
            &roots,
            &mut watched,
            &mut watch_paths,
            Some(&mut sink),
        );
        assert!(watched.contains(&pending));

        // Remove `pending/` and process the kernel's IN_IGNORED event.
        std::fs::remove_dir(&pending).unwrap();
        let mut buf = [0u8; 4096];
        let events = watcher.read_events_blocking(&mut buf).unwrap();
        for event in events {
            handle_inotify_event(
                &mut watcher,
                &event,
                &roots,
                &mut watched,
                &mut watch_paths,
                &mut sink,
            );
        }
        assert!(
            !watched.contains(&pending),
            "IN_IGNORED must remove deleted dir from watched set"
        );
        assert!(!watch_paths.values().flatten().any(|p| p == &pending));

        // Recreate `pending/` and write a dump immediately; CREATE on Crashpad re-watches it
        // and the initial leaf scan picks up the dump created in the race window.
        std::fs::create_dir(&pending).unwrap();
        let dump = pending.join("recreated.dmp");
        std::fs::write(&dump, b"minidump-bytes").unwrap();
        let events = watcher.read_events_blocking(&mut buf).unwrap();
        for event in events {
            handle_inotify_event(
                &mut watcher,
                &event,
                &roots,
                &mut watched,
                &mut watch_paths,
                &mut sink,
            );
        }
        assert!(watched.contains(&pending));
        let received = rx
            .try_recv()
            .expect("expected dump from recreated pending/");
        assert_eq!(received.program, "TestApp");
        assert_eq!(received.bundle_path.as_deref(), dump.to_str());
        assert!(
            rx.try_recv().is_err(),
            "dedupe must prevent emitting the same dump twice"
        );
    }

    #[test]
    fn unknown_watch_descriptor_is_ignored_instead_of_falling_back_to_root() {
        let tmp = tempfile::tempdir().unwrap();
        let app_dir = tmp.path().join("TestApp/Crashpad/pending");
        std::fs::create_dir_all(&app_dir).unwrap();
        // Put a fake dump directly under root[0] with the same filename to verify we never fall back to roots[0].
        let root_dump = tmp.path().join("stale_wd.dmp");
        std::fs::write(&root_dump, b"data").unwrap();

        let mut watcher = inotify::Inotify::init().unwrap();
        let wd = watcher
            .watches()
            .add(&app_dir, inotify::WatchMask::CLOSE_WRITE)
            .unwrap();
        std::fs::write(app_dir.join("stale_wd.dmp"), b"data").unwrap();

        let roots = vec![tmp.path().to_path_buf()];
        let mut watched = HashSet::new();
        // Intentionally omit `wd` from `watch_paths`.
        let mut watch_paths = HashMap::new();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut seen = HashSet::new();
        let mut seen_order = VecDeque::new();
        let mut sink = DumpSink {
            tx: &tx,
            daemon_start: SystemTime::now() - Duration::from_secs(1),
            seen: &mut seen,
            seen_order: &mut seen_order,
        };
        let mut buf = [0u8; 4096];
        let events = watcher.read_events_blocking(&mut buf).unwrap();
        for event in events {
            assert_eq!(event.wd, wd);
            handle_inotify_event(
                &mut watcher,
                &event,
                &roots,
                &mut watched,
                &mut watch_paths,
                &mut sink,
            );
        }
        assert!(rx.try_recv().is_err());
        assert!(watched.is_empty());
    }

    #[test]
    fn add_crashpad_watches_continues_past_unreadable_subdirs_and_scans_leaf_dumps() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let restricted = tmp.path().join("RestrictedApp");
        std::fs::create_dir_all(&restricted).unwrap();
        std::fs::set_permissions(&restricted, std::fs::Permissions::from_mode(0o000)).unwrap();

        let good_leaf = tmp.path().join("GoodApp/Crashpad/pending");
        std::fs::create_dir_all(&good_leaf).unwrap();
        let fresh_dump = good_leaf.join("race-window.dmp");
        std::fs::write(&fresh_dump, b"fresh-minidump").unwrap();

        let mut watcher = inotify::Inotify::init().unwrap();
        let roots = vec![tmp.path().to_path_buf()];
        let mut watched = HashSet::new();
        let mut watch_paths = HashMap::new();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut seen = HashSet::new();
        let mut seen_order = VecDeque::new();
        let mut sink = DumpSink {
            tx: &tx,
            daemon_start: SystemTime::now() - Duration::from_secs(1),
            seen: &mut seen,
            seen_order: &mut seen_order,
        };

        add_crashpad_watches(
            &mut watcher,
            tmp.path(),
            &roots,
            &mut watched,
            &mut watch_paths,
            Some(&mut sink),
        );

        // Restore permissions so tempdir cleanup succeeds.
        let _ = std::fs::set_permissions(&restricted, std::fs::Permissions::from_mode(0o755));

        assert!(watched.contains(&good_leaf));
        let event = rx
            .try_recv()
            .expect("initial leaf scan should emit fresh .dmp");
        assert_eq!(event.program, "GoodApp");
        assert_eq!(event.bundle_path.as_deref(), fresh_dump.to_str());
    }

    #[test]
    fn stable_nonempty_file_retries_while_file_is_growing() {
        use std::io::Write;

        let tmp = tempfile::tempdir().unwrap();
        let empty = tmp.path().join("empty.dmp");
        std::fs::write(&empty, b"").unwrap();
        assert!(!stable_nonempty_file_with(
            &empty,
            Duration::from_millis(5),
            3
        ));

        let growing = tmp.path().join("growing.dmp");
        std::fs::write(&growing, b"part1").unwrap();
        let writer_path = growing.clone();
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(15));
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&writer_path)
                .unwrap();
            file.write_all(b"-part2").unwrap();
            file.flush().unwrap();
            thread::sleep(Duration::from_millis(25));
            file.write_all(b"-part3").unwrap();
            file.flush().unwrap();
        });
        // With 30ms interval and 3 retries (up to 120ms), the file finishes growing and stabilizes.
        assert!(stable_nonempty_file_with(
            &growing,
            Duration::from_millis(30),
            3
        ));
        handle.join().unwrap();
    }

    #[test]
    fn transient_watch_failure_retains_healthy_watches_and_recovers_missed_dumps_on_retry() {
        struct FailOnceWatchAdder {
            inner: inotify::Inotify,
            fail_target: PathBuf,
            failed_once: bool,
        }

        impl WatchAdder for FailOnceWatchAdder {
            fn add_watch(
                &mut self,
                dir: &Path,
                mask: inotify::WatchMask,
            ) -> std::io::Result<inotify::WatchDescriptor> {
                if !self.failed_once && dir == self.fail_target {
                    self.failed_once = true;
                    return Err(std::io::Error::from_raw_os_error(libc::ENOSPC));
                }
                self.inner.watches().add(dir, mask)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let healthy_leaf = tmp.path().join("HealthyApp/Crashpad/pending");
        let flaky_leaf = tmp.path().join("FlakyApp/Crashpad/pending");
        std::fs::create_dir_all(&healthy_leaf).unwrap();
        std::fs::create_dir_all(&flaky_leaf).unwrap();

        let mut watcher = FailOnceWatchAdder {
            inner: inotify::Inotify::init().unwrap(),
            fail_target: flaky_leaf.clone(),
            failed_once: false,
        };
        let roots = vec![tmp.path().to_path_buf()];
        let mut watched = HashSet::new();
        let mut watch_paths = HashMap::new();
        let mut retries = HashMap::new();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut seen = HashSet::new();
        let mut seen_order = VecDeque::new();
        let mut sink = DumpSink {
            tx: &tx,
            daemon_start: SystemTime::now() - Duration::from_secs(1),
            seen: &mut seen,
            seen_order: &mut seen_order,
        };

        let t0 = Instant::now();
        add_crashpad_watches_with_retries(
            &mut watcher,
            tmp.path(),
            &roots,
            &mut watched,
            &mut watch_paths,
            Some(&mut retries),
            t0,
            Duration::from_millis(20),
            Some(&mut sink),
        );

        // Healthy watch is retained; failed leaf is queued for retry.
        assert!(watched.contains(&healthy_leaf));
        assert!(!watched.contains(&flaky_leaf));
        assert!(retries.contains_key(&flaky_leaf));

        // A dump arrives in the failed leaf before the retry runs.
        let missed = flaky_leaf.join("missed-during-enospc.dmp");
        std::fs::write(&missed, b"recovered-dump").unwrap();

        // Retry runs once due: registers watch, clears retry entry, and emits missed dump.
        retry_due_watches(
            &mut watcher,
            &roots,
            &mut watched,
            &mut watch_paths,
            &mut retries,
            Some(&mut sink),
            t0 + Duration::from_millis(25),
        );
        assert!(watched.contains(&healthy_leaf));
        assert!(watched.contains(&flaky_leaf));
        assert!(!retries.contains_key(&flaky_leaf));

        let event = rx
            .try_recv()
            .expect("retry scan should detect dump missed during watch failure");
        assert_eq!(event.program, "FlakyApp");
        assert_eq!(event.bundle_path.as_deref(), missed.to_str());
    }

    #[test]
    fn initial_scan_keeps_open_or_staged_dumps_provisional_until_close_or_move() {
        use std::io::Write;

        let tmp = tempfile::tempdir().unwrap();
        let crashpad = tmp.path().join("Browser/Crashpad");
        let pending = crashpad.join("pending");
        let staging = crashpad.join("new");
        std::fs::create_dir_all(&pending).unwrap();
        std::fs::create_dir_all(&staging).unwrap();

        // 1. An already-complete dump in pending/ (startup recovery).
        let complete = pending.join("already-complete.dmp");
        std::fs::write(&complete, b"complete-bytes").unwrap();

        // 2. An in-progress dump still open for writing in pending/.
        let in_progress = pending.join("in-progress.dmp");
        let mut writer = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&in_progress)
            .unwrap();
        writer.write_all(b"partial-chunk").unwrap();
        writer.flush().unwrap();

        // 3. A staged dump in new/ before Crashpad moves it to pending/.
        let staged_src = staging.join("moved-report.dmp");
        std::fs::write(&staged_src, b"staged-bytes").unwrap();

        // 4. A truncated MDMP header (closed, incomplete stream table).
        let truncated_mdmp = pending.join("truncated.dmp");
        let mut trunc = vec![0u8; 32];
        trunc[..4].copy_from_slice(b"MDMP");
        trunc[8..12].copy_from_slice(&1u32.to_le_bytes()); // 1 stream
        trunc[12..16].copy_from_slice(&64u32.to_le_bytes()); // dir past EOF!
        std::fs::write(&truncated_mdmp, &trunc).unwrap();

        let mut watcher = inotify::Inotify::init().unwrap();
        let roots = vec![tmp.path().to_path_buf()];
        let mut watched = HashSet::new();
        let mut watch_paths = HashMap::new();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut seen = HashSet::new();
        let mut seen_order = VecDeque::new();
        let mut sink = DumpSink {
            tx: &tx,
            daemon_start: SystemTime::now() - Duration::from_secs(1),
            seen: &mut seen,
            seen_order: &mut seen_order,
        };

        add_crashpad_watches(
            &mut watcher,
            tmp.path(),
            &roots,
            &mut watched,
            &mut watch_paths,
            Some(&mut sink),
        );

        // Only the already-complete dump should be emitted during initial scan.
        let first = rx
            .try_recv()
            .expect("startup recovery should emit already-complete dump");
        assert_eq!(first.bundle_path.as_deref(), complete.to_str());
        assert!(
            rx.try_recv().is_err(),
            "incomplete/staged dumps must remain provisional during initial scan"
        );
        assert!(!sink.seen.contains("in-progress"));
        assert!(!sink.seen.contains("moved-report"));
        assert!(!sink.seen.contains("truncated"));

        // Register a live staging file in `new/`, handle its CLOSE_WRITE event,
        // and verify it stays provisional without marking its stem as seen.
        let live_staged_src = staging.join("live-staged.dmp");
        std::fs::write(&live_staged_src, b"live-staged-bytes").unwrap();
        let mut buf = [0u8; 4096];
        let mut saw_staged_close_write = false;
        let staged_deadline = Instant::now() + Duration::from_secs(2);
        while !saw_staged_close_write && Instant::now() < staged_deadline {
            let remaining_ms = staged_deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(200) as libc::c_int;
            let mut pollfd = libc::pollfd {
                fd: watcher.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pollfd` points to one valid `libc::pollfd` entry for the call.
            let rc = unsafe { libc::poll(&mut pollfd, 1, remaining_ms) };
            if rc > 0 && (pollfd.revents & libc::POLLIN) != 0 {
                match watcher.read_events(&mut buf) {
                    Ok(events) => {
                        for event in events {
                            if event.mask.contains(inotify::EventMask::CLOSE_WRITE)
                                && event.name == Some(std::ffi::OsStr::new("live-staged.dmp"))
                            {
                                saw_staged_close_write = true;
                            }
                            handle_inotify_event(
                                &mut watcher,
                                &event,
                                &roots,
                                &mut watched,
                                &mut watch_paths,
                                &mut sink,
                            );
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(err) => panic!("read inotify events: {err}"),
                }
            }
        }
        assert!(
            saw_staged_close_write,
            "expected CLOSE_WRITE event for staged dump in new/"
        );
        assert!(
            rx.try_recv().is_err(),
            "CLOSE_WRITE in new/ staging dir must not emit a provisional dump"
        );
        assert!(
            !sink.seen.contains("live-staged"),
            "CLOSE_WRITE in new/ must not mark stem as seen"
        );

        // Finish writing and close `in-progress.dmp` -> CLOSE_WRITE publishes it.
        writer.write_all(b"-final-chunk").unwrap();
        writer.flush().unwrap();
        drop(writer);

        // Move staged files `new/*.dmp` -> `pending/*.dmp` -> MOVED_TO publishes them.
        let moved_dst = pending.join("moved-report.dmp");
        std::fs::rename(&staged_src, &moved_dst).unwrap();
        let live_moved_dst = pending.join("live-staged.dmp");
        std::fs::rename(&live_staged_src, &live_moved_dst).unwrap();

        let mut expected = vec![
            in_progress.to_string_lossy().into_owned(),
            moved_dst.to_string_lossy().into_owned(),
            live_moved_dst.to_string_lossy().into_owned(),
        ];
        expected.sort();

        // Drain inotify events across batches: under parallel `cargo test`, a
        // concurrent thread's fork/exec can briefly hold an O_CLOEXEC copy of
        // `writer`, delivering `in-progress.dmp`'s CLOSE_WRITE after MOVED_TO.
        let mut published = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while published.len() < expected.len() && Instant::now() < deadline {
            let remaining_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(200) as libc::c_int;
            let mut pollfd = libc::pollfd {
                fd: watcher.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pollfd` points to one valid `libc::pollfd` entry for the call.
            let rc = unsafe { libc::poll(&mut pollfd, 1, remaining_ms) };
            if rc > 0 && (pollfd.revents & libc::POLLIN) != 0 {
                match watcher.read_events(&mut buf) {
                    Ok(events) => {
                        for event in events {
                            handle_inotify_event(
                                &mut watcher,
                                &event,
                                &roots,
                                &mut watched,
                                &mut watch_paths,
                                &mut sink,
                            );
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(err) => panic!("read inotify events: {err}"),
                }
            }
            published
                .extend(std::iter::from_fn(|| rx.try_recv().ok()).filter_map(|e| e.bundle_path));
        }
        if let Ok(events) = watcher.read_events(&mut buf) {
            for event in events {
                handle_inotify_event(
                    &mut watcher,
                    &event,
                    &roots,
                    &mut watched,
                    &mut watch_paths,
                    &mut sink,
                );
            }
        }
        published.extend(std::iter::from_fn(|| rx.try_recv().ok()).filter_map(|e| e.bundle_path));
        published.sort();
        assert_eq!(published, expected);
    }

    #[test]
    fn watcher_restarts_only_when_no_watches_or_retries_remain() {
        let tmp_wd = tempfile::tempdir().unwrap();
        let watcher = inotify::Inotify::init().unwrap();
        let wd = watcher
            .watches()
            .add(tmp_wd.path(), inotify::WatchMask::CREATE)
            .unwrap();
        let mut watch_paths = HashMap::new();
        let mut retries = HashMap::new();
        assert!(should_restart_watcher(&watch_paths, &retries));

        watch_paths.insert(wd.clone(), vec![tmp_wd.path().to_path_buf()]);
        assert!(!should_restart_watcher(&watch_paths, &retries));

        watch_paths.clear();
        schedule_watch_retry(
            &mut retries,
            PathBuf::from("/tmp/b"),
            Instant::now(),
            Duration::from_secs(1),
        );
        assert!(!should_restart_watcher(&watch_paths, &retries));

        watch_paths.insert(wd, vec![tmp_wd.path().to_path_buf()]);
        assert!(!should_restart_watcher(&watch_paths, &retries));

        // Live watcher loop returns instead of blocking forever once all watches
        // disappear and no retries remain.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("config");
        let pending = root.join("TestApp/Crashpad/pending");
        std::fs::create_dir_all(&pending).unwrap();
        std::fs::write(pending.join("startup.dmp"), b"dump").unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let root_for_thread = root.clone();
        let handle = thread::spawn(move || {
            let mut seen = HashSet::new();
            let mut seen_order = VecDeque::new();
            watch_crashpad(
                &tx,
                &[root_for_thread],
                SystemTime::now() - Duration::from_secs(1),
                &mut seen,
                &mut seen_order,
            )
        });

        // Receiving the startup dump confirms watches were registered and the
        // watcher did not bail before entering the poll loop.
        rx.recv_timeout(Duration::from_secs(5))
            .expect("expected startup dump event");
        std::fs::remove_dir_all(&root).unwrap();

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = done_tx.send(handle.join().unwrap());
        });
        let result = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("watcher should return when all watches are gone and no retries remain");
        assert!(result.is_err());
    }

    #[test]
    fn ignored_event_clears_all_path_aliases_for_shared_descriptor_and_recovers() {
        let tmp = tempfile::tempdir().unwrap();
        let real_pending = tmp.path().join("RealApp/Crashpad/pending");
        let alias_parent = tmp.path().join("AliasApp/Crashpad");
        let alias_pending = alias_parent.join("pending");
        std::fs::create_dir_all(&real_pending).unwrap();
        std::fs::create_dir_all(&alias_parent).unwrap();
        std::os::unix::fs::symlink(&real_pending, &alias_pending).unwrap();

        let mut watcher = inotify::Inotify::init().unwrap();
        let roots = vec![tmp.path().to_path_buf()];
        let mut watched = HashSet::new();
        let mut watch_paths = HashMap::new();
        let retries = HashMap::new();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut seen = HashSet::new();
        let mut seen_order = VecDeque::new();
        let mut sink = DumpSink {
            tx: &tx,
            daemon_start: SystemTime::now() - Duration::from_secs(1),
            seen: &mut seen,
            seen_order: &mut seen_order,
        };

        // Register both the real directory and its symlink alias; Linux returns the same wd.
        add_crashpad_watches(
            &mut watcher,
            &real_pending,
            &roots,
            &mut watched,
            &mut watch_paths,
            Some(&mut sink),
        );
        add_crashpad_watches(
            &mut watcher,
            &alias_pending,
            &roots,
            &mut watched,
            &mut watch_paths,
            Some(&mut sink),
        );
        assert_eq!(watch_paths.len(), 1);
        assert_eq!(watch_paths.values().next().unwrap().len(), 2);
        assert!(watched.contains(&real_pending));
        assert!(watched.contains(&alias_pending));
        assert!(!should_restart_watcher(&watch_paths, &retries));

        // Remove the target directory and process IN_IGNORED: both aliases and the wd clear.
        std::fs::remove_dir(&real_pending).unwrap();
        let mut buf = [0u8; 4096];
        let events = watcher.read_events_blocking(&mut buf).unwrap();
        for event in events {
            handle_inotify_event(
                &mut watcher,
                &event,
                &roots,
                &mut watched,
                &mut watch_paths,
                &mut sink,
            );
        }
        assert!(watch_paths.is_empty());
        assert!(!watched.contains(&real_pending));
        assert!(!watched.contains(&alias_pending));
        assert!(should_restart_watcher(&watch_paths, &retries));

        // Recreate target dir; both aliases can be registered again cleanly.
        std::fs::create_dir(&real_pending).unwrap();
        let recovered = real_pending.join("recovered.dmp");
        std::fs::write(&recovered, b"minidump-bytes").unwrap();
        add_crashpad_watches(
            &mut watcher,
            &real_pending,
            &roots,
            &mut watched,
            &mut watch_paths,
            Some(&mut sink),
        );
        add_crashpad_watches(
            &mut watcher,
            &alias_pending,
            &roots,
            &mut watched,
            &mut watch_paths,
            Some(&mut sink),
        );
        assert_eq!(watch_paths.len(), 1);
        assert!(watched.contains(&real_pending));
        assert!(watched.contains(&alias_pending));
        let event = rx
            .try_recv()
            .expect("re-registering cleared alias should detect recovered dump");
        assert_eq!(event.bundle_path.as_deref(), recovered.to_str());
        assert!(rx.try_recv().is_err(), "shared dump must emit only once");
    }
}
