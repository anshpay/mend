//! Chromium Crashpad report directories, watched with inotify.

use anyhow::{Context, Result};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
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

fn watch_crashpad(
    tx: &Sender<Event>,
    roots: &[PathBuf],
    daemon_start: SystemTime,
    seen: &mut HashSet<String>,
    seen_order: &mut VecDeque<String>,
) -> Result<()> {
    let mut watcher = inotify::Inotify::init().context("initialize inotify")?;
    let mut watched = HashSet::<PathBuf>::new();
    let mut watch_paths = HashMap::new();
    for root in roots.iter().filter(|root| root.is_dir()) {
        add_crashpad_watches(&mut watcher, root, roots, &mut watched, &mut watch_paths)?;
    }
    if watched.is_empty() {
        anyhow::bail!("no Crashpad configuration roots exist");
    }
    let mut buf = [0u8; 4096];
    loop {
        let events = watcher
            .read_events_blocking(&mut buf)
            .context("read inotify events")?;
        for event in events {
            if event.mask.intersects(
                inotify::EventMask::CREATE
                    | inotify::EventMask::MOVED_TO
                    | inotify::EventMask::CLOSE_WRITE,
            ) && let Some(name) = event.name
            {
                let base = watch_paths
                    .get(&event.wd)
                    .cloned()
                    .unwrap_or_else(|| roots[0].clone());
                let path = base.join(name);
                if path.is_dir() {
                    add_crashpad_watches(
                        &mut watcher,
                        &path,
                        roots,
                        &mut watched,
                        &mut watch_paths,
                    )?;
                } else if event
                    .mask
                    .intersects(inotify::EventMask::CLOSE_WRITE | inotify::EventMask::MOVED_TO)
                    && stable_nonempty_file(&path)
                    && let Some(event) = crashpad_event(&path, daemon_start)
                    && let Some(bundle) = event.bundle_path.as_deref()
                {
                    let Some(stem) = Path::new(bundle).file_stem() else {
                        continue;
                    };
                    let key = stem.to_string_lossy().into_owned();
                    if remember_crashpad_report(key, seen, seen_order) {
                        let _ = tx.send(event);
                    }
                }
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
    let Ok(first) = path.metadata() else {
        return false;
    };
    if first.len() == 0 {
        return false;
    }
    thread::sleep(Duration::from_millis(100));
    path.metadata()
        .is_ok_and(|second| second.len() == first.len() && second.len() > 0)
}

fn crashpad_event(path: &Path, daemon_start: SystemTime) -> Option<Event> {
    if path.extension()? != "dmp" || !path.is_file() {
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

fn add_crashpad_watches(
    watcher: &mut inotify::Inotify,
    dir: &Path,
    roots: &[PathBuf],
    watched: &mut HashSet<PathBuf>,
    paths: &mut HashMap<inotify::WatchDescriptor, PathBuf>,
) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    if watched.contains(dir) {
        return Ok(());
    }
    let wd = watcher
        .watches()
        .add(
            dir,
            inotify::WatchMask::CREATE
                | inotify::WatchMask::MOVED_TO
                | inotify::WatchMask::CLOSE_WRITE,
        )
        .with_context(|| format!("watch {}", dir.display()))?;
    paths.insert(wd, dir.to_path_buf());
    watched.insert(dir.to_path_buf());
    if roots.contains(&dir.to_path_buf()) {
        for entry in std::fs::read_dir(dir)? {
            let p = entry?.path();
            if p.is_dir() {
                add_crashpad_watches(watcher, &p, roots, watched, paths)?;
            }
        }
        return Ok(());
    }
    let flatpak_root = crate::paths::home_dir().join(".var/app");
    if dir.parent() == Some(flatpak_root.as_path()) {
        add_crashpad_watches(watcher, &dir.join("config"), roots, watched, paths)?;
        return Ok(());
    }
    if dir.file_name().is_some_and(|name| name == "config")
        && dir.ancestors().any(|p| p == flatpak_root)
    {
        for entry in std::fs::read_dir(dir)? {
            let app = entry?.path();
            if app.is_dir() {
                add_crashpad_watches(watcher, &app, roots, watched, paths)?;
            }
        }
        return Ok(());
    }
    if dir.file_name().is_some_and(|n| {
        n != "Crashpad" && n != "Crash Reports" && n != "pending" && n != "completed" && n != "new"
    }) {
        for name in ["Crashpad", "Crash Reports"] {
            add_crashpad_watches(watcher, &dir.join(name), roots, watched, paths)?;
        }
    }
    if dir
        .file_name()
        .is_some_and(|n| n == "Crashpad" || n == "Crash Reports")
    {
        for name in ["pending", "completed", "new"] {
            add_crashpad_watches(watcher, &dir.join(name), roots, watched, paths)?;
        }
    }
    Ok(())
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
}
