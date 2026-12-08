//! Garbage collection for stale work dirs, old crash artifacts, expired symbol
//! miss markers, and unreferenced backups.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::{Duration, SystemTime};
use std::{fs, io};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

const WORK_MAX_AGE: Duration = Duration::from_secs(60 * 60);
const MISS_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const SECS_PER_DAY: u64 = 24 * 60 * 60;

/// Advisory `flock(2)` guard released automatically on drop.
#[derive(Debug)]
pub(crate) struct LockGuard {
    _file: fs::File,
}

fn acquire_lock(lock_path: &Path) -> Result<LockGuard> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)
        .with_context(|| format!("open lock file {}", lock_path.display()))?;
    loop {
        // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(LockGuard { _file: file });
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err).with_context(|| format!("lock {}", lock_path.display()));
    }
}

/// Exclusive advisory lock coordinating backup creation/reuse and patch manifest
/// publication with `mend gc` backup pruning.
pub(crate) fn lock_backups(data_dir: &Path) -> Result<LockGuard> {
    acquire_lock(&data_dir.join(".backups.lock"))
}

/// Exclusive advisory lock coordinating bundle creation/refresh (`mend debug`)
/// with `mend gc` bundle pruning.
pub(crate) fn lock_bundles(data_dir: &Path) -> Result<LockGuard> {
    acquire_lock(&data_dir.join(".bundles.lock"))
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct GcReport {
    pub work_dirs_removed: usize,
    pub bundles_removed: usize,
    pub stderr_removed: usize,
    pub reports_removed: usize,
    pub symbol_misses_removed: usize,
    pub backups_removed: usize,
    pub bytes_reclaimed: u64,
    pub dry_run: bool,
}

impl GcReport {
    fn total_removed(&self) -> usize {
        self.work_dirs_removed
            + self.bundles_removed
            + self.stderr_removed
            + self.reports_removed
            + self.symbol_misses_removed
            + self.backups_removed
    }
}

pub fn run(days: u64, dry_run: bool, json: bool) -> Result<()> {
    let report = run_in(&crate::paths::data_dir(), days, dry_run)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    let verb = if report.dry_run {
        "Would reclaim"
    } else {
        "Reclaimed"
    };
    let suffix = if report.dry_run { " (dry run)" } else { "" };
    if report.total_removed() == 0 {
        println!("Nothing to clean up{suffix}.");
        return Ok(());
    }
    println!("{verb} {}{suffix}:", format_bytes(report.bytes_reclaimed));
    println!("  work dirs:     {}", report.work_dirs_removed);
    println!("  bundles:       {}", report.bundles_removed);
    println!("  stderr logs:   {}", report.stderr_removed);
    println!("  node reports:  {}", report.reports_removed);
    println!("  symbol misses: {}", report.symbol_misses_removed);
    println!("  backups:       {}", report.backups_removed);
    Ok(())
}

pub fn run_in(data_dir: &Path, days: u64, dry_run: bool) -> Result<GcReport> {
    let now = SystemTime::now();
    let max_age = Duration::from_secs(days.saturating_mul(SECS_PER_DAY));
    let mut report = GcReport {
        dry_run,
        ..GcReport::default()
    };

    prune_work_dirs(&data_dir.join("work"), now, dry_run, &mut report)?;
    prune_aged_entries(
        &data_dir.join("bundles"),
        now,
        max_age,
        true,
        Some(data_dir),
        dry_run,
        &mut report.bundles_removed,
        &mut report.bytes_reclaimed,
    )?;
    prune_aged_entries(
        &data_dir.join("stderr"),
        now,
        max_age,
        false,
        None,
        dry_run,
        &mut report.stderr_removed,
        &mut report.bytes_reclaimed,
    )?;
    prune_aged_entries(
        &data_dir.join("reports"),
        now,
        max_age,
        false,
        None,
        dry_run,
        &mut report.reports_removed,
        &mut report.bytes_reclaimed,
    )?;
    prune_symbol_misses(&data_dir.join("cache/symbols"), now, dry_run, &mut report)?;
    prune_unreferenced_backups(
        data_dir,
        &data_dir.join("patches"),
        &data_dir.join("backups"),
        now,
        max_age,
        dry_run,
        &mut report,
    )?;

    Ok(report)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorkEntryState {
    LivePid,
    Cleanable,
    Recent,
}

/// Classify a single `work/` entry using GC's exact eligibility rules so
/// `mend doctor` and `mend gc` agree on which entries GC can remove.
pub(crate) fn classify_work_entry(path: &Path, now: SystemTime) -> Result<Option<WorkEntryState>> {
    let name = path.file_name().and_then(|n| n.to_str());
    match name.map(check_pid_prefix) {
        Some(PidPrefixState::Alive) => Ok(Some(WorkEntryState::LivePid)),
        Some(PidPrefixState::Dead) => Ok(Some(WorkEntryState::Cleanable)),
        Some(PidPrefixState::None) | None => match is_older_than(path, now, WORK_MAX_AGE)? {
            Some(true) => Ok(Some(WorkEntryState::Cleanable)),
            Some(false) => Ok(Some(WorkEntryState::Recent)),
            None => Ok(None),
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PidPrefixState {
    Alive,
    Dead,
    None,
}

fn prune_work_dirs(
    work_dir: &Path,
    now: SystemTime,
    dry_run: bool,
    report: &mut GcReport,
) -> Result<()> {
    let entries = match fs::read_dir(work_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).with_context(|| format!("read {}", work_dir.display())),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("read {}", work_dir.display())),
        };
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("stat {}", path.display())),
        };
        if !matches!(
            classify_work_entry(&path, now)?,
            Some(WorkEntryState::Cleanable)
        ) {
            continue;
        }
        let size = entry_size(&path, &file_type)?;
        if !dry_run && !remove_entry(&path, &file_type)? {
            continue;
        }
        report.work_dirs_removed += 1;
        report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(size);
    }
    Ok(())
}

/// `fresh_work_dir` names directories `<pid>-<nanos>-<attempt>`.
/// Parse the PID prefix first so live processes are never pruned regardless of
/// age, while dead PIDs (ESRCH) are pruned immediately.
fn check_pid_prefix(name: &str) -> PidPrefixState {
    let Some((pid_str, _)) = name.split_once('-') else {
        return PidPrefixState::None;
    };
    let Ok(pid) = pid_str.parse::<libc::pid_t>() else {
        return PidPrefixState::None;
    };
    if pid <= 0 {
        return PidPrefixState::None;
    }
    // SAFETY: kill(pid, 0) sends no signal; it only checks process existence.
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        return PidPrefixState::Alive;
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(libc::ESRCH) => PidPrefixState::Dead,
        Some(libc::EPERM) => PidPrefixState::Alive,
        _ => PidPrefixState::Alive,
    }
}

#[allow(clippy::too_many_arguments)]
fn prune_aged_entries(
    dir: &Path,
    now: SystemTime,
    max_age: Duration,
    recursive_mtime: bool,
    bundle_lock_dir: Option<&Path>,
    dry_run: bool,
    removed_count: &mut usize,
    bytes_reclaimed: &mut u64,
) -> Result<()> {
    prune_aged_entries_with_hook(
        dir,
        now,
        max_age,
        recursive_mtime,
        bundle_lock_dir,
        dry_run,
        removed_count,
        bytes_reclaimed,
        |_| {},
    )
}

#[allow(clippy::too_many_arguments)]
fn prune_aged_entries_with_hook(
    dir: &Path,
    now: SystemTime,
    max_age: Duration,
    recursive_mtime: bool,
    bundle_lock_dir: Option<&Path>,
    dry_run: bool,
    removed_count: &mut usize,
    bytes_reclaimed: &mut u64,
    mut before_recheck: impl FnMut(&Path),
) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).with_context(|| format!("read {}", dir.display())),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("read {}", dir.display())),
        };
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("stat {}", path.display())),
        };
        let older = if recursive_mtime {
            is_older_than_recursive(&path, now, max_age)?
        } else {
            is_older_than(&path, now, max_age)?
        };
        let Some(true) = older else {
            continue;
        };
        let size = entry_size(&path, &file_type)?;
        if !dry_run {
            before_recheck(&path);
            let _bundle_lock = match bundle_lock_dir {
                Some(data_dir) => Some(lock_bundles(data_dir)?),
                None => None,
            };
            // Re-check age immediately before removal (and under the bundle lock
            // when pruning bundles) so an entry refreshed after the initial scan
            // is not deleted based on a stale mtime.
            let check_now = SystemTime::now();
            let still_older = if recursive_mtime {
                is_older_than_recursive(&path, check_now, max_age)?
            } else {
                is_older_than(&path, check_now, max_age)?
            };
            let Some(true) = still_older else {
                continue;
            };
            if !remove_entry(&path, &file_type)? {
                continue;
            }
        }
        *removed_count += 1;
        *bytes_reclaimed = bytes_reclaimed.saturating_add(size);
    }
    Ok(())
}

fn prune_symbol_misses(
    dir: &Path,
    now: SystemTime,
    dry_run: bool,
    report: &mut GcReport,
) -> Result<()> {
    prune_symbol_misses_dir(dir, now, dry_run, report)?;
    Ok(())
}

fn prune_symbol_misses_dir(
    dir: &Path,
    now: SystemTime,
    dry_run: bool,
    report: &mut GcReport,
) -> Result<bool> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err).with_context(|| format!("read {}", dir.display())),
    };
    let mut removed_any = false;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("read {}", dir.display())),
        };
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("stat {}", path.display())),
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            let child_removed = prune_symbol_misses_dir(&path, now, dry_run, report)?;
            if !dry_run
                && (child_removed || matches!(is_older_than(&path, now, MISS_MAX_AGE)?, Some(true)))
                && try_remove_empty_dir(&path)?
            {
                removed_any = true;
            }
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        let is_miss = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.ends_with(".miss"));
        if !is_miss {
            continue;
        }
        let Some(true) = is_older_than(&path, now, MISS_MAX_AGE)? else {
            continue;
        };
        let size = match fs::symlink_metadata(&path) {
            Ok(meta) => meta.len(),
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("stat {}", path.display())),
        };
        if !dry_run {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err).with_context(|| format!("remove {}", path.display())),
            }
        }
        removed_any = true;
        report.symbol_misses_removed += 1;
        report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(size);
    }
    Ok(removed_any)
}

fn try_remove_empty_dir(path: &Path) -> Result<bool> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(true),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::DirectoryNotEmpty
                    | io::ErrorKind::AlreadyExists
            ) =>
        {
            Ok(false)
        }
        Err(err) => Err(err).with_context(|| format!("remove empty dir {}", path.display())),
    }
}

#[derive(Debug, Deserialize)]
struct PatchMetaHashes {
    kind: crate::db::PatchKind,
    #[serde(default)]
    files: Vec<PatchFileHashes>,
}

#[derive(Debug, Deserialize)]
struct PatchFileHashes {
    #[serde(default)]
    original_sha256: String,
    #[serde(default)]
    patched_sha256: String,
}

fn collect_referenced_backup_hashes(
    data_dir: &Path,
    patches_dir: &Path,
) -> Result<HashSet<String>> {
    let db_path = data_dir.join("mend.db");
    let recorded_patches: HashMap<String, crate::db::PatchKind> =
        match crate::db::open_readonly_at(&db_path).with_context(|| {
            format!(
                "open {} (refusing to prune backups without recorded patch metadata)",
                db_path.display()
            )
        })? {
            Some(conn) => crate::db::list_patches(&conn)
                .with_context(|| {
                    format!(
                        "list patches from {} (refusing to prune backups)",
                        db_path.display()
                    )
                })?
                .into_iter()
                .map(|row| (row.id, row.kind))
                .collect(),
            None => HashMap::new(),
        };

    let mut hashes = HashSet::new();
    let mut verified_patches = HashSet::new();
    let pkg_entries = match fs::read_dir(patches_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(missing) = recorded_patches.keys().min() {
                anyhow::bail!(
                    "recorded patch {missing} is missing {} (refusing to prune backups)",
                    patches_dir.join(missing).join("meta.toml").display()
                );
            }
            return Ok(hashes);
        }
        Err(err) => return Err(err).with_context(|| format!("read {}", patches_dir.display())),
    };
    for pkg_entry in pkg_entries {
        let pkg_entry = match pkg_entry {
            Ok(entry) => entry,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("read {}", patches_dir.display())),
        };
        let pkg_type = match pkg_entry.file_type() {
            Ok(ft) => ft,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(err).with_context(|| format!("stat {}", pkg_entry.path().display()));
            }
        };
        if !pkg_type.is_dir() || pkg_entry.file_name() == ".git" {
            continue;
        }
        let patch_entries = match fs::read_dir(pkg_entry.path()) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(err).with_context(|| format!("read {}", pkg_entry.path().display()));
            }
        };
        for patch_entry in patch_entries {
            let patch_entry = match patch_entry {
                Ok(entry) => entry,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("read {}", pkg_entry.path().display()));
                }
            };
            let patch_type = match patch_entry.file_type() {
                Ok(ft) => ft,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("stat {}", patch_entry.path().display()));
                }
            };
            if !patch_type.is_dir() {
                continue;
            }
            let patch_id = pkg_entry
                .file_name()
                .to_str()
                .zip(patch_entry.file_name().to_str())
                .map(|(pkg, name)| format!("{pkg}/{name}"));
            let meta_path = patch_entry.path().join("meta.toml");
            let text = match fs::read_to_string(&meta_path) {
                Ok(text) => text,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if let Some(id) = patch_id.as_deref()
                        && recorded_patches.contains_key(id)
                    {
                        anyhow::bail!(
                            "recorded patch {id} is missing {} (refusing to prune backups)",
                            meta_path.display()
                        );
                    }
                    continue;
                }
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "read {} (refusing to prune backups without full patch metadata)",
                            meta_path.display()
                        )
                    });
                }
            };
            let meta: PatchMetaHashes = toml::from_str(&text).with_context(|| {
                format!(
                    "parse {} (refusing to prune backups without valid patch metadata)",
                    meta_path.display()
                )
            })?;
            if let Some(id) = patch_id.as_deref()
                && let Some(&recorded_kind) = recorded_patches.get(id)
            {
                ensure!(
                    meta.kind == recorded_kind,
                    "recorded patch {id} has kind {recorded_kind} in database, but {} declares kind {} (refusing to prune backups)",
                    meta_path.display(),
                    meta.kind
                );
            }
            if meta.kind == crate::db::PatchKind::File {
                ensure!(
                    !meta.files.is_empty(),
                    "file patch manifest {} has no file entries (refusing to prune backups)",
                    meta_path.display()
                );
                for file in &meta.files {
                    ensure!(
                        !file.original_sha256.trim().is_empty(),
                        "file patch manifest {} is missing original_sha256 (refusing to prune backups)",
                        meta_path.display()
                    );
                    ensure!(
                        !file.patched_sha256.trim().is_empty(),
                        "file patch manifest {} is missing patched_sha256 (refusing to prune backups)",
                        meta_path.display()
                    );
                }
            }
            for file in meta.files {
                if !file.original_sha256.is_empty() {
                    hashes.insert(file.original_sha256);
                }
                if !file.patched_sha256.is_empty() {
                    hashes.insert(file.patched_sha256);
                }
            }
            if let Some(id) = patch_id {
                verified_patches.insert(id);
            }
        }
    }
    if let Some(missing) = recorded_patches
        .keys()
        .filter(|id| !verified_patches.contains(*id))
        .min()
    {
        anyhow::bail!(
            "recorded patch {missing} is missing {} (refusing to prune backups)",
            patches_dir.join(missing).join("meta.toml").display()
        );
    }
    Ok(hashes)
}

fn prune_unreferenced_backups(
    data_dir: &Path,
    patches_dir: &Path,
    backups_dir: &Path,
    now: SystemTime,
    max_age: Duration,
    dry_run: bool,
    report: &mut GcReport,
) -> Result<()> {
    prune_unreferenced_backups_with_hook(
        data_dir,
        patches_dir,
        backups_dir,
        now,
        max_age,
        dry_run,
        report,
        || {},
        || {},
    )
}

#[allow(clippy::too_many_arguments)]
fn prune_unreferenced_backups_with_hook(
    data_dir: &Path,
    patches_dir: &Path,
    backups_dir: &Path,
    now: SystemTime,
    max_age: Duration,
    dry_run: bool,
    report: &mut GcReport,
    before_lock: impl FnOnce(),
    after_lock: impl FnOnce(),
) -> Result<()> {
    match fs::symlink_metadata(backups_dir) {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).with_context(|| format!("stat {}", backups_dir.display())),
    }
    let _backup_lock = if dry_run {
        None
    } else {
        before_lock();
        let guard = lock_backups(data_dir)?;
        after_lock();
        Some(guard)
    };
    let entries = match fs::read_dir(backups_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).with_context(|| format!("read {}", backups_dir.display())),
    };
    let referenced = collect_referenced_backup_hashes(data_dir, patches_dir)?;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("read {}", backups_dir.display())),
        };
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("stat {}", path.display())),
        };
        if !file_type.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if referenced.contains(&name) {
            continue;
        }
        let Some(true) = is_older_than(&path, now, max_age)? else {
            continue;
        };
        let size = match fs::symlink_metadata(&path) {
            Ok(meta) => meta.len(),
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("stat {}", path.display())),
        };
        if !dry_run {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err).with_context(|| format!("remove {}", path.display())),
            }
        }
        report.backups_removed += 1;
        report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(size);
    }
    Ok(())
}

fn newest_mtime_recursive(path: &Path) -> io::Result<SystemTime> {
    let meta = fs::symlink_metadata(path)?;
    let mut newest = meta.modified()?;
    if meta.file_type().is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            match newest_mtime_recursive(&entry.path()) {
                Ok(child_mtime) => {
                    if child_mtime > newest {
                        newest = child_mtime;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            }
        }
    }
    Ok(newest)
}

fn is_older_than(path: &Path, now: SystemTime, max_age: Duration) -> Result<Option<bool>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("stat {}", path.display())),
    };
    let modified = meta
        .modified()
        .with_context(|| format!("read mtime for {}", path.display()))?;
    Ok(Some(
        now.duration_since(modified).is_ok_and(|age| age >= max_age),
    ))
}

fn is_older_than_recursive(
    path: &Path,
    now: SystemTime,
    max_age: Duration,
) -> Result<Option<bool>> {
    let modified = match newest_mtime_recursive(path) {
        Ok(mtime) => mtime,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("read mtime for {}", path.display())),
    };
    Ok(Some(
        now.duration_since(modified).is_ok_and(|age| age >= max_age),
    ))
}

fn entry_size(path: &Path, file_type: &fs::FileType) -> Result<u64> {
    if file_type.is_symlink() || file_type.is_file() {
        return match fs::symlink_metadata(path) {
            Ok(meta) => Ok(meta.len()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(err) => Err(err).with_context(|| format!("stat {}", path.display())),
        };
    }
    if file_type.is_dir() {
        let entries = match fs::read_dir(path) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(err) => return Err(err).with_context(|| format!("read {}", path.display())),
        };
        let mut total = 0u64;
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err).with_context(|| format!("read {}", path.display())),
            };
            let ty = match entry.file_type() {
                Ok(ty) => ty,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(err).with_context(|| format!("stat {}", entry.path().display()));
                }
            };
            total = total.saturating_add(entry_size(&entry.path(), &ty)?);
        }
        return Ok(total);
    }
    Ok(0)
}

fn remove_entry(path: &Path, file_type: &fs::FileType) -> Result<bool> {
    let res = if file_type.is_dir() && !file_type.is_symlink() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    match res {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("remove {}", path.display())),
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::time::UNIX_EPOCH;

    fn set_mtime_ago(path: &Path, age: Duration) {
        let target = SystemTime::now()
            .checked_sub(age)
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap();
        let ts = libc::timespec {
            tv_sec: target.as_secs() as libc::time_t,
            tv_nsec: target.subsec_nanos() as libc::c_long,
        };
        let times = [ts, ts];
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: c_path is NUL-terminated and times holds 2 valid timespecs.
        let rc = unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                c_path.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        assert_eq!(rc, 0, "utimensat failed for {}", path.display());
    }

    fn write_patch_meta(data_dir: &Path, pkg: &str, name: &str, orig: &str, patched: &str) {
        let dir = data_dir.join("patches").join(pkg).join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("meta.toml"),
            format!(
                "package = \"{pkg}\"\n\
                 version = \"1.0\"\n\
                 kind = \"file\"\n\
                 created = 1\n\
                 \n\
                 [[files]]\n\
                 path = \"/usr/share/{pkg}/app.js\"\n\
                 original_sha256 = \"{orig}\"\n\
                 patched_sha256 = \"{patched}\"\n\
                 mode = 420\n"
            ),
        )
        .unwrap();
    }

    #[test]
    fn prunes_stale_artifacts_while_preserving_fresh_files_and_referenced_backups() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();

        let old_40d = Duration::from_secs(40 * SECS_PER_DAY);
        let fresh_5d = Duration::from_secs(5 * SECS_PER_DAY);
        let old_2h = Duration::from_secs(2 * 3600);
        let old_26h = Duration::from_secs(26 * 3600);
        let fresh_1h = Duration::from_secs(3600);

        // 1. Work dirs: one >1h old (pruned), one fresh (kept).
        let old_work = data.join("work/old-work");
        fs::create_dir_all(&old_work).unwrap();
        fs::write(old_work.join("tmp.bin"), vec![1u8; 100]).unwrap();
        set_mtime_ago(&old_work, old_2h);

        let fresh_work = data.join("work/fresh-work");
        fs::create_dir_all(&fresh_work).unwrap();
        fs::write(fresh_work.join("active.bin"), vec![2u8; 50]).unwrap();

        // 2. Bundles: one 40d old (pruned), one 5d old (kept).
        let old_bundle = data.join("bundles/1");
        fs::create_dir_all(&old_bundle).unwrap();
        let old_bundle_md = old_bundle.join("crash.md");
        fs::write(&old_bundle_md, vec![b'a'; 200]).unwrap();
        set_mtime_ago(&old_bundle_md, old_40d);
        set_mtime_ago(&old_bundle, old_40d);

        let fresh_bundle = data.join("bundles/2");
        fs::create_dir_all(&fresh_bundle).unwrap();
        let fresh_bundle_md = fresh_bundle.join("crash.md");
        fs::write(&fresh_bundle_md, vec![b'b'; 80]).unwrap();
        set_mtime_ago(&fresh_bundle_md, fresh_5d);
        set_mtime_ago(&fresh_bundle, fresh_5d);

        // 3. Stderr logs: one 40d old (pruned), one 5d old (kept).
        fs::create_dir_all(data.join("stderr")).unwrap();
        let old_stderr = data.join("stderr/100-app-1.log");
        fs::write(&old_stderr, vec![b'e'; 300]).unwrap();
        set_mtime_ago(&old_stderr, old_40d);

        let fresh_stderr = data.join("stderr/200-app-2.log");
        fs::write(&fresh_stderr, vec![b'f'; 60]).unwrap();
        set_mtime_ago(&fresh_stderr, fresh_5d);

        // 4. Node reports: one 40d old (pruned), one fresh (kept).
        fs::create_dir_all(data.join("reports")).unwrap();
        let old_report = data.join("reports/report.old.json");
        fs::write(&old_report, vec![b'r'; 400]).unwrap();
        set_mtime_ago(&old_report, old_40d);

        let fresh_report = data.join("reports/report.new.json");
        fs::write(&fresh_report, vec![b'n'; 70]).unwrap();

        // 5. Symbol cache: expired .miss (pruned), fresh .miss (kept), old .sym (kept).
        let sym_dir = data.join("cache/symbols/libfoo.so/ABCD1234");
        fs::create_dir_all(&sym_dir).unwrap();
        let expired_miss = sym_dir.join("libfoo.so.sym.miss");
        fs::write(&expired_miss, b"miss").unwrap();
        set_mtime_ago(&expired_miss, old_26h);

        let fresh_miss = sym_dir.join("other.sym.miss");
        fs::write(&fresh_miss, b"miss").unwrap();
        set_mtime_ago(&fresh_miss, fresh_1h);

        let old_sym = sym_dir.join("libfoo.so.sym");
        fs::write(&old_sym, vec![b's'; 900]).unwrap();
        set_mtime_ago(&old_sym, old_40d);

        // 6. Backups:
        //    - ref_orig (referenced as original_sha256 by active/disabled patch, 40d old) -> KEPT
        //    - ref_patched (referenced as patched_sha256 by another patch, 40d old) -> KEPT
        //    - unref_old (unreferenced, 40d old) -> PRUNED
        //    - unref_fresh (unreferenced, 5d old) -> KEPT
        write_patch_meta(data, "pkg-a", "active-fix", "hash_orig_a", "hash_patched_a");
        write_patch_meta(
            data,
            "pkg-b",
            "disabled-fix",
            "hash_orig_b",
            "hash_patched_b",
        );

        let backups_dir = data.join("backups");
        fs::create_dir_all(&backups_dir).unwrap();
        let ref_orig = backups_dir.join("hash_orig_a");
        fs::write(&ref_orig, vec![b'o'; 500]).unwrap();
        set_mtime_ago(&ref_orig, old_40d);

        let ref_disabled_patched = backups_dir.join("hash_patched_b");
        fs::write(&ref_disabled_patched, vec![b'p'; 500]).unwrap();
        set_mtime_ago(&ref_disabled_patched, old_40d);

        let unref_old = backups_dir.join("hash_orphan_old");
        fs::write(&unref_old, vec![b'u'; 555]).unwrap();
        set_mtime_ago(&unref_old, old_40d);

        let unref_fresh = backups_dir.join("hash_orphan_fresh");
        fs::write(&unref_fresh, vec![b'v'; 222]).unwrap();
        set_mtime_ago(&unref_fresh, fresh_5d);

        let expected_bytes = 100 + 200 + 300 + 400 + 4 + 555;

        // First run in dry-run mode: counts match, NOTHING is deleted.
        let dry = run_in(data, 30, true).unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.work_dirs_removed, 1);
        assert_eq!(dry.bundles_removed, 1);
        assert_eq!(dry.stderr_removed, 1);
        assert_eq!(dry.reports_removed, 1);
        assert_eq!(dry.symbol_misses_removed, 1);
        assert_eq!(dry.backups_removed, 1);
        assert_eq!(dry.bytes_reclaimed, expected_bytes);

        assert!(old_work.exists());
        assert!(old_bundle.exists());
        assert!(old_stderr.exists());
        assert!(old_report.exists());
        assert!(expired_miss.exists());
        assert!(unref_old.exists());

        // Real GC run: removes only the eligible items.
        let real = run_in(data, 30, false).unwrap();
        assert!(!real.dry_run);
        assert_eq!(real.work_dirs_removed, 1);
        assert_eq!(real.bundles_removed, 1);
        assert_eq!(real.stderr_removed, 1);
        assert_eq!(real.reports_removed, 1);
        assert_eq!(real.symbol_misses_removed, 1);
        assert_eq!(real.backups_removed, 1);
        assert_eq!(real.bytes_reclaimed, expected_bytes);

        // Pruned items are gone.
        assert!(!old_work.exists());
        assert!(!old_bundle.exists());
        assert!(!old_stderr.exists());
        assert!(!old_report.exists());
        assert!(!expired_miss.exists());
        assert!(!unref_old.exists());

        // Fresh items, cached .sym files, and ALL referenced backups are preserved.
        assert!(fresh_work.exists());
        assert!(fresh_bundle.exists());
        assert!(fresh_stderr.exists());
        assert!(fresh_report.exists());
        assert!(fresh_miss.exists());
        assert!(old_sym.exists());
        assert!(ref_orig.exists());
        assert!(ref_disabled_patched.exists());
        assert!(unref_fresh.exists());

        // A second GC pass is a no-op.
        let second = run_in(data, 30, false).unwrap();
        assert_eq!(second.total_removed(), 0);
        assert_eq!(second.bytes_reclaimed, 0);
    }

    #[test]
    fn refuses_to_prune_backups_if_patch_metadata_is_corrupted() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();

        let bad_patch = data.join("patches/broken/fix");
        fs::create_dir_all(&bad_patch).unwrap();
        fs::write(bad_patch.join("meta.toml"), "not = [valid toml").unwrap();

        let backups_dir = data.join("backups");
        fs::create_dir_all(&backups_dir).unwrap();
        let backup = backups_dir.join("some_hash");
        fs::write(&backup, b"precious").unwrap();
        set_mtime_ago(&backup, Duration::from_secs(90 * SECS_PER_DAY));

        let err = run_in(data, 30, false).unwrap_err();
        assert!(err.to_string().contains("meta.toml"));
        assert!(backup.exists());
    }

    #[test]
    fn handles_empty_or_nonexistent_data_dir_gracefully() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("does-not-exist");
        let report = run_in(&missing, 30, false).unwrap();
        assert_eq!(report, GcReport::default());
    }

    #[test]
    fn preserves_live_pid_work_dir_even_when_old_and_prunes_dead_pid() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let old_10h = Duration::from_secs(10 * 3600);

        // Live PID with a very old mtime must NEVER be pruned.
        let live_pid = std::process::id();
        let live_work = data.join(format!("work/{live_pid}-12345-0"));
        fs::create_dir_all(&live_work).unwrap();
        let live_file = live_work.join("active.bin");
        fs::write(&live_file, b"still-running").unwrap();
        set_mtime_ago(&live_file, old_10h);
        set_mtime_ago(&live_work, old_10h);

        // Spawn and reap a short-lived process to get a dead PID returning ESRCH.
        let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
        let dead_pid = child.id();
        let _ = child.wait().unwrap();
        assert_eq!(
            check_pid_prefix(&format!("{dead_pid}-0-0")),
            PidPrefixState::Dead
        );
        let dead_work = data.join(format!("work/{dead_pid}-99999-0"));
        fs::create_dir_all(&dead_work).unwrap();
        fs::write(dead_work.join("leftover.bin"), vec![1u8; 42]).unwrap();

        // Work dir without a PID prefix falls back to WORK_MAX_AGE.
        let non_pid_old = data.join("work/manual-stale");
        fs::create_dir_all(&non_pid_old).unwrap();
        fs::write(non_pid_old.join("x"), vec![2u8; 10]).unwrap();
        set_mtime_ago(&non_pid_old, old_10h);

        let non_pid_fresh = data.join("work/manual-fresh");
        fs::create_dir_all(&non_pid_fresh).unwrap();
        fs::write(non_pid_fresh.join("y"), vec![3u8; 10]).unwrap();

        let report = run_in(data, 30, false).unwrap();
        assert_eq!(report.work_dirs_removed, 2);
        assert_eq!(report.bytes_reclaimed, 52);
        assert!(live_work.exists(), "live PID work dir must not be pruned");
        assert!(live_file.exists());
        assert!(!dead_work.exists(), "dead PID work dir should be pruned");
        assert!(!non_pid_old.exists());
        assert!(non_pid_fresh.exists());
    }

    #[test]
    fn preserves_bundle_when_nested_file_was_updated_in_place() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let old_40d = Duration::from_secs(40 * SECS_PER_DAY);

        // Bundle dir itself has an old mtime, but crash.md inside was freshly overwritten
        // (simulating `mend debug --fix` overwriting crash.md in place).
        let active_bundle = data.join("bundles/10");
        let active_nested = active_bundle.join("sub");
        fs::create_dir_all(&active_nested).unwrap();
        let nested_old = active_nested.join("old.txt");
        fs::write(&nested_old, b"old").unwrap();
        let refreshed_md = active_bundle.join("crash.md");
        fs::write(&refreshed_md, b"freshly updated").unwrap();
        set_mtime_ago(&nested_old, old_40d);
        set_mtime_ago(&active_nested, old_40d);
        set_mtime_ago(&active_bundle, old_40d);

        // Bundle whose directory AND all descendants are 40 days old IS pruned.
        let stale_bundle = data.join("bundles/11");
        fs::create_dir_all(&stale_bundle).unwrap();
        let stale_md = stale_bundle.join("crash.md");
        fs::write(&stale_md, vec![b'x'; 75]).unwrap();
        set_mtime_ago(&stale_md, old_40d);
        set_mtime_ago(&stale_bundle, old_40d);

        let report = run_in(data, 30, false).unwrap();
        assert_eq!(report.bundles_removed, 1);
        assert_eq!(report.bytes_reclaimed, 75);
        assert!(active_bundle.exists());
        assert!(refreshed_md.exists());
        assert!(!stale_bundle.exists());
    }

    #[test]
    fn cleans_up_empty_symbol_cache_directories_after_pruning_misses() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let old_26h = Duration::from_secs(26 * 3600);
        let old_40d = Duration::from_secs(40 * SECS_PER_DAY);

        let empty_leaf = data.join("cache/symbols/libempty.so/DEAD1234");
        fs::create_dir_all(&empty_leaf).unwrap();
        let expired_only = empty_leaf.join("libempty.so.sym.miss");
        fs::write(&expired_only, b"miss").unwrap();
        set_mtime_ago(&expired_only, old_26h);

        let kept_leaf = data.join("cache/symbols/libkept.so/BEEF5678");
        fs::create_dir_all(&kept_leaf).unwrap();
        let kept_expired = kept_leaf.join("libkept.so.sym.miss");
        fs::write(&kept_expired, b"miss").unwrap();
        set_mtime_ago(&kept_expired, old_26h);
        let kept_sym = kept_leaf.join("libkept.so.sym");
        fs::write(&kept_sym, b"real-symbols").unwrap();
        set_mtime_ago(&kept_sym, old_40d);

        // Dry run must NOT remove directories or files.
        let dry = run_in(data, 30, true).unwrap();
        assert_eq!(dry.symbol_misses_removed, 2);
        assert!(expired_only.exists());
        assert!(empty_leaf.exists());

        // Real run removes both .miss files and prunes empty leaf + parent dirs.
        let real = run_in(data, 30, false).unwrap();
        assert_eq!(real.symbol_misses_removed, 2);
        assert!(!expired_only.exists());
        assert!(!empty_leaf.exists());
        assert!(!data.join("cache/symbols/libempty.so").exists());
        assert!(!kept_expired.exists());
        assert!(kept_sym.exists());
    }

    #[test]
    fn refuses_to_prune_backups_when_file_patch_manifest_lacks_references_but_allows_override() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let old_90d = Duration::from_secs(90 * SECS_PER_DAY);

        let backups_dir = data.join("backups");
        fs::create_dir_all(&backups_dir).unwrap();
        let backup = backups_dir.join("precious_backup_hash");
        fs::write(&backup, b"original-file").unwrap();
        set_mtime_ago(&backup, old_90d);

        let patch_dir = data.join("patches/app/fix");
        fs::create_dir_all(&patch_dir).unwrap();

        // 1. kind = "file" with no [[files]] entries must fail and preserve backup.
        fs::write(
            patch_dir.join("meta.toml"),
            "package = \"app\"\nversion = \"1.0\"\nkind = \"file\"\ncreated = 1\n",
        )
        .unwrap();
        let err = run_in(data, 30, false).unwrap_err();
        assert!(err.to_string().contains("meta.toml"), "{err:#}");
        assert!(backup.exists());

        // 2. kind = "file" with missing original_sha256 must fail and preserve backup.
        fs::write(
            patch_dir.join("meta.toml"),
            "package = \"app\"\nversion = \"1.0\"\nkind = \"file\"\ncreated = 1\n\n\
             [[files]]\npath = \"/usr/share/app/a.js\"\npatched_sha256 = \"abc\"\n",
        )
        .unwrap();
        let err = run_in(data, 30, false).unwrap_err();
        assert!(err.to_string().contains("original_sha256"), "{err:#}");
        assert!(backup.exists());

        // 3. kind = "file" with missing patched_sha256 must fail and preserve backup.
        fs::write(
            patch_dir.join("meta.toml"),
            "package = \"app\"\nversion = \"1.0\"\nkind = \"file\"\ncreated = 1\n\n\
             [[files]]\npath = \"/usr/share/app/a.js\"\noriginal_sha256 = \"abc\"\n",
        )
        .unwrap();
        let err = run_in(data, 30, false).unwrap_err();
        assert!(err.to_string().contains("patched_sha256"), "{err:#}");
        assert!(backup.exists());

        // 4. Missing kind field must fail and preserve backup.
        fs::write(
            patch_dir.join("meta.toml"),
            "package = \"app\"\nversion = \"1.0\"\ncreated = 1\n",
        )
        .unwrap();
        assert!(run_in(data, 30, false).is_err());
        assert!(backup.exists());

        // 5. kind = "override" omitting [[files]] is valid and allows pruning unreferenced old backups.
        fs::write(
            patch_dir.join("meta.toml"),
            "package = \"app\"\nversion = \"1.0\"\nkind = \"override\"\ncreated = 1\n\
             env = [\"FOO=1\"]\n",
        )
        .unwrap();
        let report = run_in(data, 30, false).unwrap();
        assert_eq!(report.backups_removed, 1);
        assert!(!backup.exists());
    }

    #[test]
    fn recheck_before_remove_preserves_bundle_refreshed_after_initial_check() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let old_40d = Duration::from_secs(40 * SECS_PER_DAY);

        let bundle = data.join("bundles/42");
        fs::create_dir_all(&bundle).unwrap();
        let crash_md = bundle.join("crash.md");
        fs::write(&crash_md, b"old crash bundle").unwrap();
        set_mtime_ago(&crash_md, old_40d);
        set_mtime_ago(&bundle, old_40d);

        let mut removed = 0;
        let mut bytes = 0;
        prune_aged_entries_with_hook(
            &data.join("bundles"),
            SystemTime::now(),
            Duration::from_secs(30 * SECS_PER_DAY),
            true,
            Some(data),
            false,
            &mut removed,
            &mut bytes,
            |path| {
                // Simulate `mend debug --fix` refreshing crash.md right after GC's
                // initial age check and before remove_entry.
                fs::write(path.join("crash.md"), b"refreshed during debug --fix").unwrap();
            },
        )
        .unwrap();

        assert_eq!(removed, 0);
        assert_eq!(bytes, 0);
        assert!(bundle.exists(), "refreshed bundle must not be deleted");
        assert_eq!(
            fs::read_to_string(&crash_md).unwrap(),
            "refreshed during debug --fix"
        );
    }

    #[test]
    fn bundle_lock_coordinates_concurrent_refresh_with_gc() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().to_path_buf();
        let old_40d = Duration::from_secs(40 * SECS_PER_DAY);

        let bundle = data.join("bundles/77");
        fs::create_dir_all(&bundle).unwrap();
        let crash_md = bundle.join("crash.md");
        fs::write(&crash_md, b"aged bundle").unwrap();
        set_mtime_ago(&crash_md, old_40d);
        set_mtime_ago(&bundle, old_40d);

        let guard = lock_bundles(&data).unwrap();
        let data_for_gc = data.clone();
        let gc_thread = std::thread::spawn(move || run_in(&data_for_gc, 30, false).unwrap());

        // Give GC time to start and block on the bundle lock.
        std::thread::sleep(Duration::from_millis(40));
        fs::write(&crash_md, b"freshly rewritten under bundle lock").unwrap();
        drop(guard);

        let report = gc_thread.join().unwrap();
        assert_eq!(report.bundles_removed, 0);
        assert!(bundle.exists());
        assert_eq!(
            fs::read_to_string(&crash_md).unwrap(),
            "freshly rewritten under bundle lock"
        );
    }

    #[test]
    fn backup_lock_coordinates_patch_publication_with_gc_backup_pruning() {
        use std::sync::mpsc;

        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().to_path_buf();
        let old_90d = Duration::from_secs(90 * SECS_PER_DAY);

        let backups_dir = data.join("backups");
        fs::create_dir_all(&backups_dir).unwrap();
        let reused_backup = backups_dir.join("reused_orig_hash");
        fs::write(&reused_backup, b"original-content").unwrap();
        set_mtime_ago(&reused_backup, old_90d);

        // Hold the backup lock (as patch capture will), start GC concurrently, wait
        // deterministically for the worker to reach the lock boundary, publish
        // meta.toml referencing the old backup, then release the lock.
        let guard = lock_backups(&data).unwrap();
        let (attempt_tx, attempt_rx) = mpsc::channel();
        let (acquired_tx, acquired_rx) = mpsc::channel();
        let data_for_gc = data.clone();
        let gc_thread = std::thread::spawn(move || {
            let mut report = GcReport::default();
            prune_unreferenced_backups_with_hook(
                &data_for_gc,
                &data_for_gc.join("patches"),
                &data_for_gc.join("backups"),
                SystemTime::now(),
                Duration::from_secs(30 * SECS_PER_DAY),
                false,
                &mut report,
                move || {
                    attempt_tx.send(()).unwrap();
                },
                move || {
                    acquired_tx.send(()).unwrap();
                },
            )
            .unwrap();
            report
        });

        attempt_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("GC worker should reach backup lock attempt");
        assert!(
            matches!(acquired_rx.try_recv(), Err(mpsc::TryRecvError::Empty)),
            "GC worker must block until backup lock is released"
        );
        write_patch_meta(
            &data,
            "demo",
            "new-fix",
            "reused_orig_hash",
            "new_patched_hash",
        );
        drop(guard);

        acquired_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("GC worker should acquire backup lock after release");
        let report = gc_thread.join().unwrap();
        assert_eq!(report.backups_removed, 0);
        assert!(
            reused_backup.exists(),
            "GC must wait for backup lock and preserve newly referenced backup"
        );
    }

    #[test]
    fn refuses_to_prune_backups_when_recorded_patch_is_missing_manifest_but_cleans_unreferenced() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let old_90d = Duration::from_secs(90 * SECS_PER_DAY);

        let backups_dir = data.join("backups");
        fs::create_dir_all(&backups_dir).unwrap();
        let precious_backup = backups_dir.join("recorded_orig_hash");
        fs::write(&precious_backup, b"original-content").unwrap();
        set_mtime_ago(&precious_backup, old_90d);

        let orphan_backup = backups_dir.join("genuinely_unreferenced_hash");
        fs::write(&orphan_backup, b"orphan-content").unwrap();
        set_mtime_ago(&orphan_backup, old_90d);

        let conn = crate::db::open_at(&data.join("mend.db")).unwrap();
        crate::db::upsert_patch(
            &conn,
            &crate::db::PatchRow {
                id: "demo/fix".into(),
                package: "demo".into(),
                kind: crate::db::PatchKind::File,
                status: crate::db::PatchStatus::Active,
                created: 1,
                order: 1,
                crash_id: None,
            },
        )
        .unwrap();
        drop(conn);

        // 1. Recorded patch whose patch directory does not exist at all -> refuse pruning.
        let err = run_in(data, 30, false).unwrap_err();
        assert!(err.to_string().contains("demo/fix"), "{err:#}");
        assert!(precious_backup.exists());
        assert!(orphan_backup.exists());

        // 2. Recorded patch whose directory exists without meta.toml -> refuse pruning.
        fs::create_dir_all(data.join("patches/demo/fix")).unwrap();
        let err = run_in(data, 30, false).unwrap_err();
        assert!(err.to_string().contains("demo/fix"), "{err:#}");
        assert!(err.to_string().contains("meta.toml"), "{err:#}");
        assert!(precious_backup.exists());
        assert!(orphan_backup.exists());

        // 3. Once the recorded patch has a valid meta.toml, an unrecorded empty dir
        //    does not block GC: referenced backups stay and orphan backups are pruned.
        write_patch_meta(
            data,
            "demo",
            "fix",
            "recorded_orig_hash",
            "recorded_patched_hash",
        );
        fs::create_dir_all(data.join("patches/stale/aborted-dir")).unwrap();
        let report = run_in(data, 30, false).unwrap();
        assert_eq!(report.backups_removed, 1);
        assert!(precious_backup.exists());
        assert!(!orphan_backup.exists());
    }

    #[test]
    fn rejects_recorded_patch_kind_mismatch_and_allows_matching_recorded_override() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let old_90d = Duration::from_secs(90 * SECS_PER_DAY);

        let backups_dir = data.join("backups");
        fs::create_dir_all(&backups_dir).unwrap();
        let precious_backup = backups_dir.join("file_patch_orig_hash");
        fs::write(&precious_backup, b"original-content").unwrap();
        set_mtime_ago(&precious_backup, old_90d);

        let orphan_backup = backups_dir.join("orphan_backup_hash");
        fs::write(&orphan_backup, b"orphan-content").unwrap();
        set_mtime_ago(&orphan_backup, old_90d);

        let conn = crate::db::open_at(&data.join("mend.db")).unwrap();
        crate::db::upsert_patch(
            &conn,
            &crate::db::PatchRow {
                id: "demo/file-fix".into(),
                package: "demo".into(),
                kind: crate::db::PatchKind::File,
                status: crate::db::PatchStatus::Active,
                created: 1,
                order: 1,
                crash_id: None,
            },
        )
        .unwrap();
        crate::db::upsert_patch(
            &conn,
            &crate::db::PatchRow {
                id: "demo/env-override".into(),
                package: "demo".into(),
                kind: crate::db::PatchKind::Override,
                status: crate::db::PatchStatus::Active,
                created: 2,
                order: 2,
                crash_id: None,
            },
        )
        .unwrap();
        drop(conn);

        let file_dir = data.join("patches/demo/file-fix");
        let override_dir = data.join("patches/demo/env-override");
        fs::create_dir_all(&file_dir).unwrap();
        fs::create_dir_all(&override_dir).unwrap();

        // 1. DB records PatchKind::File, but manifest declares kind = "override" (no [[files]])
        //    -> must reject mismatch and keep all backups intact.
        fs::write(
            file_dir.join("meta.toml"),
            "package = \"demo\"\nversion = \"1.0\"\nkind = \"override\"\ncreated = 1\n",
        )
        .unwrap();
        fs::write(
            override_dir.join("meta.toml"),
            "package = \"demo\"\nversion = \"1.0\"\nkind = \"override\"\ncreated = 2\n",
        )
        .unwrap();
        let err = run_in(data, 30, false).unwrap_err();
        assert!(err.to_string().contains("demo/file-fix"), "{err:#}");
        assert!(err.to_string().contains("kind file"), "{err:#}");
        assert!(precious_backup.exists());
        assert!(orphan_backup.exists());

        // 2. Restore valid kind = "file" for demo/file-fix, but mismatch demo/env-override
        //    (DB says Override, manifest says File) -> must reject mismatch and keep backups.
        write_patch_meta(
            data,
            "demo",
            "file-fix",
            "file_patch_orig_hash",
            "file_patch_patched_hash",
        );
        write_patch_meta(
            data,
            "demo",
            "env-override",
            "override_orig_hash",
            "override_patched_hash",
        );
        let err = run_in(data, 30, false).unwrap_err();
        assert!(err.to_string().contains("demo/env-override"), "{err:#}");
        assert!(err.to_string().contains("kind override"), "{err:#}");
        assert!(precious_backup.exists());
        assert!(orphan_backup.exists());

        // 3. Matching recorded override (omitting [[files]]) + matching file patch -> verified,
        //    referenced backup stays, orphan backup is pruned.
        fs::write(
            override_dir.join("meta.toml"),
            "package = \"demo\"\nversion = \"1.0\"\nkind = \"override\"\ncreated = 2\n\
             env = [\"FOO=1\"]\n",
        )
        .unwrap();
        let report = run_in(data, 30, false).unwrap();
        assert_eq!(report.backups_removed, 1);
        assert!(precious_backup.exists());
        assert!(!orphan_backup.exists());
    }
}
