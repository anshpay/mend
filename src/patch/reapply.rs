use super::apply::install_staged;
use super::fs_util::ensure_backup;
use super::privileged::validate_privileged_target;
use super::privileged::{diff_is_approved, sha256};
use super::*;
use std::os::unix::fs::PermissionsExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReapplyOutcome {
    Applied,
    AlreadyApplied,
    NeedsRebase,
    SkippedDisabled,
    TargetMissing,
}

impl std::fmt::Display for ReapplyOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Applied => "applied",
            Self::AlreadyApplied => "already-applied",
            Self::NeedsRebase => "needs-rebase",
            Self::SkippedDisabled => "skipped-disabled",
            Self::TargetMissing => "target-missing",
        })
    }
}

pub(super) fn reapply_one(id: &str) -> Result<ReapplyOutcome> {
    let mut meta = store::load_meta(id)?;
    let conn = db::open()?;
    let Some(row) = db::get_patch(&conn, id)? else {
        return Ok(ReapplyOutcome::TargetMissing);
    };
    let rows = db::list_patches(&conn)?;
    if row.status == db::PatchStatus::Disabled {
        db::add_patch_event(
            &conn,
            id,
            Some(&meta.version),
            db::PatchAction::SkippedDisabled,
            None,
        )?;
        return Ok(ReapplyOutcome::SkippedDisabled);
    }
    if meta.kind == db::PatchKind::Override {
        let changed = write_override(&meta)?;
        let result = if changed {
            ReapplyOutcome::Applied
        } else {
            ReapplyOutcome::AlreadyApplied
        };
        db::add_patch_event(
            &conn,
            id,
            Some(&meta.version),
            if changed {
                db::PatchAction::Applied
            } else {
                db::PatchAction::AlreadyApplied
            },
            None,
        )?;
        return Ok(result);
    }
    if meta
        .files
        .iter()
        .any(|file| !Path::new(&file.path).is_file())
    {
        db::add_patch_event(
            &conn,
            id,
            Some(&meta.version),
            db::PatchAction::TargetMissing,
            None,
        )?;
        return Ok(ReapplyOutcome::TargetMissing);
    }
    let mut all_patched = true;
    for file in &meta.files {
        let Some(current) = util::sha256_file(Path::new(&file.path)).ok() else {
            all_patched = false;
            break;
        };
        if current != file.patched_sha256
            && !later_patch_hash_matches(&rows, &row, &file.path, &current)?
        {
            all_patched = false;
            break;
        }
    }
    if all_patched {
        db::add_patch_event(
            &conn,
            id,
            Some(&meta.version),
            db::PatchAction::AlreadyApplied,
            None,
        )?;
        return Ok(ReapplyOutcome::AlreadyApplied);
    }
    let mut all_original = true;
    for f in &meta.files {
        if util::sha256_file(Path::new(&f.path)).ok().as_deref() != Some(&f.original_sha256) {
            all_original = false;
            break;
        }
    }
    if all_original {
        let was_previously_applied = db::patch_events(&conn, id)?
            .iter()
            .any(|event| matches!(event.action, db::PatchAction::Applied));
        apply_diff(id, &meta)?;
        if was_previously_applied {
            db::add_patch_event(
                &conn,
                id,
                Some(&meta.version),
                db::PatchAction::UpdateRemoved,
                Some("target returned to the recorded upstream original"),
            )?;
        }
        db::add_patch_event(
            &conn,
            id,
            Some(&meta.version),
            db::PatchAction::Applied,
            None,
        )?;
        return Ok(ReapplyOutcome::Applied);
    }
    let temp = fresh_work_dir()?;
    for f in &meta.files {
        let path = Path::new(&f.path);
        let current_hash = util::sha256_file(path)?;
        ensure_backup(&fs::read(path)?, &current_hash)?;
        let mirror = temp.join(path.strip_prefix("/")?);
        if f.archive.as_deref() == Some("asar") {
            asar::extract(path, &mirror)?;
        } else {
            fs::create_dir_all(mirror.parent().unwrap())?;
            fs::copy(path, &mirror)?;
        }
    }
    let diff = store::patch_dir(id).join("diff");
    // The per-patch summary reports the outcome; git's own errors are noise.
    let check = Command::new("git")
        .args(["apply", "--check", "--unidiff-zero", "-p1"])
        .arg(&diff)
        .current_dir(&temp)
        .stderr(std::process::Stdio::null())
        .status()?;
    // Only exact (offset-tolerant) applies are automatic. A diff that needs
    // fuzz may land in the wrong place, which in minified bundles is likely,
    // so it waits for `mend rebase` and the user's approval instead.
    if !check.success() {
        let fuzz_hint = Command::new("patch")
            .args(["--dry-run", "--batch", "--fuzz=3", "-p1", "-i"])
            .arg(&diff)
            .current_dir(&temp)
            .output()
            .is_ok_and(|probe| probe.status.success());
        db::set_patch_status(&conn, id, db::PatchStatus::NeedsRebase)?;
        db::add_patch_event(
            &conn,
            id,
            Some(&meta.version),
            db::PatchAction::UpdateConflict,
            Some(if fuzz_hint {
                "patch applies only with fuzz; review with mend rebase"
            } else {
                "patch does not apply to updated files"
            }),
        )?;
        if std::env::var_os("MEND_HOOK_ROOT").is_none() {
            util::notify(
                &format!("{} update broke a patch", meta.package),
                &format!("Run: mend rebase {id}"),
                None,
            );
        }
        return Ok(ReapplyOutcome::NeedsRebase);
    }
    let status = Command::new("git")
        .args(["apply", "--unidiff-zero", "-p1"])
        .arg(&diff)
        .current_dir(&temp)
        .status()?;
    ensure!(status.success(), "staged patch apply failed");
    for f in &mut meta.files {
        let current_hash = util::sha256_file(Path::new(&f.path))?;
        f.original_sha256 = current_hash;
        let mirror = temp.join(Path::new(&f.path).strip_prefix("/")?);
        if f.archive.as_deref() == Some("asar") {
            let packed = temp.join("reapplied.asar");
            asar::pack(&mirror, &packed, Path::new(&f.path))?;
            f.patched_sha256 = util::sha256_file(&packed)?;
        } else {
            f.patched_sha256 = util::sha256_file(&mirror)?;
        }
    }
    meta.version = util::package_version(&meta.package).unwrap_or_else(|| "unknown".into());
    install_staged(id, &meta, &temp)?;
    save_meta(&store::patch_dir(id), &meta)?;
    store::commit(&format!("reapply {id} for {}", meta.version))?;
    db::add_patch_event(
        &conn,
        id,
        Some(&meta.version),
        db::PatchAction::Applied,
        Some("reapplied on updated files"),
    )?;
    db::set_patch_status(&conn, id, db::PatchStatus::Active)?;
    Ok(ReapplyOutcome::Applied)
}

fn later_patch_hash_matches(
    rows: &[db::PatchRow],
    row: &db::PatchRow,
    target: &str,
    current_hash: &str,
) -> Result<bool> {
    for later in rows {
        if later.status != db::PatchStatus::Active || !is_ordered_after(later, row) {
            continue;
        }
        let later_meta = store::load_meta(&later.id)
            .with_context(|| format!("load later ordered patch {}", later.id))?;
        if later_meta
            .files
            .iter()
            .any(|file| file.path == target && file.patched_sha256 == current_hash)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn reapply(pkgs: Vec<String>, stdin: bool, record: Option<String>) -> Result<()> {
    if let Some(path) = record {
        return record_hook_results(Path::new(&path));
    }
    let mut packages = pkgs;
    if stdin {
        packages.extend(io::stdin().lines().map_while(Result::ok));
    }
    let package_filter = packages
        .into_iter()
        .collect::<std::collections::HashSet<_>>();
    if unsafe { libc::geteuid() } == 0 && std::env::var_os("MEND_HOME").is_none() {
        return reapply_for_home_users(&package_filter);
    }
    let conn = db::open()?;
    let mut rows = db::list_patches(&conn)?;
    rows.sort_by(reapply_order);
    for row in rows {
        if !package_filter.is_empty() && !package_filter.contains(&row.package) {
            continue;
        }
        match reapply_one(&row.id) {
            Ok(outcome) => println!("{}: {}", row.id, outcome),
            Err(error) => {
                eprintln!("{}: {error:#}", row.id);
                if let Ok(meta) = store::load_meta(&row.id)
                    && let Ok(conn) = db::open()
                {
                    let _ = db::add_patch_event(
                        &conn,
                        &row.id,
                        Some(&meta.version),
                        db::PatchAction::Failed,
                        Some(&format!("{error:#}")),
                    );
                }
                println!("{}: failed", row.id);
            }
        }
    }
    Ok(())
}

fn reapply_order(a: &db::PatchRow, b: &db::PatchRow) -> std::cmp::Ordering {
    let key = |row: &db::PatchRow| {
        (
            row.package.clone(),
            row.kind != db::PatchKind::Override,
            if row.order == 0 {
                row.created
            } else {
                row.order
            },
            row.created,
            row.id.clone(),
        )
    };
    key(a).cmp(&key(b))
}

pub(super) fn is_ordered_after(candidate: &db::PatchRow, current: &db::PatchRow) -> bool {
    if candidate.package != current.package {
        return false;
    }
    let key = |row: &db::PatchRow| {
        (
            row.kind != db::PatchKind::Override,
            if row.order == 0 {
                row.created
            } else {
                row.order
            },
            row.created,
            row.id.clone(),
        )
    };
    key(candidate) > key(current)
}

pub(super) fn reapply_for_home_users(packages: &std::collections::HashSet<String>) -> Result<()> {
    prepare_system_dir()?;
    let approved_hashes = read_approved_hashes()?;
    let users_file = Path::new("/etc/mend/users");
    let homes = if users_file.is_file() {
        fs::read_to_string(users_file)?
            .lines()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .filter_map(|name| safe_username(name).then(|| user_record(name)).flatten())
            .collect::<Vec<_>>()
    } else {
        fs::read_dir("/home")?
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                safe_username(&name).then(|| user_record(&name)).flatten()
            })
            .collect::<Vec<_>>()
    };
    let executable = std::env::current_exe().context("locate mend executable")?;
    for (username, home, uid, _gid) in homes {
        let data = home.join(".local/share/mend");
        if fs::symlink_metadata(&data)
            .ok()
            .is_none_or(|m| m.uid() != uid || !m.is_dir())
        {
            continue;
        }
        let db_path = data.join("mend.db");
        if fs::symlink_metadata(&db_path)
            .ok()
            .is_none_or(|m| m.uid() != uid || !m.is_file())
        {
            continue;
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = match Connection::open_with_flags(&db_path, flags) {
            Ok(conn) => conn,
            Err(error) => {
                eprintln!("mend: cannot read {username}'s patch database: {error}");
                continue;
            }
        };
        let rows = read_patch_rows_readonly(&conn)?;
        let mut records = Vec::new();
        for row in rows.clone() {
            if !packages.is_empty() && !packages.contains(&row.package) {
                continue;
            }
            if row.status == db::PatchStatus::Disabled {
                records.push(ApplyRecord {
                    patch_id: row.id,
                    version: "unknown".into(),
                    action: db::PatchAction::SkippedDisabled,
                    files: vec![],
                    detail: None,
                });
                continue;
            }
            if validate_id(&row.id).is_err() {
                eprintln!("mend: skipped invalid patch id from {username}'s database");
                continue;
            }
            let patch_dir = data.join("patches").join(&row.id);
            if path_has_symlink_component(&patch_dir.join("meta.toml"))?
                || path_has_symlink_component(&patch_dir.join("diff"))?
            {
                eprintln!("{}: skipped patch with symlinked metadata", row.id);
                records.push(ApplyRecord {
                    patch_id: row.id,
                    version: "unknown".into(),
                    action: db::PatchAction::Failed,
                    files: vec![],
                    detail: Some("symlinked patch metadata".into()),
                });
                continue;
            }
            let patch_metadata = fs::symlink_metadata(&patch_dir);
            let meta_metadata = fs::symlink_metadata(patch_dir.join("meta.toml"));
            let diff_metadata = fs::symlink_metadata(patch_dir.join("diff"));
            if !patch_metadata.is_ok_and(|m| m.is_dir() && m.uid() == uid)
                || !meta_metadata.is_ok_and(|m| m.is_file() && m.uid() == uid)
                || !diff_metadata.is_ok_and(|m| m.is_file() && m.uid() == uid)
            {
                records.push(ApplyRecord {
                    patch_id: row.id,
                    version: "unknown".into(),
                    action: db::PatchAction::Failed,
                    files: vec![],
                    detail: Some("patch metadata is not owned by the patch owner".into()),
                });
                continue;
            }
            let meta_text = match fs::read_to_string(patch_dir.join("meta.toml")) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{}: {e}", row.id);
                    records.push(ApplyRecord {
                        patch_id: row.id,
                        version: "unknown".into(),
                        action: db::PatchAction::Failed,
                        files: vec![],
                        detail: Some(format!("cannot read patch metadata: {e}")),
                    });
                    continue;
                }
            };
            let mut meta: Meta = match toml::from_str(&meta_text) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{}: invalid metadata: {e}", row.id);
                    records.push(ApplyRecord {
                        patch_id: row.id,
                        version: "unknown".into(),
                        action: db::PatchAction::Failed,
                        files: vec![],
                        detail: Some(format!("invalid metadata: {e}")),
                    });
                    continue;
                }
            };
            if meta.kind == db::PatchKind::Override {
                records.push(ApplyRecord {
                    patch_id: row.id,
                    version: meta.version,
                    action: db::PatchAction::Applied,
                    files: vec![],
                    detail: None,
                });
                continue;
            }
            if meta.kind != db::PatchKind::File {
                records.push(ApplyRecord {
                    patch_id: row.id,
                    version: meta.version,
                    action: db::PatchAction::Failed,
                    files: vec![],
                    detail: Some("unsupported patch kind".into()),
                });
                continue;
            }
            let target_error = meta.files.iter().find_map(|file| {
                let target = Path::new(&file.path);
                if !target.exists() {
                    return Some((true, "target is missing".to_owned()));
                }
                validate_privileged_target(target)
                    .err()
                    .map(|error| (false, format!("unsafe target: {error:#}")))
            });
            if let Some((missing, detail)) = target_error {
                records.push(ApplyRecord {
                    patch_id: row.id,
                    version: meta.version,
                    action: if missing {
                        db::PatchAction::TargetMissing
                    } else {
                        db::PatchAction::Failed
                    },
                    files: vec![],
                    detail: Some(detail),
                });
                continue;
            }
            let diff = match fs::read(patch_dir.join("diff")) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{}: {e}", row.id);
                    records.push(ApplyRecord {
                        patch_id: row.id,
                        version: meta.version,
                        action: db::PatchAction::Failed,
                        files: vec![],
                        detail: Some(format!("cannot read patch diff: {e}")),
                    });
                    continue;
                }
            };
            let digest = sha256(&diff);
            if !diff_is_approved(&diff, &approved_hashes) {
                eprintln!("{}: unapproved", row.id);
                records.push(ApplyRecord {
                    patch_id: row.id,
                    version: meta.version,
                    action: db::PatchAction::Failed,
                    files: vec![],
                    detail: Some("diff is not approved by root".into()),
                });
                continue;
            }
            let covered_by_later = meta.files.iter().all(|file| {
                let Some(current) = util::sha256_file(Path::new(&file.path)).ok() else {
                    return false;
                };
                current == file.patched_sha256
                    || root_later_patch_hash_matches(&data, &rows, &row, uid, &file.path, &current)
            });
            if covered_by_later {
                records.push(ApplyRecord {
                    patch_id: row.id,
                    version: meta.version,
                    action: db::PatchAction::AlreadyApplied,
                    files: vec![],
                    detail: None,
                });
                continue;
            }
            if meta
                .files
                .iter()
                .any(|file| !Path::new(&file.path).is_file())
            {
                records.push(ApplyRecord {
                    patch_id: row.id,
                    version: meta.version,
                    action: db::PatchAction::TargetMissing,
                    files: vec![],
                    detail: Some("one or more targets are missing".into()),
                });
                continue;
            }
            let all_original = meta.files.iter().all(|file| {
                util::sha256_file(Path::new(&file.path)).ok().as_deref()
                    == Some(&file.original_sha256)
            });
            if all_original && db_patch_was_previously_applied(&conn, &row.id)? {
                records.push(ApplyRecord {
                    patch_id: row.id.clone(),
                    version: meta.version.clone(),
                    action: db::PatchAction::UpdateRemoved,
                    files: vec![],
                    detail: Some("target returned to the recorded upstream original".into()),
                });
            }
            let allowed = meta
                .files
                .iter()
                .map(|f| f.path.clone())
                .collect::<Vec<_>>();
            let archive_kinds = meta
                .files
                .iter()
                .map(|file| file.archive.as_deref())
                .collect::<std::collections::HashSet<_>>();
            if archive_kinds.len() > 1 {
                records.push(ApplyRecord {
                    patch_id: row.id,
                    version: meta.version,
                    action: db::PatchAction::UpdateConflict,
                    files: vec![],
                    detail: Some("patch mixes ASAR and regular file targets".into()),
                });
                continue;
            }
            let archive = archive_kinds.iter().next().copied().flatten();
            let applied = privileged_apply_bytes(&diff, &allowed, archive, false);
            match applied {
                Ok(files) => {
                    for result in &files {
                        if let Some(file) = meta.files.iter_mut().find(|f| f.path == result.path) {
                            file.original_sha256 = result.original_sha256.clone();
                            file.patched_sha256 = result.patched_sha256.clone();
                        }
                    }
                    meta.version =
                        util::package_version(&meta.package).unwrap_or_else(|| "unknown".into());
                    records.push(ApplyRecord {
                        patch_id: row.id,
                        version: meta.version,
                        action: db::PatchAction::Applied,
                        files,
                        detail: Some(format!("approved diff {digest}")),
                    });
                }
                Err(error) => records.push(ApplyRecord {
                    patch_id: row.id,
                    version: meta.version,
                    action: db::PatchAction::UpdateConflict,
                    files: vec![],
                    detail: Some(format!("{error:#}")),
                }),
            }
        }
        if records.is_empty() {
            continue;
        }
        let dir = Path::new("/run");
        let (record_path, mut record_file) = create_temp_file(dir, "record")?;
        serde_json::to_writer(&mut record_file, &records)?;
        record_file.sync_all()?;
        record_file.set_permissions(fs::Permissions::from_mode(0o644))?;
        let status = Command::new("runuser")
            .args(["-u", &username, "--"])
            .arg(&executable)
            .args(["reapply", "--record"])
            .arg(&record_path)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join(".local/share"))
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path=/run/user/{uid}/bus"),
            )
            .status()
            .with_context(|| format!("record reapply results for {username}"))?;
        if !status.success() {
            eprintln!("mend: user-side recording failed for {username}");
        }
        let _ = fs::remove_file(record_path);
    }
    Ok(())
}

fn root_later_patch_hash_matches(
    data: &Path,
    rows: &[db::PatchRow],
    current: &db::PatchRow,
    uid: u32,
    target: &str,
    current_hash: &str,
) -> bool {
    rows.iter().any(|later| {
        if later.status != db::PatchStatus::Active
            || validate_id(&later.id).is_err()
            || !is_ordered_after(later, current)
        {
            return false;
        }
        let patch_dir = data.join("patches").join(&later.id);
        let meta_path = patch_dir.join("meta.toml");
        if path_has_symlink_component(&meta_path).unwrap_or(true) {
            return false;
        }
        let Ok(metadata) = fs::symlink_metadata(&meta_path) else {
            return false;
        };
        let Ok(directory_metadata) = fs::symlink_metadata(&patch_dir) else {
            return false;
        };
        if !metadata.is_file()
            || metadata.uid() != uid
            || !directory_metadata.is_dir()
            || directory_metadata.uid() != uid
        {
            return false;
        }
        fs::read_to_string(meta_path)
            .ok()
            .and_then(|text| toml::from_str::<Meta>(&text).ok())
            .is_some_and(|meta| {
                meta.files
                    .iter()
                    .any(|file| file.path == target && file.patched_sha256 == current_hash)
            })
    })
}

use std::os::unix::fs::MetadataExt;
pub(super) fn user_record(name: &str) -> Option<(String, PathBuf, u32, u32)> {
    let cname = std::ffi::CString::new(name).ok()?;
    let pw = unsafe { libc::getpwnam(cname.as_ptr()) };
    if pw.is_null() {
        return None;
    }
    let pw = unsafe { &*pw };
    let home = PathBuf::from(
        unsafe { std::ffi::CStr::from_ptr(pw.pw_dir) }
            .to_string_lossy()
            .into_owned(),
    );
    let uid = pw.pw_uid;
    let gid = pw.pw_gid;
    if !home.is_dir() || fs::metadata(&home).ok()?.uid() != uid {
        return None;
    }
    Some((name.to_owned(), home, uid, gid))
}
pub(super) fn read_patch_rows_readonly(conn: &Connection) -> Result<Vec<db::PatchRow>> {
    let schema: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    // patch_order arrived with the fourth migration.
    let query = if schema >= 4 {
        "SELECT id, package, kind, status, created, crash_id, patch_order FROM patches ORDER BY package, CASE WHEN kind = 'override' THEN 0 ELSE 1 END, patch_order, created, id"
    } else {
        "SELECT id, package, kind, status, created, crash_id, created FROM patches ORDER BY package, CASE WHEN kind = 'override' THEN 0 ELSE 1 END, created, id"
    };
    let mut stmt = conn.prepare(query)?;
    let rows = stmt.query_map([], |r| {
        Ok(db::PatchRow {
            id: r.get(0)?,
            package: r.get(1)?,
            kind: r.get(2)?,
            status: r.get(3)?,
            created: r.get(4)?,
            crash_id: r.get(5)?,
            order: r.get(6)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

fn db_patch_was_previously_applied(conn: &Connection, id: &str) -> Result<bool> {
    Ok(db::patch_events(conn, id)?
        .iter()
        .any(|event| matches!(event.action, db::PatchAction::Applied)))
}

pub(super) fn record_hook_results(record_path: &Path) -> Result<()> {
    let records: Vec<ApplyRecord> = serde_json::from_slice(&fs::read(record_path)?)?;
    let conn = db::open()?;
    for record in records {
        validate_id(&record.patch_id)?;
        let mut result_action = record.action;
        let needs_meta = matches!(
            record.action,
            db::PatchAction::Applied
                | db::PatchAction::NeedsRebase
                | db::PatchAction::UpdateConflict
        );
        let mut meta = if needs_meta {
            Some(store::load_meta(&record.patch_id)?)
        } else {
            None
        };
        match record.action {
            db::PatchAction::Applied => {
                let meta = meta.as_mut().expect("apply records load patch metadata");
                if meta.kind == db::PatchKind::Override {
                    if !write_override(meta)? {
                        result_action = db::PatchAction::AlreadyApplied;
                    }
                } else {
                    for result in record.files {
                        let file = meta
                            .files
                            .iter_mut()
                            .find(|f| f.path == result.path)
                            .context("record names unknown target")?;
                        file.original_sha256 = result.original_sha256;
                        file.patched_sha256 = result.patched_sha256;
                    }
                    meta.version = record.version;
                    save_meta(&store::patch_dir(&record.patch_id), meta)?;
                    store::commit(&format!("hook reapply {}", record.patch_id))?;
                    db::set_patch_status(&conn, &record.patch_id, db::PatchStatus::Active)?;
                }
                db::add_patch_event(
                    &conn,
                    &record.patch_id,
                    Some(&meta.version),
                    result_action,
                    record.detail.as_deref(),
                )?;
            }
            db::PatchAction::NeedsRebase | db::PatchAction::UpdateConflict => {
                let meta = meta.as_ref().expect("conflict records load patch metadata");
                db::set_patch_status(&conn, &record.patch_id, db::PatchStatus::NeedsRebase)?;
                db::add_patch_event(
                    &conn,
                    &record.patch_id,
                    Some(&meta.version),
                    record.action,
                    record.detail.as_deref(),
                )?;
                util::notify(
                    &format!("{} update broke a patch", meta.package),
                    &format!("Run: mend rebase {}", record.patch_id),
                    None,
                );
            }
            action => {
                db::add_patch_event(
                    &conn,
                    &record.patch_id,
                    Some(&record.version),
                    action,
                    record.detail.as_deref(),
                )?;
            }
        }
        println!("{}: {}", record.patch_id, result_action);
    }
    Ok(())
}

pub(super) fn safe_username(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_order_puts_overrides_first_then_respects_explicit_order() {
        let row = |id: &str, kind: db::PatchKind, order: i64| db::PatchRow {
            id: id.into(),
            package: "demo".into(),
            kind,
            status: db::PatchStatus::Active,
            created: 1,
            order,
            crash_id: None,
        };
        let mut rows = [
            row("demo/second", db::PatchKind::File, 20),
            row("demo/first", db::PatchKind::File, 10),
            row("demo/override", db::PatchKind::Override, 99),
        ];
        rows.sort_by(reapply_order);
        assert_eq!(
            rows.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(),
            ["demo/override", "demo/first", "demo/second"]
        );
    }
}
