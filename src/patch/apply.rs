use std::collections::HashMap;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use sha2::{Digest, Sha256};

use super::capture::{
    copy_tree, create_patch_dir_exclusive, ensure_backup_from_path, make_diff, tree_diff,
};
use super::fs_util::creation_order;
use super::overrides::{
    LauncherSnapshot, applications_dir, enable_desktop_override, sync_desktop_with_status,
    validate_desktop_id,
};
use super::privileged::validate_diff_targets;
use super::*;

fn is_valid_sha256(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

fn verified_local_backup_path_with(
    target_path: &str,
    expected_sha: &str,
    user_backups_dir: &Path,
    root_backups_dir: Option<&Path>,
) -> Result<PathBuf> {
    ensure!(
        is_valid_sha256(expected_sha),
        "invalid backup hash for {target_path}"
    );
    let user_backup = user_backups_dir.join(expected_sha);
    let mut saw_hash_mismatch = false;
    let mut user_read_err: Option<anyhow::Error> = None;
    if user_backup.is_file() {
        match util::sha256_file(&user_backup) {
            Ok(hash) if hash == expected_sha => return Ok(user_backup),
            Ok(_) => saw_hash_mismatch = true,
            Err(err) => user_read_err = Some(err),
        }
    }
    if let Some(root_dir) = root_backups_dir {
        let root_backup = root_dir.join(expected_sha);
        if root_backup.is_file() {
            match util::sha256_file(&root_backup) {
                Ok(hash) if hash == expected_sha => return Ok(root_backup),
                Ok(_) => saw_hash_mismatch = true,
                Err(err) => return Err(err),
            }
        }
    }
    if let Some(err) = user_read_err {
        return Err(err);
    }
    if saw_hash_mismatch {
        bail!("backup hash mismatch for {target_path}");
    }
    bail!("missing backup {}", user_backup.display())
}

fn verified_local_backup_path_for_euid(
    target_path: &str,
    expected_sha: &str,
    euid: u32,
) -> Result<PathBuf> {
    let user_backups = paths::backups_dir();
    let root_backups = (euid == 0).then(|| paths::system_dir().join("backups"));
    verified_local_backup_path_with(
        target_path,
        expected_sha,
        &user_backups,
        root_backups.as_deref(),
    )
}

fn has_verified_local_baseline_for_euid(file: &FileMeta, euid: u32) -> bool {
    verified_local_backup_path_for_euid(&file.path, &file.original_sha256, euid).is_ok()
}

fn has_verified_local_baseline(file: &FileMeta) -> bool {
    has_verified_local_baseline_for_euid(file, unsafe { libc::geteuid() })
}

/// Snapshot `src` to `dst` in a single streaming read, returning `(sha256, mode)`.
fn snapshot_and_hash_file(src: &Path, dst: &Path) -> Result<(String, u32)> {
    let mut reader = fs::File::open(src).with_context(|| format!("open {}", src.display()))?;
    let meta = reader
        .metadata()
        .with_context(|| format!("stat {}", src.display()))?;
    ensure!(
        meta.is_file(),
        "target is not a regular file: {}",
        src.display()
    );
    let mode = meta.permissions().mode() & 0o7777;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut writer = fs::File::create(dst).with_context(|| format!("create {}", dst.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .with_context(|| format!("read {}", src.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        writer
            .write_all(&buf[..n])
            .with_context(|| format!("write {}", dst.display()))?;
    }
    writer.flush()?;
    let digest = hasher.finalize();
    let sha = digest.iter().map(|b| format!("{b:02x}")).collect();
    Ok((sha, mode))
}

fn is_permission_denied(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetState {
    Patched,
    Original,
    Drift,
}

impl TargetState {
    fn label(self) -> &'static str {
        match self {
            Self::Patched => "patched",
            Self::Original => "original",
            Self::Drift => "drift",
        }
    }
}

fn target_state(patched: &str, original: &str, current: Option<&str>) -> TargetState {
    match current {
        Some(current) if current == patched => TargetState::Patched,
        Some(current) if current == original => TargetState::Original,
        _ => TargetState::Drift,
    }
}

#[derive(Debug, Clone, Serialize)]
struct PatchListEntry {
    id: String,
    package: String,
    kind: db::PatchKind,
    status: db::PatchStatus,
    target_version: String,
    installed_version: String,
    last_result: Option<db::PatchAction>,
    last_apply: Option<i64>,
    last_apply_formatted: Option<String>,
    order: i64,
    crash_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verify_cmd: Option<String>,
}

pub(crate) fn list_patches_cmd(json: bool) -> Result<()> {
    let conn = db::open()?;
    let rows = db::list_patches(&conn)?;
    let pkg_names: Vec<&str> = rows.iter().map(|r| r.package.as_str()).collect();
    let installed_versions = util::package_versions_batch(&pkg_names);
    let latest_events = db::latest_apply_events(&conn)?;

    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        let meta = store::load_meta(&row.id).ok();
        let target_version = meta
            .as_ref()
            .map(|m| m.version.clone())
            .unwrap_or_else(|| "?".into());
        let verify_cmd = meta.and_then(|m| m.verify_cmd);
        let installed_version = installed_versions
            .get(&row.package)
            .cloned()
            .unwrap_or_else(|| "unknown".into());
        let last = latest_events.get(&row.id);
        let last_result = last.map(|e| e.action);
        let last_apply = last.map(|e| e.time);
        let last_apply_formatted = last.map(|e| util::format_unix(e.time));
        entries.push(PatchListEntry {
            id: row.id,
            package: row.package,
            kind: row.kind,
            status: row.status,
            target_version,
            installed_version,
            last_result,
            last_apply,
            last_apply_formatted,
            order: row.order,
            crash_id: row.crash_id,
            verify_cmd,
        });
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }
    if entries.is_empty() {
        println!("No patches.");
        return Ok(());
    }
    println!("ID\tKIND\tSTATUS\tTARGET\tINSTALLED\tLAST RESULT\tLAST APPLY");
    for entry in entries {
        let result = entry
            .last_result
            .map(|action| action.to_string())
            .unwrap_or_else(|| "-".into());
        let time = entry.last_apply_formatted.unwrap_or_else(|| "-".into());
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            entry.id,
            entry.kind,
            entry.status,
            entry.target_version,
            entry.installed_version,
            result,
            time
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(super) struct PatchVerifyEntry {
    pub(super) id: String,
    pub(super) state: String,
    pub(super) targets: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) desktop_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) check_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) check_error: Option<String>,
}

pub(super) fn verify_patches_entries(
    id: Option<&str>,
    run_checks: bool,
) -> Result<Vec<PatchVerifyEntry>> {
    if run_checks {
        ensure!(
            unsafe { libc::geteuid() } != 0,
            "refusing to run patch verify checks as root"
        );
    }
    let conn = db::open()?;
    let rows = db::list_patches(&conn)?;
    let all_rows = rows.clone();
    let selected = if let Some(id) = id {
        validate_id(id)?;
        vec![db::get_patch(&conn, id)?.with_context(|| format!("unknown patch {id}"))?]
    } else {
        rows.into_iter()
            .filter(|row| row.status == db::PatchStatus::Active)
            .collect()
    };

    let mut entries = Vec::with_capacity(selected.len());
    for row in selected {
        if row.status != db::PatchStatus::Active {
            entries.push(PatchVerifyEntry {
                id: row.id,
                state: format!("skipped-{}", row.status),
                targets: 0,
                desktop_id: None,
                check_status: None,
                check_error: None,
            });
            continue;
        }
        let meta = store::load_meta(&row.id)?;
        let (check_status, check_error) = if run_checks {
            if let Some(cmd) = meta.verify_cmd.as_deref() {
                match run_verify_cmd(cmd) {
                    Ok(true) => (Some("pass".into()), None),
                    Ok(false) => (Some("fail".into()), None),
                    Err(err) => (Some("error".into()), Some(format!("{err:#}"))),
                }
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        if meta.kind == db::PatchKind::Override {
            entries.push(PatchVerifyEntry {
                id: row.id,
                state: "override".into(),
                targets: 1,
                desktop_id: Some(meta.desktop_id.unwrap_or_else(|| "?".into())),
                check_status,
                check_error,
            });
            continue;
        }
        let states = meta
            .files
            .iter()
            .map(|file| {
                let hash = util::sha256_file(Path::new(&file.path)).ok();
                let covered = hash.as_deref().is_some_and(|current| {
                    is_covered_by_later(&all_rows, &row, &file.path, current, |other_id| {
                        store::load_meta(other_id).ok()
                    })
                });
                if covered {
                    TargetState::Patched
                } else {
                    target_state(&file.patched_sha256, &file.original_sha256, hash.as_deref())
                }
            })
            .collect::<Vec<_>>();
        let state = if states.iter().all(|value| *value == TargetState::Patched) {
            TargetState::Patched
        } else if states.iter().all(|value| *value == TargetState::Original) {
            TargetState::Original
        } else {
            TargetState::Drift
        };
        entries.push(PatchVerifyEntry {
            id: row.id,
            state: state.label().into(),
            targets: meta.files.len(),
            desktop_id: None,
            check_status,
            check_error,
        });
    }
    Ok(entries)
}

fn verify_entries_ok(entries: &[PatchVerifyEntry]) -> bool {
    entries.iter().all(|entry| {
        let state_ok = matches!(entry.state.as_str(), "patched" | "override")
            || entry.state.starts_with("skipped-");
        let check_ok = matches!(entry.check_status.as_deref(), None | Some("pass"));
        state_ok && check_ok
    })
}

pub(crate) fn verify_patches_cmd(id: Option<&str>, run_checks: bool, json: bool) -> Result<bool> {
    let entries = verify_patches_entries(id, run_checks)?;
    let all_ok = verify_entries_ok(&entries);
    if json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(all_ok);
    }
    if entries.is_empty() {
        println!("No active patches.");
        return Ok(all_ok);
    }
    if run_checks {
        println!("ID\tSTATE\tTARGETS\tCHECK");
    } else {
        println!("ID\tSTATE\tTARGETS");
    }
    for entry in entries {
        let targets_col = if entry.state.starts_with("skipped-") {
            "-".into()
        } else if let Some(desktop_id) = entry.desktop_id.as_deref() {
            desktop_id.to_owned()
        } else {
            entry.targets.to_string()
        };
        if run_checks {
            let check_col = match (entry.check_status.as_deref(), entry.check_error.as_deref()) {
                (Some(status), Some(err)) => format!("{status} ({err})"),
                (Some(status), None) => status.to_owned(),
                (None, _) => "-".into(),
            };
            println!(
                "{}\t{}\t{}\t{}",
                entry.id, entry.state, targets_col, check_col
            );
        } else {
            println!("{}\t{}\t{}", entry.id, entry.state, targets_col);
        }
    }
    Ok(all_ok)
}

pub(super) fn show(id: &str) -> Result<()> {
    validate_id(id)?;
    let dir = store::patch_dir(id);
    let conn = db::open()?;
    let row = db::get_patch(&conn, id)?.with_context(|| format!("unknown patch {id}"))?;
    println!("{}  {}  {}", row.id, row.kind, row.status);
    print!("{}", fs::read_to_string(dir.join("solve.md"))?);
    println!(
        "\n--- meta.toml ---\n{}",
        fs::read_to_string(dir.join("meta.toml"))?
    );
    println!("--- diff ---\n{}", fs::read_to_string(dir.join("diff"))?);
    println!("--- events ---");
    for event in db::patch_events(&conn, id)? {
        println!(
            "{}\t{}\t{}\t{}",
            event.action,
            event.version.unwrap_or_default(),
            util::format_unix(event.time),
            event.detail.unwrap_or_default()
        );
    }
    Ok(())
}

pub(crate) fn diff_patch(id: &str) -> Result<()> {
    validate_id(id)?;
    let diff_path = store::patch_dir(id).join("diff");
    let diff = fs::read_to_string(&diff_path)
        .with_context(|| format!("read diff for patch {id} ({})", diff_path.display()))?;
    print!("{diff}");
    Ok(())
}

pub(crate) fn remove_patch(id: &str) -> Result<()> {
    validate_id(id)?;
    let dir = store::patch_dir(id);
    let mut conn = db::open()?;
    let row = db::get_patch(&conn, id)?;
    ensure!(row.is_some() || dir.exists(), "unknown patch {id}");
    if row
        .as_ref()
        .is_some_and(|r| r.status == db::PatchStatus::Active)
    {
        rollback(id)?;
    }
    if dir.exists() {
        fs::remove_dir_all(&dir).with_context(|| format!("remove {}", dir.display()))?;
        if let Some(parent) = dir.parent() {
            // Only succeeds if the package directory is now empty.
            let _ = fs::remove_dir(parent);
        }
    }
    store::commit(&format!("remove {id}"))?;
    db::delete_patch(&mut conn, id)?;
    println!("Removed {id}");
    Ok(())
}

pub(crate) fn edit_patch(id: &str, agent: Option<&str>, manual: bool) -> Result<()> {
    validate_id(id)?;
    let mut meta = store::load_meta(id)?;
    ensure!(
        meta.kind == db::PatchKind::File,
        "edit is only supported for file patches (got {})",
        meta.kind
    );
    let conn = db::open()?;
    let row = db::get_patch(&conn, id)?.with_context(|| format!("unknown patch {id}"))?;
    let was_active = row.status == db::PatchStatus::Active;

    let patch_dir = store::patch_dir(id);
    let work = fresh_work_dir()?;
    let originals_dir = work.join("original");
    let edited_dir = work.join("edited");
    fs::create_dir_all(&originals_dir)?;
    fs::create_dir_all(&edited_dir)?;
    fs::copy(patch_dir.join("solve.md"), work.join("solve.md"))?;

    let mut file_states = Vec::with_capacity(meta.files.len());
    let mut needs_reconstruction = false;
    for file in &meta.files {
        let target = Path::new(&file.path);
        ensure!(
            target.is_file(),
            "target is not a regular file: {}",
            target.display()
        );
        let current_hash = util::sha256_file(target)?;
        let backup_path = paths::backups_dir().join(&file.original_sha256);
        let backup_valid = backup_path.is_file()
            && util::sha256_file(&backup_path).ok().as_deref()
                == Some(file.original_sha256.as_str());
        if current_hash != file.original_sha256
            && !backup_valid
            && current_hash == file.patched_sha256
        {
            needs_reconstruction = true;
        }
        file_states.push((current_hash, backup_path, backup_valid));
    }

    let reconstruct_dir = work.join("reconstruct");
    if needs_reconstruction {
        let existing_diff = patch_dir.join("diff");
        ensure!(
            existing_diff.is_file(),
            "cannot edit {id}: local backup is missing and existing diff {} does not exist",
            existing_diff.display()
        );
        fs::create_dir_all(&reconstruct_dir)?;
        for file in &meta.files {
            let target = Path::new(&file.path);
            let rel = target.strip_prefix("/")?;
            let staged = reconstruct_dir.join(rel);
            if file.archive.as_deref() == Some("asar") {
                asar::extract(target, &staged)?;
            } else {
                fs::create_dir_all(staged.parent().unwrap())?;
                fs::copy(target, &staged)?;
            }
        }
        let reverse = git_apply_command(&reconstruct_dir)
            .args([
                "apply",
                "-R",
                "--unidiff-zero",
                "--whitespace=nowarn",
                "-p1",
                "--",
            ])
            .arg(&existing_diff)
            .output()
            .context("reverse-apply existing diff to reconstruct original")?;
        ensure!(
            reverse.status.success(),
            "cannot edit {id}: local backup is missing and reverse-applying existing diff failed: {}",
            String::from_utf8_lossy(&reverse.stderr).trim()
        );
    }

    let all_direct_patched = was_active
        && meta
            .files
            .iter()
            .zip(file_states.iter())
            .all(|(file, (current_hash, _, _))| *current_hash == file.patched_sha256);

    let mut target_records = Vec::with_capacity(meta.files.len());
    for (idx, (file, (current_hash, backup_path, backup_valid))) in
        meta.files.iter().zip(file_states).enumerate()
    {
        let target = Path::new(&file.path);
        let rel = target.strip_prefix("/")?;
        let original_dest = originals_dir.join(rel);
        let edited_dest = edited_dir.join(rel);

        let (original_source, original_hash) = if current_hash == file.original_sha256 {
            (target.to_path_buf(), current_hash.clone())
        } else if backup_valid {
            (backup_path, file.original_sha256.clone())
        } else if current_hash == file.patched_sha256 {
            let reconstructed_staged = reconstruct_dir.join(rel);
            let reconstructed = if file.archive.as_deref() == Some("asar") {
                let packed = work.join(format!("reconstructed-{idx}.asar"));
                asar::pack(&reconstructed_staged, &packed, target)?;
                packed
            } else {
                reconstructed_staged
            };
            let reconstructed_hash = util::sha256_file(&reconstructed)?;
            ensure!(
                reconstructed_hash == file.original_sha256,
                "cannot edit {id}: reconstructed original for {} has sha256 {reconstructed_hash}, expected {}",
                file.path,
                file.original_sha256
            );
            (reconstructed, file.original_sha256.clone())
        } else {
            (target.to_path_buf(), current_hash.clone())
        };

        if file.archive.as_deref() == Some("asar") {
            asar::extract(&original_source, &original_dest)?;
            if all_direct_patched {
                asar::extract(target, &edited_dest)?;
            } else {
                copy_tree(&original_dest, &edited_dest)?;
            }
        } else {
            fs::create_dir_all(original_dest.parent().unwrap())?;
            fs::create_dir_all(edited_dest.parent().unwrap())?;
            fs::copy(&original_source, &original_dest)?;
            if all_direct_patched {
                fs::copy(target, &edited_dest)?;
            } else {
                fs::copy(&original_dest, &edited_dest)?;
            }
        }
        target_records.push((original_source, original_hash));
    }

    if !all_direct_patched {
        // Every file in edited/ was populated from its original; replay the stored
        // diff once so the edit tree is consistent, and fail closed if replay fails.
        let existing_diff = patch_dir.join("diff");
        ensure!(
            existing_diff.is_file(),
            "cannot edit {id}: existing diff {} does not exist",
            existing_diff.display()
        );
        let replay = git_apply_command(&edited_dir)
            .args([
                "apply",
                "--unidiff-zero",
                "--whitespace=nowarn",
                "-p1",
                "--",
            ])
            .arg(&existing_diff)
            .output()
            .context("replay existing diff onto originals")?;
        ensure!(
            replay.status.success(),
            "cannot edit {id}: replaying existing diff onto originals failed: {}",
            String::from_utf8_lossy(&replay.stderr).trim()
        );
    }

    let prompt = format!(
        "Edit this existing patch for {}. Exact target paths: {}. \
         original/ contains the unpatched files and edited/ starts from the current patch. \
         Edit only under edited/, never installed files, and update solve.md in {}.",
        id,
        meta.files
            .iter()
            .map(|f| format!(
                "edited/{}",
                Path::new(&f.path)
                    .strip_prefix("/")
                    .unwrap_or(Path::new(&f.path))
                    .display()
            ))
            .collect::<Vec<_>>()
            .join(", "),
        work.display()
    );
    if manual {
        println!(
            "Edit the files in {} and update solve.md there. Press Enter when done.",
            work.display()
        );
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
    } else {
        crate::agent::launch(agent, &prompt, &work, true)?;
    }

    let new_solve = work.join("solve.md");
    ensure!(new_solve.is_file(), "{} is required", new_solve.display());

    let mut updated_meta = meta.clone();
    let mut retained_files = Vec::with_capacity(updated_meta.files.len());
    let mut backup_sources: Vec<(PathBuf, String)> = Vec::with_capacity(updated_meta.files.len());
    let mut new_diff = String::new();
    for (idx, (mut file, (original_source, original_hash))) in updated_meta
        .files
        .into_iter()
        .zip(target_records.iter())
        .enumerate()
    {
        let target = Path::new(&file.path);
        let rel = target.strip_prefix("/")?;
        let original = originals_dir.join(rel);
        let edited = edited_dir.join(rel);
        if file.archive.as_deref() == Some("asar") {
            let mut changes = Vec::new();
            tree_diff(&original, &edited, target, &mut changes)?;
            if changes.is_empty() {
                continue;
            }
            let backup_src = if was_active && original_source == target {
                let snap = work.join(format!("original-asar-{idx}.asar"));
                fs::copy(original_source, &snap)?;
                snap
            } else {
                original_source.clone()
            };
            backup_sources.push((backup_src, original_hash.clone()));
            new_diff.push_str(&changes.join(""));
            let packed = work.join(format!("edited-{idx}.asar"));
            asar::pack(&edited, &packed, original_source)?;
            file.patched_sha256 = util::sha256_file(&packed)?;
        } else {
            let file_diff = make_diff(&original, &edited, &file.path)?;
            if file_diff.is_empty() {
                continue;
            }
            backup_sources.push((original, original_hash.clone()));
            new_diff.push_str(&file_diff);
            file.patched_sha256 = util::sha256_file(&edited)?;
        }
        file.original_sha256 = original_hash.clone();
        retained_files.push(file);
    }
    updated_meta.files = retained_files;
    ensure!(
        !updated_meta.files.is_empty() && !new_diff.trim().is_empty(),
        "edit produced an empty diff; use `mend patch remove {id}` to retire the patch"
    );

    // Ensure reconstructed/pre-edit backups exist before restoring originals below.
    {
        let _backup_lock = crate::gc::lock_backups(&paths::data_dir())?;
        for (backup_src, original_hash) in &backup_sources {
            ensure_backup_from_path(backup_src, original_hash)?;
        }
    }

    updated_meta.version = util::package_version(&updated_meta.package)
        .unwrap_or_else(|| updated_meta.version.clone());

    // Snapshot existing patch files so we can restore them if apply_diff fails.
    let old_diff = fs::read(patch_dir.join("diff"))?;
    let old_solve = fs::read(patch_dir.join("solve.md"))?;
    let old_meta = fs::read(patch_dir.join("meta.toml"))?;

    let rolled_back_dependents = if was_active {
        let mut deps = Vec::new();
        if let Err(err) = rollback_dependents_into(id, &meta, &mut deps) {
            return Err(recover_rolled_back_dependents(
                err,
                &deps,
                &format!("roll back dependents for {id}"),
            ));
        }
        if let Err(err) = restore_originals(&meta) {
            return Err(recover_rolled_back_dependents(
                err,
                &deps,
                &format!("restore originals for {id}"),
            ));
        }
        deps
    } else {
        Vec::new()
    };

    let apply_updated = (|| -> Result<()> {
        {
            let _backup_lock = crate::gc::lock_backups(&paths::data_dir())?;
            for (backup_src, original_hash) in &backup_sources {
                ensure_backup_from_path(backup_src, original_hash)?;
            }
            fs::write(patch_dir.join("diff"), &new_diff)?;
            fs::copy(&new_solve, patch_dir.join("solve.md"))?;
            save_meta(&patch_dir, &updated_meta)?;
        }
        apply_diff(id, &updated_meta)?;
        Ok(())
    })();
    if let Err(err) = apply_updated {
        let mut recovery_issues = Vec::new();
        if let Err(e) = fs::write(patch_dir.join("diff"), &old_diff) {
            recovery_issues.push(format!("restore diff: {e}"));
        }
        if let Err(e) = fs::write(patch_dir.join("solve.md"), &old_solve) {
            recovery_issues.push(format!("restore solve.md: {e}"));
        }
        if let Err(e) = fs::write(patch_dir.join("meta.toml"), &old_meta) {
            recovery_issues.push(format!("restore meta.toml: {e}"));
        }
        if was_active {
            if let Err(e) = apply_diff(id, &meta) {
                recovery_issues.push(format!("re-apply previous {id}: {e:#}"));
            } else {
                for dep in rolled_back_dependents.iter().rev() {
                    if let Err(e) = recover_dependent(dep) {
                        recovery_issues.push(format!("re-enable dependent {}: {e:#}", dep.id));
                    }
                }
            }
        }
        if recovery_issues.is_empty() {
            if !rolled_back_dependents.is_empty() {
                eprintln!(
                    "mend: edit apply failed; restored {id} and re-enabled dependents: {}",
                    rolled_back_dependents
                        .iter()
                        .rev()
                        .map(|d| d.id.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            return Err(err)
                .with_context(|| format!("apply edited patch {id} failed (prior state restored)"));
        }
        eprintln!(
            "mend: edit apply failed and recovery was incomplete: {}",
            recovery_issues.join("; ")
        );
        return Err(err).with_context(|| {
            format!(
                "apply edited patch {id} failed; recovery issues: {}",
                recovery_issues.join("; ")
            )
        });
    }

    meta = updated_meta;
    store::commit(&format!("edit {id}"))?;
    db::set_patch_status(&conn, id, db::PatchStatus::Active)?;
    db::add_patch_event(
        &conn,
        id,
        Some(&meta.version),
        db::PatchAction::Rebased,
        Some("edited"),
    )?;
    println!("Updated and applied {id}");
    Ok(())
}

fn same_fs_entry(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

pub(crate) fn export_patch(id: &str, out_dir: &Path) -> Result<()> {
    const EXPORT_FILES: [&str; 3] = ["solve.md", "diff", "meta.toml"];
    validate_id(id)?;
    let src = store::patch_dir(id);
    ensure!(src.is_dir(), "unknown patch {id}");
    let src_dir_meta = fs::metadata(&src).with_context(|| format!("stat {}", src.display()))?;
    let mut src_metas = Vec::with_capacity(EXPORT_FILES.len());
    for filename in EXPORT_FILES {
        let path = src.join(filename);
        ensure!(path.is_file(), "patch {id} is missing {filename}");
        let meta = fs::metadata(&path).with_context(|| format!("stat {}", path.display()))?;
        src_metas.push((filename, path, meta));
    }
    if let Ok(out_dir_meta) = fs::metadata(out_dir) {
        ensure!(
            !same_fs_entry(&src_dir_meta, &out_dir_meta),
            "refusing to export patch {id} into its own store directory: {}",
            out_dir.display()
        );
    }
    fs::create_dir_all(out_dir).with_context(|| format!("create {}", out_dir.display()))?;
    let out_dir_meta =
        fs::metadata(out_dir).with_context(|| format!("stat {}", out_dir.display()))?;
    ensure!(
        !same_fs_entry(&src_dir_meta, &out_dir_meta),
        "refusing to export patch {id} into its own store directory: {}",
        out_dir.display()
    );
    for filename in EXPORT_FILES {
        let dest = out_dir.join(filename);
        match fs::metadata(&dest) {
            Ok(dest_meta) => {
                ensure!(
                    !same_fs_entry(&src_dir_meta, &dest_meta)
                        && !src_metas
                            .iter()
                            .any(|(_, _, src_meta)| same_fs_entry(src_meta, &dest_meta)),
                    "refusing to export {filename}: destination {} aliases patch {id} store",
                    dest.display()
                );
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err).with_context(|| format!("stat {}", dest.display())),
        }
    }
    for (filename, src_path, _) in src_metas {
        fs::copy(&src_path, out_dir.join(filename))
            .with_context(|| format!("export {filename} to {}", out_dir.display()))?;
    }
    println!("Exported {id} to {}", out_dir.display());
    Ok(())
}

fn sanitize_imported_verify_cmd(meta: &mut Meta) -> Option<&'static str> {
    meta.verify_cmd
        .take()
        .map(|_| "mend: stripped verify_cmd from imported patch (re-attach manually if trusted)")
}

pub(crate) fn import_patch(in_dir: &Path) -> Result<()> {
    ensure!(
        in_dir.is_dir(),
        "import directory does not exist: {}",
        in_dir.display()
    );
    let meta_text = fs::read_to_string(in_dir.join("meta.toml"))
        .with_context(|| format!("read {}", in_dir.join("meta.toml").display()))?;
    let solve_text = fs::read_to_string(in_dir.join("solve.md"))
        .with_context(|| format!("read {}", in_dir.join("solve.md").display()))?;
    let diff_bytes = fs::read(in_dir.join("diff"))
        .with_context(|| format!("read {}", in_dir.join("diff").display()))?;

    let mut meta: Meta = toml::from_str(&meta_text).context("parse imported meta.toml")?;

    // Never inherit arbitrary shell verification commands or untrusted desktop
    // source paths / templates from imported patches.
    if let Some(notice) = sanitize_imported_verify_cmd(&mut meta) {
        eprintln!("{notice}");
    }
    meta.desktop_source = None;
    meta.desktop_template = None;

    let canonical_dir = fs::canonicalize(in_dir).unwrap_or_else(|_| in_dir.to_path_buf());
    let dir_slug = canonical_dir
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.starts_with('.'))
        .map(slug)
        .filter(|s| !s.is_empty());
    let heading_slug = solve_text
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix('#')
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(slug)
        .filter(|s| !s.is_empty());
    let patch_slug = dir_slug
        .or(heading_slug)
        .unwrap_or_else(|| "imported".to_owned());
    let id = format!("{}/{patch_slug}", meta.package);
    validate_id(&id)?;

    match meta.kind {
        db::PatchKind::File => {
            ensure!(
                !meta.files.is_empty(),
                "imported file patch has no target files"
            );
            let mut allowed = Vec::with_capacity(meta.files.len());
            for file in &mut meta.files {
                let p = Path::new(&file.path);
                ensure!(
                    p.is_absolute()
                        && p.components().all(|c| !matches!(
                            c,
                            std::path::Component::ParentDir | std::path::Component::CurDir
                        )),
                    "imported patch contains unsafe target path: {}",
                    file.path
                );
                ensure!(
                    matches!(file.archive.as_deref(), None | Some("asar")),
                    "imported patch has unsupported archive type: {:?}",
                    file.archive
                );
                file.mode = fs::metadata(p)
                    .map(|m| m.permissions().mode() & 0o777)
                    .unwrap_or(0o644);
                allowed.push(file.path.clone());
            }
            validate_diff_targets(&diff_bytes, &allowed)?;
        }
        db::PatchKind::Override => {
            for pair in &meta.env {
                ensure!(
                    pair.split_once('=').is_some_and(|(k, _)| !k.is_empty()
                        && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')),
                    "imported override has invalid env assignment: {pair}"
                );
            }
            let desktop_id = meta
                .desktop_id
                .as_deref()
                .context("imported override patch is missing desktop_id")?;
            validate_desktop_id(desktop_id)?;
            meta.desktop_source = None;
            meta.desktop_template = None;
            meta.override_path = Some(
                applications_dir()
                    .join(desktop_id)
                    .to_string_lossy()
                    .into_owned(),
            );
            if !diff_bytes.is_empty() {
                bail!("imported override patch must have an empty diff");
            }
        }
        db::PatchKind::Source => {
            bail!("importing source patches is not supported");
        }
    }

    let patch_dir = store::patch_dir(&id);
    let conn = db::open()?;
    ensure!(
        db::get_patch(&conn, &id)?.is_none(),
        "patch already exists in database: {id}"
    );

    // Crash IDs are machine-local SQLite row IDs; never bind an imported patch
    // to an unrelated local crash merely because the same integer ID exists here.
    meta.crash_id = None;
    if meta.order == 0 {
        meta.order = creation_order();
    }

    create_patch_dir_exclusive(&patch_dir, &id)?;
    let write_files = || -> Result<()> {
        fs::write(patch_dir.join("solve.md"), &solve_text)?;
        fs::write(patch_dir.join("diff"), &diff_bytes)?;
        save_meta(&patch_dir, &meta)?;
        Ok(())
    };
    if let Err(err) = write_files() {
        let _ = fs::remove_dir_all(&patch_dir);
        if let Some(parent) = patch_dir.parent() {
            let _ = fs::remove_dir(parent);
        }
        return Err(err);
    }

    db::upsert_patch(
        &conn,
        &db::PatchRow {
            id: id.clone(),
            package: meta.package.clone(),
            kind: meta.kind,
            status: db::PatchStatus::Disabled,
            created: meta.created,
            order: meta.order,
            crash_id: meta.crash_id,
        },
    )?;
    db::add_patch_event(
        &conn,
        &id,
        Some(&meta.version),
        db::PatchAction::Created,
        Some("imported"),
    )?;
    store::commit(&format!("import {id}"))?;
    println!(
        "Imported {id} (disabled; inspect with `mend patch show {id}` and enable with `mend patch enable {id}`)"
    );
    Ok(())
}

pub(super) fn rollback(id: &str) -> Result<()> {
    validate_id(id)?;
    let meta = store::load_meta(id)?;
    let mut deps = Vec::new();
    if let Err(err) = rollback_dependents_into(id, &meta, &mut deps) {
        return Err(recover_rolled_back_dependents(
            err,
            &deps,
            &format!("roll back dependents for {id}"),
        ));
    }
    if let Err(err) = restore_patch_target(id, &meta) {
        return Err(recover_rolled_back_dependents(
            err,
            &deps,
            &format!("restore originals for {id}"),
        ));
    }
    let conn = db::open()?;
    db::set_patch_status(&conn, id, db::PatchStatus::Disabled)?;
    db::add_patch_event(
        &conn,
        id,
        Some(&meta.version),
        db::PatchAction::RolledBack,
        None,
    )?;
    println!("Rolled back {id}");
    Ok(())
}

#[derive(Debug, Clone)]
struct RolledBackDependent {
    id: String,
    status_disabled: bool,
}

fn recover_dependent(dep: &RolledBackDependent) -> Result<()> {
    if dep.status_disabled {
        return set_enabled(&dep.id, true);
    }
    let meta = store::load_meta(&dep.id)?;
    if meta.kind == db::PatchKind::Override {
        sync_desktop_with_status(&meta, &dep.id, db::PatchStatus::Active)?;
    } else {
        apply_diff(&dep.id, &meta)?;
    }
    Ok(())
}

fn recover_rolled_back_dependents(
    err: anyhow::Error,
    deps: &[RolledBackDependent],
    operation: &str,
) -> anyhow::Error {
    let mut recovery_issues = Vec::new();
    for dep in deps.iter().rev() {
        if let Err(dep_err) = recover_dependent(dep) {
            recovery_issues.push(format!("re-enable dependent {}: {dep_err:#}", dep.id));
        }
    }
    if !recovery_issues.is_empty() {
        eprintln!(
            "mend: {operation} failed and dependent recovery was incomplete: {}",
            recovery_issues.join("; ")
        );
        return err.context(format!(
            "{operation} failed; recovery issues: {}",
            recovery_issues.join("; ")
        ));
    }
    err
}

/// Rolls back active later patches on the same files into caller-owned `rolled_back`
/// in rollback order (newest first), preserving completed rollbacks across recursion
/// even if a later rollback fails.
fn rollback_dependents_into(
    id: &str,
    meta: &Meta,
    rolled_back: &mut Vec<RolledBackDependent>,
) -> Result<()> {
    let order = if meta.order == 0 {
        meta.created
    } else {
        meta.order
    };
    let targets = meta
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect::<std::collections::HashSet<_>>();
    let conn = db::open()?;
    let row = db::get_patch(&conn, id)?.with_context(|| format!("unknown patch {id}"))?;
    let current_key = (order, row.created, id.to_owned());
    let mut later = Vec::new();
    for candidate in db::list_patches(&conn)? {
        if candidate.id == id
            || candidate.package != row.package
            || candidate.status != db::PatchStatus::Active
        {
            continue;
        }
        let candidate_order = if candidate.order == 0 {
            candidate.created
        } else {
            candidate.order
        };
        let candidate_key = (candidate_order, candidate.created, candidate.id.clone());
        if candidate_key <= current_key {
            continue;
        }
        let dependent = store::load_meta(&candidate.id)
            .with_context(|| format!("load dependent patch {} before rollback", candidate.id))?;
        if dependent
            .files
            .iter()
            .any(|file| targets.contains(file.path.as_str()))
        {
            later.push((candidate_key, candidate.id));
        }
    }
    later.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, dependent_id) in later {
        let conn = db::open()?;
        let is_active = db::get_patch(&conn, &dependent_id)?
            .is_some_and(|r| r.status == db::PatchStatus::Active);
        if !is_active {
            continue;
        }
        let dep_meta = store::load_meta(&dependent_id)?;
        rollback_dependents_into(&dependent_id, &dep_meta, rolled_back)?;
        rollback_one(&dependent_id, &dep_meta, Some(rolled_back))?;
        println!("Rolled back {dependent_id}");
    }
    Ok(())
}

fn restore_patch_target(id: &str, meta: &Meta) -> Result<bool> {
    if meta.kind == db::PatchKind::Override {
        sync_desktop_with_status(meta, id, db::PatchStatus::Disabled)
    } else {
        restore_originals(meta)?;
        Ok(true)
    }
}

fn rollback_one(
    id: &str,
    meta: &Meta,
    rolled_back: Option<&mut Vec<RolledBackDependent>>,
) -> Result<()> {
    rollback_one_with_open(id, meta, rolled_back, db::open)
}

fn rollback_one_with_open<O>(
    id: &str,
    meta: &Meta,
    mut rolled_back: Option<&mut Vec<RolledBackDependent>>,
    open_db: O,
) -> Result<()>
where
    O: FnOnce() -> Result<rusqlite::Connection>,
{
    restore_patch_target(id, meta)?;
    if let Some(tracked) = rolled_back.as_mut() {
        tracked.push(RolledBackDependent {
            id: id.to_owned(),
            status_disabled: false,
        });
    }
    let conn = open_db()?;
    db::set_patch_status(&conn, id, db::PatchStatus::Disabled)?;
    if let Some(tracked) = rolled_back
        && let Some(entry) = tracked.last_mut()
    {
        entry.status_disabled = true;
    }
    db::add_patch_event(
        &conn,
        id,
        Some(&meta.version),
        db::PatchAction::RolledBack,
        None,
    )?;
    Ok(())
}

struct DisableRollback {
    deps: Vec<RolledBackDependent>,
    prior_launcher: Option<(PathBuf, LauncherSnapshot, bool)>,
}

pub(super) fn set_enabled(id: &str, enabled: bool) -> Result<()> {
    set_enabled_with(
        id,
        enabled,
        |target| is_package_owned(target) && !can_write_file(target),
        run_privileged_apply_default,
        || Ok(()),
    )
}

fn set_enabled_with<P, R, H>(
    id: &str,
    enabled: bool,
    is_privileged: P,
    run_privileged_apply: R,
    before_write: H,
) -> Result<()>
where
    P: Fn(&Path) -> bool,
    R: Fn(&Path, &[String], Option<&str>) -> Result<Vec<ApplyFileResult>>,
    H: FnOnce() -> Result<()>,
{
    validate_id(id)?;
    let mut meta = store::load_meta(id)?;
    let current_status = {
        let conn = db::open()?;
        db::get_patch(&conn, id)?
            .with_context(|| format!("unknown patch {id}"))?
            .status
    };
    let mut detail = None;
    let mut override_rollback = None;
    let mut disable_rollback = None;
    if enabled {
        if meta.kind == db::PatchKind::Override {
            let (_, rb) = enable_desktop_override(&meta, id)?;
            override_rollback = rb;
        } else if targets_already_patched(id, &meta)? {
            if current_status != db::PatchStatus::Active {
                for file in &meta.files {
                    ensure!(
                        has_verified_local_baseline(file),
                        "cannot enable {id}: target {} is already patched, but no verified local rollback baseline exists for original sha256 {}",
                        file.path,
                        file.original_sha256
                    );
                }
            }
            detail = Some("target already patched");
        } else {
            let meta_changed = {
                let _backup_lock = crate::gc::lock_backups(&paths::data_dir())?;
                let results = apply_diff_with(
                    id,
                    &meta,
                    true,
                    &is_privileged,
                    &run_privileged_apply,
                    before_write,
                    write_target_from_path,
                )?;
                let by_path: HashMap<&str, &ApplyFileResult> =
                    results.iter().map(|r| (r.path.as_str(), r)).collect();
                let mut meta_changed = false;
                for file in &mut meta.files {
                    let res = by_path.get(file.path.as_str()).with_context(|| {
                        format!("apply did not report result for {}", file.path)
                    })?;
                    if file.original_sha256 != res.original_sha256
                        || file.patched_sha256 != res.patched_sha256
                    {
                        file.original_sha256 = res.original_sha256.clone();
                        file.patched_sha256 = res.patched_sha256.clone();
                        meta_changed = true;
                    }
                }
                if meta_changed {
                    save_meta(&store::patch_dir(id), &meta)?;
                }
                meta_changed
            };
            if meta_changed {
                store::commit(&format!("enable {id}: refresh target hashes"))?;
            }
        }
    } else {
        if current_status == db::PatchStatus::Disabled {
            return Ok(());
        }
        if current_status == db::PatchStatus::Active {
            let prior_launcher = if meta.kind == db::PatchKind::Override {
                let desktop_id = meta
                    .desktop_id
                    .as_deref()
                    .context("override missing desktop id")?;
                validate_desktop_id(desktop_id)?;
                let override_path = applications_dir().join(desktop_id);
                let snapshot = LauncherSnapshot::capture(&override_path)?;
                Some((override_path, snapshot))
            } else {
                None
            };
            let mut deps = Vec::new();
            if let Err(err) = rollback_dependents_into(id, &meta, &mut deps) {
                return Err(recover_rolled_back_dependents(
                    err,
                    &deps,
                    &format!("roll back dependents for {id}"),
                ));
            }
            let target_changed = match restore_patch_target(id, &meta) {
                Ok(changed) => changed,
                Err(err) => {
                    return Err(recover_rolled_back_dependents(
                        err,
                        &deps,
                        &format!("restore originals for {id}"),
                    ));
                }
            };
            disable_rollback = Some(DisableRollback {
                deps,
                prior_launcher: prior_launcher
                    .map(|(path, snapshot)| (path, snapshot, target_changed)),
            });
        }
    }
    let record_db = (|| -> Result<()> {
        let mut conn = db::open()?;
        let tx = conn.transaction()?;
        db::set_patch_status(
            &tx,
            id,
            if enabled {
                db::PatchStatus::Active
            } else {
                db::PatchStatus::Disabled
            },
        )?;
        db::add_patch_event(
            &tx,
            id,
            Some(&meta.version),
            if enabled {
                db::PatchAction::Enabled
            } else {
                db::PatchAction::Disabled
            },
            detail,
        )?;
        tx.commit()?;
        Ok(())
    })();
    if let Err(err) = record_db {
        if let Some(rb) = override_rollback
            && let Err(rb_err) = rb.rollback(id)
        {
            return Err(err)
                .with_context(|| format!("enable {id} failed; recovery issues: {rb_err:#}"));
        }
        if let Some(rb) = disable_rollback {
            let mut recovery_issues = Vec::new();
            let target_recovered = match rb.prior_launcher {
                Some((override_path, snapshot, changed)) => {
                    if changed {
                        match snapshot.restore(&override_path) {
                            Ok(()) => true,
                            Err(e) => {
                                recovery_issues.push(format!("restore launcher for {id}: {e:#}"));
                                false
                            }
                        }
                    } else {
                        true
                    }
                }
                None => match apply_diff_with(
                    id,
                    &meta,
                    false,
                    &is_privileged,
                    &run_privileged_apply,
                    || Ok(()),
                    write_target_from_path,
                ) {
                    Ok(_) => true,
                    Err(e) => {
                        recovery_issues.push(format!("re-apply {id}: {e:#}"));
                        false
                    }
                },
            };
            if target_recovered {
                for dep in rb.deps.iter().rev() {
                    if let Err(dep_err) = recover_dependent(dep) {
                        recovery_issues
                            .push(format!("re-enable dependent {}: {dep_err:#}", dep.id));
                    }
                }
            } else if !rb.deps.is_empty() {
                let remaining = rb
                    .deps
                    .iter()
                    .rev()
                    .map(|d| d.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                recovery_issues.push(format!("dependents left rolled back: {remaining}"));
            }
            if !recovery_issues.is_empty() {
                eprintln!(
                    "mend: disable {id} failed and recovery was incomplete: {}",
                    recovery_issues.join("; ")
                );
                return Err(err).with_context(|| {
                    format!(
                        "disable {id} failed; recovery issues: {}",
                        recovery_issues.join("; ")
                    )
                });
            }
        }
        return Err(err);
    }
    Ok(())
}

/// Whether every target already holds this patch's result, either directly or
/// as the base of an active later patch on the same file. Any other content,
/// including drift, falls through to a real apply so it is not reported as
/// success.
fn targets_already_patched(id: &str, meta: &Meta) -> Result<bool> {
    let conn = db::open()?;
    let rows = db::list_patches(&conn)?;
    let row = db::get_patch(&conn, id)?.with_context(|| format!("unknown patch {id}"))?;
    for file in &meta.files {
        let Ok(current) = util::sha256_file(Path::new(&file.path)) else {
            return Ok(false);
        };
        if current != file.patched_sha256
            && !is_covered_by_later(&rows, &row, &file.path, &current, |other_id| {
                store::load_meta(other_id).ok()
            })
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn atomic_write_from_path(dest: &Path, src: &Path, mode: u32) -> Result<()> {
    let parent = dest.parent().context("target has no parent")?;
    fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("create temporary file in {}", parent.display()))?;
    {
        let mut reader = fs::File::open(src).with_context(|| format!("open {}", src.display()))?;
        io::copy(&mut reader, temp.as_file_mut())
            .with_context(|| format!("copy {} to {}", src.display(), dest.display()))?;
    }
    temp.as_file_mut().flush()?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode & 0o7777))?;
    temp.as_file().sync_all()?;
    temp.persist(dest)
        .map_err(|error| error.error)
        .with_context(|| format!("replace {}", dest.display()))?;
    Ok(())
}

pub(super) fn write_target_from_path(dest: &Path, src: &Path, mode: u32) -> Result<()> {
    ensure!(
        can_write_file(dest) || unsafe { libc::geteuid() } == 0,
        "target requires privileged patch apply: {}",
        dest.display()
    );
    atomic_write_from_path(dest, src, mode)
}

struct WrittenFile {
    target: PathBuf,
    prior_copy: Option<PathBuf>,
    prior_mode: u32,
    installed_sha256: String,
}

fn rollback_written_files(written: &[WrittenFile]) -> Vec<String> {
    let mut issues = Vec::new();
    for entry in written.iter().rev() {
        let is_regular = fs::symlink_metadata(&entry.target)
            .ok()
            .is_some_and(|m| m.is_file() && !m.file_type().is_symlink());
        if !is_regular {
            let msg = format!(
                "rollback conflict for {}: target is no longer a regular file; preserving current state",
                entry.target.display()
            );
            eprintln!("mend: {msg}");
            issues.push(msg);
            continue;
        }
        match util::sha256_file(&entry.target) {
            Ok(live_sha) if live_sha == entry.installed_sha256 => {}
            Ok(live_sha) => {
                let msg = format!(
                    "rollback conflict for {}: target changed after installation (expected {}, found {live_sha}); preserving later edit",
                    entry.target.display(),
                    entry.installed_sha256
                );
                eprintln!("mend: {msg}");
                issues.push(msg);
                continue;
            }
            Err(err) => {
                let msg = format!(
                    "rollback conflict for {}: could not verify target before rollback: {err:#}; preserving current state",
                    entry.target.display()
                );
                eprintln!("mend: {msg}");
                issues.push(msg);
                continue;
            }
        }
        let res = match &entry.prior_copy {
            Some(copy_path) => atomic_write_from_path(&entry.target, copy_path, entry.prior_mode),
            None => fs::remove_file(&entry.target)
                .map_err(anyhow::Error::from)
                .with_context(|| format!("remove {}", entry.target.display())),
        };
        if let Err(err) = res {
            let msg = format!("{}: {err:#}", entry.target.display());
            eprintln!(
                "mend: failed to roll back {} after partial multi-file write: {err:#}",
                entry.target.display()
            );
            issues.push(msg);
        }
    }
    issues
}

enum RestorePlanItem {
    Local {
        target: PathBuf,
        backup: PathBuf,
        original_sha256: String,
        expected_patched: String,
        mode: u32,
        prior_copy: PathBuf,
        prior_mode: u32,
    },
    Privileged {
        target: PathBuf,
        original_sha256: String,
        user_backup: PathBuf,
        prior_snapshot: Option<(PathBuf, String)>,
    },
}

enum WrittenRestore {
    Local {
        target: PathBuf,
        prior_copy: PathBuf,
        prior_mode: u32,
    },
    Privileged {
        target: PathBuf,
        prior_snapshot: Option<(PathBuf, String)>,
    },
}

fn run_privileged_restore_default(target: &Path, expected_sha: &str, backup: &Path) -> Result<()> {
    let executable = std::env::current_exe().context("locate mend executable")?;
    let status = Command::new("pkexec")
        .arg(executable)
        .args(["privileged-apply", "--restore"])
        .arg(format!("{}={expected_sha}", target.display()))
        .arg("--backup")
        .arg(backup)
        .status()
        .context("run pkexec privileged restore")?;
    ensure!(status.success(), "could not restore {}", target.display());
    Ok(())
}

pub(super) fn restore_originals(meta: &Meta) -> Result<()> {
    restore_originals_with(
        meta,
        None,
        |target| {
            is_package_owned(target) && !can_write_file(target) && unsafe { libc::geteuid() } != 0
        },
        run_privileged_restore_default,
    )
}

pub(super) fn restore_originals_expecting(
    meta: &Meta,
    expected_installed: &HashMap<String, String>,
) -> Result<()> {
    restore_originals_with(
        meta,
        Some(expected_installed),
        |target| {
            is_package_owned(target) && !can_write_file(target) && unsafe { libc::geteuid() } != 0
        },
        run_privileged_restore_default,
    )
}

fn restore_originals_with<P, R>(
    meta: &Meta,
    expected_installed: Option<&HashMap<String, String>>,
    is_privileged: P,
    run_privileged_restore: R,
) -> Result<()>
where
    P: Fn(&Path) -> bool,
    R: FnMut(&Path, &str, &Path) -> Result<()>,
{
    restore_originals_with_euid(
        meta,
        expected_installed,
        is_privileged,
        run_privileged_restore,
        unsafe { libc::geteuid() },
    )
}

fn restore_originals_with_euid<P, R>(
    meta: &Meta,
    expected_installed: Option<&HashMap<String, String>>,
    is_privileged: P,
    mut run_privileged_restore: R,
    euid: u32,
) -> Result<()>
where
    P: Fn(&Path) -> bool,
    R: FnMut(&Path, &str, &Path) -> Result<()>,
{
    let prior_work = fresh_work_dir()?;

    // Phase 1: validate and snapshot EVERY target before performing any writes.
    let mut plan = Vec::with_capacity(meta.files.len());
    for (idx, file) in meta.files.iter().enumerate() {
        let target = Path::new(&file.path);
        let expected_patched = expected_installed
            .and_then(|map| map.get(&file.path))
            .map(String::as_str)
            .unwrap_or(file.patched_sha256.as_str());
        let user_backup = paths::backups_dir().join(&file.original_sha256);
        if is_privileged(target) {
            ensure!(
                is_valid_sha256(&file.original_sha256),
                "invalid backup hash for {}",
                file.path
            );
            if user_backup.exists() {
                ensure!(
                    user_backup.is_file(),
                    "user backup is not a regular file: {}",
                    user_backup.display()
                );
                ensure!(
                    util::sha256_file(&user_backup)? == file.original_sha256,
                    "backup hash mismatch for {}",
                    file.path
                );
            }
            match fs::symlink_metadata(target) {
                Ok(meta) => ensure!(
                    meta.is_file() && !meta.file_type().is_symlink(),
                    "restore conflict for {}: target is not a regular file; preserving current state",
                    file.path
                ),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("restore conflict for {}: cannot inspect target", file.path)
                    });
                }
            }
            let copy_path = prior_work.join(format!("prior-{idx}"));
            let prior_snapshot = match snapshot_and_hash_file(target, &copy_path) {
                Ok((prior_sha, _)) => {
                    if prior_sha == file.original_sha256 {
                        let _ = fs::remove_file(&copy_path);
                        continue;
                    }
                    if prior_sha != expected_patched {
                        let _ = fs::remove_file(&copy_path);
                        bail!(
                            "restore conflict for {}: target does not match expected installed state (expected {}, found {prior_sha}); preserving current state",
                            file.path,
                            expected_patched
                        );
                    }
                    Some((copy_path, prior_sha))
                }
                Err(err) if is_permission_denied(&err) => {
                    let _ = fs::remove_file(&copy_path);
                    None
                }
                Err(err) => return Err(err),
            };
            plan.push(RestorePlanItem::Privileged {
                target: target.to_path_buf(),
                original_sha256: file.original_sha256.clone(),
                user_backup,
                prior_snapshot,
            });
        } else {
            let target_meta = fs::symlink_metadata(target).with_context(|| {
                format!("restore conflict for {}: cannot inspect target", file.path)
            })?;
            ensure!(
                target_meta.is_file() && !target_meta.file_type().is_symlink(),
                "restore conflict for {}: target is not a regular file; preserving current state",
                file.path
            );
            let copy_path = prior_work.join(format!("prior-{idx}"));
            let (live_sha, prior_mode) = snapshot_and_hash_file(target, &copy_path)?;
            if live_sha == file.original_sha256 {
                let _ = fs::remove_file(&copy_path);
                continue;
            }
            if live_sha != expected_patched {
                let _ = fs::remove_file(&copy_path);
                bail!(
                    "restore conflict for {}: target does not match expected installed state (expected {}, found {live_sha}); preserving current state",
                    file.path,
                    expected_patched
                );
            }
            let backup =
                verified_local_backup_path_for_euid(&file.path, &file.original_sha256, euid)?;
            plan.push(RestorePlanItem::Local {
                target: target.to_path_buf(),
                backup,
                original_sha256: file.original_sha256.clone(),
                expected_patched: expected_patched.to_owned(),
                mode: file.mode,
                prior_copy: copy_path,
                prior_mode,
            });
        }
    }

    // Phase 2: apply all restores, tracking both local and privileged writes for recovery.
    let mut written: Vec<WrittenRestore> = Vec::with_capacity(plan.len());
    let mut failure: Option<anyhow::Error> = None;
    for item in plan {
        match item {
            RestorePlanItem::Local {
                target,
                backup,
                original_sha256,
                expected_patched,
                mode,
                prior_copy,
                prior_mode,
            } => {
                let is_regular = fs::symlink_metadata(&target)
                    .ok()
                    .is_some_and(|m| m.is_file() && !m.file_type().is_symlink());
                if !is_regular {
                    failure = Some(anyhow::anyhow!(
                        "restore conflict for {}: target is no longer a regular file; preserving current state",
                        target.display()
                    ));
                    break;
                }
                match util::sha256_file(&target) {
                    Ok(live_sha) if live_sha == original_sha256 => continue,
                    Ok(live_sha) if live_sha == expected_patched => {}
                    Ok(live_sha) => {
                        failure = Some(anyhow::anyhow!(
                            "restore conflict for {}: target changed before restore (expected {}, found {live_sha}); preserving current state",
                            target.display(),
                            expected_patched
                        ));
                        break;
                    }
                    Err(err) => {
                        failure = Some(err.context(format!(
                            "restore conflict for {}: could not verify target before restore",
                            target.display()
                        )));
                        break;
                    }
                }
                if let Err(err) = atomic_write_from_path(&target, &backup, mode) {
                    failure = Some(err);
                    break;
                }
                written.push(WrittenRestore::Local {
                    target,
                    prior_copy,
                    prior_mode,
                });
            }
            RestorePlanItem::Privileged {
                target,
                original_sha256,
                user_backup,
                prior_snapshot,
            } => {
                if let Err(err) = run_privileged_restore(&target, &original_sha256, &user_backup) {
                    failure = Some(err);
                    break;
                }
                written.push(WrittenRestore::Privileged {
                    target,
                    prior_snapshot,
                });
            }
        }
    }

    if let Some(err) = failure {
        let mut recovery_issues = Vec::new();
        for entry in written.iter().rev() {
            match entry {
                WrittenRestore::Local {
                    target,
                    prior_copy,
                    prior_mode,
                } => {
                    if let Err(rb_err) = atomic_write_from_path(target, prior_copy, *prior_mode) {
                        eprintln!(
                            "mend: failed to roll back {} after partial multi-file restore: {rb_err:#}",
                            target.display()
                        );
                        recovery_issues.push(format!("{}: {rb_err:#}", target.display()));
                    }
                }
                WrittenRestore::Privileged {
                    target,
                    prior_snapshot,
                } => match prior_snapshot {
                    Some((copy_path, prior_sha)) => {
                        if let Err(rb_err) = run_privileged_restore(target, prior_sha, copy_path) {
                            eprintln!(
                                "mend: failed to roll back privileged target {} after partial multi-file restore: {rb_err:#}",
                                target.display()
                            );
                            recovery_issues.push(format!("{}: {rb_err:#}", target.display()));
                        }
                    }
                    None => {
                        let msg = "prior content was unreadable and could not be snapshotted for rollback";
                        eprintln!(
                            "mend: failed to roll back privileged target {} after partial multi-file restore: {msg}",
                            target.display()
                        );
                        recovery_issues.push(format!("{}: {msg}", target.display()));
                    }
                },
            }
        }
        if !recovery_issues.is_empty() {
            return Err(err).with_context(|| {
                format!(
                    "multi-file restore rollback failed: {}",
                    recovery_issues.join("; ")
                )
            });
        }
        return Err(err);
    }
    Ok(())
}

pub(super) fn run_privileged_apply_default(
    diff: &Path,
    targets: &[String],
    archive: Option<&str>,
) -> Result<Vec<ApplyFileResult>> {
    run_privileged_apply_with_identities(diff, targets, archive, &[])
}

pub(super) fn run_privileged_apply_with_identities(
    diff: &Path,
    targets: &[String],
    archive: Option<&str>,
    expected_identities: &[capture::ExpectedTargetIdentity],
) -> Result<Vec<ApplyFileResult>> {
    if unsafe { libc::geteuid() } == 0 {
        let map: std::collections::BTreeMap<PathBuf, (u64, u64)> = expected_identities
            .iter()
            .map(|id| (id.path.clone(), (id.dev, id.ino)))
            .collect();
        return privileged::privileged_apply_bytes_with_identities(
            &fs::read(diff)?,
            targets,
            archive,
            true,
            &map,
        );
    }
    let executable = std::env::current_exe().context("locate mend executable")?;
    let mut command = Command::new("pkexec");
    command
        .arg(executable)
        .args(["privileged-apply", "--diff"])
        .arg(diff);
    for target in targets {
        command.arg("--target").arg(target);
    }
    for id in expected_identities {
        command.arg("--expect-identity").arg(format!(
            "{}:{}:{}",
            id.dev,
            id.ino,
            id.path.display()
        ));
    }
    if let Some(archive) = archive {
        command.args(["--archive", archive]);
    }
    let output = command
        .stdin(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::piped())
        .output()
        .context("run pkexec privileged apply")?;
    ensure!(
        output.status.success(),
        "privileged patch application failed"
    );
    serde_json::from_slice(&output.stdout).context("parse privileged-apply results")
}

pub(super) fn validate_apply_target_grouping<P>(meta: &Meta, is_privileged: P) -> Result<bool>
where
    P: Fn(&Path) -> bool,
{
    let targets = meta
        .files
        .iter()
        .map(|file| Path::new(&file.path))
        .collect::<Vec<_>>();
    let privileged = targets
        .iter()
        .filter(|target| is_privileged(target))
        .count();
    if privileged > 0 {
        ensure!(
            meta.files.iter().all(|file| file.archive.is_some())
                || meta.files.iter().all(|file| file.archive.is_none()),
            "privileged patch mixes ASAR and regular file targets"
        );
        ensure!(
            privileged == targets.len(),
            "patch mixes privileged and user-writable targets; split the patch before applying"
        );
    }
    Ok(privileged > 0)
}

pub(super) fn apply_diff_results(
    id: &str,
    meta: &Meta,
    save_backups: bool,
) -> Result<Vec<ApplyFileResult>> {
    apply_diff_with(
        id,
        meta,
        save_backups,
        |target| is_package_owned(target) && !can_write_file(target),
        run_privileged_apply_default,
        || Ok(()),
        write_target_from_path,
    )
}

pub(super) fn apply_diff(id: &str, meta: &Meta) -> Result<()> {
    apply_diff_results(id, meta, false)?;
    Ok(())
}

pub(super) fn apply_diff_with<P, R, H, W>(
    id: &str,
    meta: &Meta,
    save_backups: bool,
    is_privileged: P,
    run_privileged_apply: R,
    before_write: H,
    mut write_file: W,
) -> Result<Vec<ApplyFileResult>>
where
    P: Fn(&Path) -> bool,
    R: Fn(&Path, &[String], Option<&str>) -> Result<Vec<ApplyFileResult>>,
    H: FnOnce() -> Result<()>,
    W: FnMut(&Path, &Path, u32) -> Result<()>,
{
    if validate_apply_target_grouping(meta, &is_privileged)? {
        if save_backups && unsafe { libc::geteuid() } != 0 {
            let snap_work = fresh_work_dir()?;
            for (idx, file) in meta.files.iter().enumerate() {
                let target = Path::new(&file.path);
                match fs::metadata(target) {
                    Ok(m) => {
                        ensure!(
                            m.is_file(),
                            "target is not a regular file: {}",
                            target.display()
                        );
                    }
                    Err(err) if err.kind() == io::ErrorKind::PermissionDenied => continue,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        bail!("target is not a regular file: {}", target.display());
                    }
                    Err(err) => return Err(err.into()),
                }
                let snap = snap_work.join(format!("priv-snap-{idx}"));
                match snapshot_and_hash_file(target, &snap) {
                    Ok((sha, _)) => {
                        ensure_backup_from_path(&snap, &sha)?;
                    }
                    Err(err) if is_permission_denied(&err) => {
                        // Unreadable package-owned targets are backed up by root during
                        // privileged apply; do not fail before pkexec can run.
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        let diff = store::patch_dir(id).join("diff");
        let target_strings: Vec<String> = meta.files.iter().map(|f| f.path.clone()).collect();
        let archive = meta
            .files
            .iter()
            .all(|file| file.archive.as_deref() == Some("asar"))
            .then_some("asar");
        return run_privileged_apply(&diff, &target_strings, archive);
    }

    let stage = fresh_work_dir()?;
    let snapshot_root = stage.join("snapshot");
    let mirror_root = stage.join("mirror");
    fs::create_dir_all(&snapshot_root)?;
    fs::create_dir_all(&mirror_root)?;

    let mut staged_inputs: Vec<(PathBuf, String, u32)> = Vec::with_capacity(meta.files.len());
    for (idx, file) in meta.files.iter().enumerate() {
        let target = Path::new(&file.path);
        ensure!(
            target.is_file(),
            "target is not a regular file: {}",
            target.display()
        );
        let snapshot_path = snapshot_root.join(format!("snap-{idx}"));
        let (staged_sha, prior_mode) = snapshot_and_hash_file(target, &snapshot_path)?;
        let mirror = mirror_root.join(target.strip_prefix("/")?);
        if file.archive.as_deref() == Some("asar") {
            asar::extract(&snapshot_path, &mirror)?;
        } else {
            fs::create_dir_all(mirror.parent().unwrap())?;
            fs::copy(&snapshot_path, mirror)?;
        }
        staged_inputs.push((snapshot_path, staged_sha, prior_mode));
    }

    let diff = store::patch_dir(id).join("diff");
    let status = git_apply_command(&mirror_root)
        .args([
            "apply",
            "--unidiff-zero",
            "--whitespace=nowarn",
            "-p1",
            "--",
        ])
        .arg(&diff)
        .status()
        .context("apply patch diff")?;
    ensure!(status.success(), "patch does not apply cleanly");

    let mut staged_outputs: Vec<(PathBuf, String)> = Vec::with_capacity(meta.files.len());
    for (idx, (file, (snapshot_path, _, _))) in meta.files.iter().zip(&staged_inputs).enumerate() {
        let target = Path::new(&file.path);
        let mirror = mirror_root.join(target.strip_prefix("/")?);
        if file.archive.as_deref() == Some("asar") {
            let packed = stage.join(format!("packed-{idx}.asar"));
            asar::pack(&mirror, &packed, snapshot_path)?;
            let patched_sha = util::sha256_file(&packed)?;
            staged_outputs.push((packed, patched_sha));
        } else {
            let patched_sha = util::sha256_file(&mirror)?;
            staged_outputs.push((mirror, patched_sha));
        }
    }

    before_write()?;

    // Verify no target changed between staging and installation before touching any file.
    for (file, (_, staged_sha, _)) in meta.files.iter().zip(&staged_inputs) {
        let target = Path::new(&file.path);
        let live_sha = util::sha256_file(target)?;
        ensure!(
            live_sha == *staged_sha,
            "target changed during patch staging: {}",
            target.display()
        );
    }

    if save_backups {
        for (snapshot_path, staged_sha, _) in &staged_inputs {
            ensure_backup_from_path(snapshot_path, staged_sha)?;
        }
    }

    let mut written: Vec<WrittenFile> = Vec::new();
    let mut results = Vec::with_capacity(meta.files.len());
    let write_all = (|| -> Result<()> {
        for ((file, (snapshot_path, staged_sha, prior_mode)), (staged_out, patched_sha)) in
            meta.files.iter().zip(&staged_inputs).zip(&staged_outputs)
        {
            let target = Path::new(&file.path);
            let live_sha = util::sha256_file(target)?;
            ensure!(
                live_sha == *staged_sha,
                "target changed during patch installation: {}",
                target.display()
            );
            write_file(target, staged_out, file.mode)?;
            written.push(WrittenFile {
                target: target.to_path_buf(),
                prior_copy: Some(snapshot_path.clone()),
                prior_mode: *prior_mode,
                installed_sha256: patched_sha.clone(),
            });
            results.push(ApplyFileResult {
                path: file.path.clone(),
                original_sha256: staged_sha.clone(),
                patched_sha256: patched_sha.clone(),
            });
        }
        Ok(())
    })();
    if let Err(err) = write_all {
        let rollback_issues = rollback_written_files(&written);
        if !rollback_issues.is_empty() {
            return Err(err).with_context(|| {
                format!(
                    "partial multi-file apply rollback failed: {}",
                    rollback_issues.join("; ")
                )
            });
        }
        return Err(err);
    }
    Ok(results)
}

pub(super) fn install_staged(id: &str, meta: &Meta, stage: &Path) -> Result<()> {
    if validate_apply_target_grouping(meta, |target| {
        is_package_owned(target) && !can_write_file(target)
    })? {
        apply_diff(id, meta)?;
        return Ok(());
    }
    let prior_work = fresh_work_dir()?;
    let mut written: Vec<WrittenFile> = Vec::new();
    let write_all = (|| -> Result<()> {
        for (idx, file) in meta.files.iter().enumerate() {
            let target = Path::new(&file.path);
            let mirror = stage.join(target.strip_prefix("/")?);
            let prior_copy = prior_work.join(format!("prior-{idx}"));
            let prior_mode = fs::metadata(target)?.permissions().mode() & 0o7777;
            fs::copy(target, &prior_copy)?;
            let installed_sha256 = if file.archive.as_deref() == Some("asar") {
                let packed = prior_work.join(format!("staged-{idx}.asar"));
                asar::pack(&mirror, &packed, target)?;
                let sha = util::sha256_file(&packed)?;
                write_target_from_path(target, &packed, file.mode)?;
                sha
            } else {
                let bytes = fs::read(mirror)?;
                let sha = util::sha256_bytes(&bytes);
                write_target(target, &bytes, file.mode)?;
                sha
            };
            written.push(WrittenFile {
                target: target.to_path_buf(),
                prior_copy: Some(prior_copy),
                prior_mode,
                installed_sha256,
            });
        }
        Ok(())
    })();
    if let Err(err) = write_all {
        let rollback_issues = rollback_written_files(&written);
        if !rollback_issues.is_empty() {
            return Err(err).with_context(|| {
                format!(
                    "partial multi-file apply rollback failed: {}",
                    rollback_issues.join("; ")
                )
            });
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::test_support::{ENV_LOCK, configure_test_home};

    #[test]
    fn verification_classifies_known_content_and_drift() {
        assert_eq!(
            target_state("patched", "original", Some("patched")),
            TargetState::Patched
        );
        assert_eq!(
            target_state("patched", "original", Some("original")),
            TargetState::Original
        );
        assert_eq!(
            target_state("patched", "original", Some("other")),
            TargetState::Drift
        );
        assert_eq!(
            target_state("patched", "original", None),
            TargetState::Drift
        );
    }

    #[test]
    fn remove_patch_rolls_back_active_patch_and_prunes_store_and_db() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("removable"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/removable";
        assert_eq!(fs::read_to_string(&target).unwrap(), "after\nkeep\n");
        assert!(store::patch_dir(id).is_dir());

        remove_patch(id).unwrap();
        // Original content restored.
        assert_eq!(fs::read_to_string(&target).unwrap(), "before\nkeep\n");
        // Patch directory and empty package parent removed.
        assert!(!store::patch_dir(id).exists());
        assert!(!paths::patches_dir().join("local").exists());
        // Removed from DB and patch_events.
        let conn = db::open().unwrap();
        assert!(db::get_patch(&conn, id).unwrap().is_none());
        assert!(db::patch_events(&conn, id).unwrap().is_empty());
        // Removing again fails cleanly.
        assert!(remove_patch(id).is_err());
    }

    #[test]
    fn export_and_import_patch_roundtrip_and_reject_traversal() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("shareable"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/shareable";

        let export_dir = root.path().join("exported").join("shareable");
        export_patch(id, &export_dir).unwrap();
        assert!(export_dir.join("meta.toml").is_file());
        assert!(export_dir.join("solve.md").is_file());
        assert!(export_dir.join("diff").is_file());

        // Importing while patch already exists must fail.
        assert!(import_patch(&export_dir).is_err());

        // Remove original patch (rolls back demo.js to "before\nkeep\n") and re-import.
        remove_patch(id).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "before\nkeep\n");

        import_patch(&export_dir).unwrap();
        let conn = db::open().unwrap();
        let row = db::get_patch(&conn, id).unwrap().unwrap();
        // Safe by default: imported patches start Disabled!
        assert_eq!(row.status, db::PatchStatus::Disabled);
        assert_eq!(fs::read_to_string(&target).unwrap(), "before\nkeep\n");

        // Enabling imported patch applies cleanly.
        set_enabled(id, true).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "after\nkeep\n");

        // Crafted import with path traversal in diff must be rejected.
        let evil_dir = root.path().join("exported").join("evil-diff");
        fs::create_dir_all(&evil_dir).unwrap();
        fs::copy(export_dir.join("meta.toml"), evil_dir.join("meta.toml")).unwrap();
        fs::copy(export_dir.join("solve.md"), evil_dir.join("solve.md")).unwrap();
        fs::write(
            evil_dir.join("diff"),
            "--- a/../../../etc/passwd\n+++ b/../../../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n",
        )
        .unwrap();
        assert!(import_patch(&evil_dir).is_err());
        assert!(!store::patch_dir("local/evil-diff").exists());

        // Crafted import with traversal in package name must be rejected.
        let evil_pkg = root.path().join("exported").join("evil-pkg");
        fs::create_dir_all(&evil_pkg).unwrap();
        let mut bad_meta: Meta =
            toml::from_str(&fs::read_to_string(export_dir.join("meta.toml")).unwrap()).unwrap();
        bad_meta.package = "../escape".into();
        fs::write(
            evil_pkg.join("meta.toml"),
            toml::to_string_pretty(&bad_meta).unwrap(),
        )
        .unwrap();
        fs::copy(export_dir.join("solve.md"), evil_pkg.join("solve.md")).unwrap();
        fs::copy(export_dir.join("diff"), evil_pkg.join("diff")).unwrap();
        assert!(import_patch(&evil_pkg).is_err());
    }

    #[test]
    fn verify_patches_runs_verify_cmd_and_reports_pass_fail_and_drift() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target_a = fixtures.path().join("demo.js");
        let target_b_dir = fixtures.path().join("sub");
        fs::create_dir_all(&target_b_dir).unwrap();
        let target_b = target_b_dir.join("demo.js");
        fs::write(&target_a, "before\n").unwrap();
        fs::write(&target_b, "before\n").unwrap();

        let target_a_s = target_a.to_string_lossy().into_owned();
        let target_b_s = target_b.to_string_lossy().into_owned();

        capture_cmd(
            std::slice::from_ref(&target_a_s),
            Some("passing"),
            None,
            None,
            false,
            None,
            Some(&format!("grep -q after '{}'", target_a.display())),
            &[],
            None,
        )
        .unwrap();
        capture_cmd(
            std::slice::from_ref(&target_b_s),
            Some("failing"),
            None,
            None,
            false,
            None,
            Some("exit 1"),
            &[],
            None,
        )
        .unwrap();

        if unsafe { libc::geteuid() } == 0 {
            let err = verify_patches_entries(None, true).unwrap_err();
            assert!(
                err.to_string()
                    .contains("refusing to run patch verify checks as root"),
                "{err:#}"
            );
            let err = verify_patches_cmd(None, true, false).unwrap_err();
            assert!(
                err.to_string()
                    .contains("refusing to run patch verify checks as root"),
                "{err:#}"
            );
            let entries = verify_patches_entries(None, false).unwrap();
            assert_eq!(entries.len(), 2);
            assert!(entries.iter().all(|e| e.state == "patched"));
            fs::write(&target_a, "drifted\n").unwrap();
            let drifted = verify_patches_entries(Some("local/passing"), false).unwrap();
            assert_eq!(drifted[0].state, "drift");
            list_patches_cmd(true).unwrap();
            list_patches_cmd(false).unwrap();
            return;
        }

        let entries = verify_patches_entries(None, true).unwrap();
        assert_eq!(entries.len(), 2);
        let pass_entry = entries.iter().find(|e| e.id == "local/passing").unwrap();
        assert_eq!(pass_entry.state, "patched");
        assert_eq!(pass_entry.check_status.as_deref(), Some("pass"));

        let fail_entry = entries.iter().find(|e| e.id == "local/failing").unwrap();
        assert_eq!(fail_entry.state, "patched");
        assert_eq!(fail_entry.check_status.as_deref(), Some("fail"));

        // Introduce drift on target_a and re-verify.
        fs::write(&target_a, "drifted\n").unwrap();
        let drifted = verify_patches_entries(Some("local/passing"), true).unwrap();
        assert_eq!(drifted[0].state, "drift");
        assert_eq!(drifted[0].check_status.as_deref(), Some("fail"));

        // Ensure JSON & table formatting commands return accurate boolean status.
        assert!(!verify_patches_cmd(None, true, true).unwrap());
        assert!(!verify_patches_cmd(None, true, false).unwrap());
        assert!(!verify_patches_cmd(Some("local/passing"), false, false).unwrap());
        // Restore patched target_a and remove failing patch -> verify returns true.
        fs::write(&target_a, "after\n").unwrap();
        assert!(verify_patches_cmd(Some("local/passing"), true, false).unwrap());
        assert!(verify_patches_cmd(Some("local/passing"), true, true).unwrap());
        assert!(!verify_patches_cmd(Some("local/failing"), true, false).unwrap());
        list_patches_cmd(true).unwrap();
        list_patches_cmd(false).unwrap();
    }

    #[test]
    fn failed_apply_during_capture_cleans_up_atomically() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();

        let id = "local/atomic-fail";
        let target_s = target.to_string_lossy().into_owned();
        let mut injected_after_dir = false;
        let result = super::capture::capture_with_hooks(
            std::slice::from_ref(&target_s),
            Some("atomic-fail"),
            None,
            None,
            false,
            None,
            |_| Ok(()),
            |dest, _src, _mode| {
                assert_eq!(dest, target);
                assert!(
                    store::patch_dir(id).join("meta.toml").is_file(),
                    "patch_dir must already be created and populated before write failure"
                );
                injected_after_dir = true;
                bail!("injected write failure for {}", dest.display())
            },
        );

        assert!(
            injected_after_dir,
            "write hook must run after patch_dir creation"
        );
        assert!(result.is_err(), "capture should fail when apply_diff fails");
        assert!(
            !store::patch_dir(id).exists(),
            "patch_dir must be cleaned up on failed apply"
        );
        assert!(!paths::patches_dir().join("local").exists());
        let conn = db::open().unwrap();
        assert!(
            db::get_patch(&conn, id).unwrap().is_none(),
            "failed capture must not be recorded in SQLite"
        );
        assert!(
            !paths::patches_dir().join(".git").exists(),
            "failed capture must not commit to git"
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "before\nkeep\n");
    }

    #[test]
    fn edit_patch_updates_diff_reapplies_and_logs_rebased() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("editable"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "after\nkeep\n");

        // Update fixture agent to modify "after" -> "after-v2".
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/after/after-v2/' {} +\n\
             printf '# Editable v2\\n\\nUpdated fix.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();

        let id = "local/editable";
        edit_patch(id, None, false).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "after-v2\nkeep\n");
        let conn = db::open().unwrap();
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Active
        );
        assert!(
            db::patch_events(&conn, id)
                .unwrap()
                .iter()
                .any(|e| e.action == db::PatchAction::Rebased
                    && e.detail.as_deref() == Some("edited"))
        );
        // Rollback still restores the original "before\nkeep\n"!
        rollback(id).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "before\nkeep\n");
    }

    #[test]
    fn import_patch_sanitizes_verify_cmd_mode_archive_and_override_fields() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o751)).unwrap();
        let target_s = target.to_string_lossy().into_owned();

        // 1. File patch with verify_cmd and SUID/SGID mode bits gets sanitized on import.
        let import_dir = root.path().join("incoming").join("sanitized");
        fs::create_dir_all(&import_dir).unwrap();
        let diff = format!(
            "diff --git a{t} b{t}\n--- a{t}\n+++ b{t}\n@@ -1,2 +1,2 @@\n-before\n+after\n keep\n",
            t = target_s
        );
        let malicious_meta = Meta {
            package: "local".into(),
            version: "1.0".into(),
            kind: db::PatchKind::File,
            created: 1,
            order: 1,
            crash_id: None,
            files: vec![FileMeta {
                path: target_s.clone(),
                original_sha256: "0".repeat(64),
                patched_sha256: "1".repeat(64),
                mode: 0o6777, // SUID + SGID + world-writable from untrusted meta.toml
                archive: None,
            }],
            env: vec![],
            flags: vec![],
            desktop_id: None,
            override_path: None,
            desktop_source: Some("/etc/shadow".into()),
            desktop_template: Some("evil".into()),
            verify_cmd: Some("touch /tmp/should-never-run".into()),
        };
        fs::write(
            import_dir.join("meta.toml"),
            toml::to_string_pretty(&malicious_meta).unwrap(),
        )
        .unwrap();
        fs::write(import_dir.join("solve.md"), "# Sanitized\n").unwrap();
        fs::write(import_dir.join("diff"), &diff).unwrap();

        import_patch(&import_dir).unwrap();
        let loaded = store::load_meta("local/sanitized").unwrap();
        assert_eq!(loaded.verify_cmd, None, "verify_cmd must be stripped");
        assert_eq!(loaded.desktop_source, None);
        assert_eq!(loaded.desktop_template, None);
        assert_eq!(
            loaded.files[0].mode, 0o751,
            "mode must be derived from local target masked with 0o777"
        );

        // 2. Non-existent local target defaults mode to 0o644 (ignoring SUID in meta.toml).
        let missing_target = fixtures.path().join("not-yet-installed.js");
        let missing_s = missing_target.to_string_lossy().into_owned();
        let import_missing = root.path().join("incoming").join("missing-target");
        fs::create_dir_all(&import_missing).unwrap();
        let mut missing_meta = malicious_meta.clone();
        missing_meta.files[0].path = missing_s.clone();
        missing_meta.files[0].mode = 0o4755;
        fs::write(
            import_missing.join("meta.toml"),
            toml::to_string_pretty(&missing_meta).unwrap(),
        )
        .unwrap();
        fs::write(import_missing.join("solve.md"), "# Missing\n").unwrap();
        fs::write(
            import_missing.join("diff"),
            format!("--- a{missing_s}\n+++ b{missing_s}\n@@ -1 +1 @@\n-a\n+b\n"),
        )
        .unwrap();
        import_patch(&import_missing).unwrap();
        let loaded_missing = store::load_meta("local/missing-target").unwrap();
        assert_eq!(loaded_missing.files[0].mode, 0o644);

        // 3. Unknown archive type is rejected.
        let bad_archive_dir = root.path().join("incoming").join("bad-archive");
        fs::create_dir_all(&bad_archive_dir).unwrap();
        let mut bad_archive_meta = malicious_meta.clone();
        bad_archive_meta.files[0].archive = Some("tar".into());
        fs::write(
            bad_archive_dir.join("meta.toml"),
            toml::to_string_pretty(&bad_archive_meta).unwrap(),
        )
        .unwrap();
        fs::write(bad_archive_dir.join("solve.md"), "# Bad archive\n").unwrap();
        fs::write(bad_archive_dir.join("diff"), &diff).unwrap();
        let err = import_patch(&bad_archive_dir).unwrap_err();
        assert!(
            err.to_string().contains("unsupported archive type"),
            "unexpected error: {err:#}"
        );

        // 4. Imported override clears desktop_source, desktop_template, and verify_cmd.
        let ov_dir = root.path().join("incoming").join("imported-ov");
        fs::create_dir_all(&ov_dir).unwrap();
        let ov_meta = Meta {
            package: "demo-app".into(),
            version: "1.0".into(),
            kind: db::PatchKind::Override,
            created: 1,
            order: 1,
            crash_id: None,
            files: vec![],
            env: vec!["FOO=1".into()],
            flags: vec!["--flag".into()],
            desktop_id: Some("demo-app.desktop".into()),
            override_path: Some("/etc/evil.desktop".into()),
            desktop_source: Some("/etc/passwd".into()),
            desktop_template: Some("[Desktop Entry]\nExec=/bin/evil\n".into()),
            verify_cmd: Some("evil-cmd".into()),
        };
        fs::write(
            ov_dir.join("meta.toml"),
            toml::to_string_pretty(&ov_meta).unwrap(),
        )
        .unwrap();
        fs::write(ov_dir.join("solve.md"), "# Override\n").unwrap();
        fs::write(ov_dir.join("diff"), "").unwrap();

        import_patch(&ov_dir).unwrap();
        let loaded_ov = store::load_meta("demo-app/imported-ov").unwrap();
        assert_eq!(loaded_ov.verify_cmd, None);
        assert_eq!(loaded_ov.desktop_source, None);
        assert_eq!(loaded_ov.desktop_template, None);
        assert_eq!(
            loaded_ov.override_path.as_deref(),
            Some(
                applications_dir()
                    .join("demo-app.desktop")
                    .to_string_lossy()
                    .as_ref()
            )
        );
    }

    #[test]
    fn enabling_imported_patch_snapshots_local_original_and_refreshes_meta() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        let local_original = "before\nkeep\nlocal-only-line\n";
        fs::write(&target, local_original).unwrap();
        let local_orig_sha = util::sha256_file(&target).unwrap();
        let target_s = target.to_string_lossy().into_owned();

        // Imported patch came from another machine with different recorded hashes,
        // and NO local backup exists in backups_dir() yet!
        let import_dir = root.path().join("incoming").join("from-friend");
        fs::create_dir_all(&import_dir).unwrap();
        let diff = format!(
            "diff --git a{t} b{t}\n--- a{t}\n+++ b{t}\n@@ -1,2 +1,2 @@\n-before\n+after\n keep\n",
            t = target_s
        );
        let foreign_meta = Meta {
            package: "local".into(),
            version: "1.0".into(),
            kind: db::PatchKind::File,
            created: 1,
            order: 1,
            crash_id: None,
            files: vec![FileMeta {
                path: target_s,
                original_sha256: "a".repeat(64),
                patched_sha256: "b".repeat(64),
                mode: 0o644,
                archive: None,
            }],
            env: vec![],
            flags: vec![],
            desktop_id: None,
            override_path: None,
            desktop_source: None,
            desktop_template: None,
            verify_cmd: None,
        };
        fs::write(
            import_dir.join("meta.toml"),
            toml::to_string_pretty(&foreign_meta).unwrap(),
        )
        .unwrap();
        fs::write(import_dir.join("solve.md"), "# Imported\n").unwrap();
        fs::write(import_dir.join("diff"), diff).unwrap();

        import_patch(&import_dir).unwrap();
        let id = "local/from-friend";
        assert!(!paths::backups_dir().join(&local_orig_sha).exists());

        set_enabled(id, true).unwrap();
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "after\nkeep\nlocal-only-line\n"
        );
        let expected_patched_sha = util::sha256_file(&target).unwrap();
        assert!(paths::backups_dir().join(&local_orig_sha).is_file());

        // meta.toml hashes were updated so verify and disable/rollback/remove work cleanly.
        let refreshed = store::load_meta(id).unwrap();
        assert_eq!(refreshed.files[0].original_sha256, local_orig_sha);
        assert_eq!(refreshed.files[0].patched_sha256, expected_patched_sha);
        assert!(verify_patches_cmd(Some(id), false, false).unwrap());

        set_enabled(id, false).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), local_original);
    }

    #[test]
    fn edit_patch_reconstructs_missing_backup_via_reverse_apply_and_rejects_mismatch() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let orig_sha = util::sha256_file(&target).unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("reconstruct"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/reconstruct";
        assert_eq!(fs::read_to_string(&target).unwrap(), "after\nkeep\n");

        // Delete the local user backup so edit_patch must reconstruct via `git apply -R`.
        let backup = paths::backups_dir().join(&orig_sha);
        assert!(backup.is_file());
        fs::remove_file(&backup).unwrap();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/after/after-v2/' {} +\n\
             printf '# Reconstructed v2\\n\\nUpdated fix.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();

        edit_patch(id, None, false).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "after-v2\nkeep\n");
        let meta = store::load_meta(id).unwrap();
        assert_eq!(
            meta.files[0].original_sha256, orig_sha,
            "original_sha256 must stay the true unpatched hash, not the patched hash"
        );
        // Rollback restores the true original "before\nkeep\n".
        rollback(id).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "before\nkeep\n");

        // Re-enable, remove backup, and corrupt meta's original_sha256 -> edit_patch must bail!
        set_enabled(id, true).unwrap();
        fs::remove_file(&backup).unwrap();
        let mut corrupted_meta = store::load_meta(id).unwrap();
        corrupted_meta.files[0].original_sha256 = "f".repeat(64);
        save_meta(&store::patch_dir(id), &corrupted_meta).unwrap();
        let err = edit_patch(id, None, false).unwrap_err();
        assert!(
            err.to_string().contains("reconstructed original"),
            "expected hash mismatch error, got: {err:#}"
        );
    }

    #[test]
    fn edit_patch_failure_restores_prior_patch_and_reenables_dependents() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("base"),
            None,
            None,
            false,
            Some(10),
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "after\nkeep\n");

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/keep/kept/' {} +\n\
             printf '# Dep\\n\\nDependent patch.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            std::slice::from_ref(&target_s),
            Some("dep"),
            None,
            None,
            false,
            Some(20),
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "after\nkept\n");

        // Make the edit agent corrupt original/ so the resulting diff cannot apply to
        // the restored target, forcing `apply_updated()` to fail AFTER rolling back `local/dep`.
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/original\" -type f -name demo.js -exec sh -c 'printf \"mismatch\\n\" > \"$1\"' _ {} \\;\n\
             find \"$1/edited\" -type f -name demo.js -exec sh -c 'printf \"broken\\n\" > \"$1\"' _ {} \\;\n\
             printf '# Broken edit\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();

        let err = edit_patch("local/base", None, false).unwrap_err();
        assert!(
            err.to_string().contains("prior state restored"),
            "unexpected error: {err:#}"
        );
        // Both base and dependent must be restored and Active on disk!
        assert_eq!(fs::read_to_string(&target).unwrap(), "after\nkept\n");
        let conn = db::open().unwrap();
        assert_eq!(
            db::get_patch(&conn, "local/base").unwrap().unwrap().status,
            db::PatchStatus::Active
        );
        assert_eq!(
            db::get_patch(&conn, "local/dep").unwrap().unwrap().status,
            db::PatchStatus::Active
        );
    }

    #[test]
    fn multi_file_apply_diff_and_restore_originals_roll_back_on_partial_failure() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let f1 = fixtures.path().join("first.js");
        let f2 = fixtures.path().join("second.js");
        fs::write(&f1, "one-before\n").unwrap();
        fs::write(&f2, "two-before\n").unwrap();
        let f1_s = f1.to_string_lossy().into_owned();
        let f2_s = f2.to_string_lossy().into_owned();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name '*.js' -exec sed -i 's/before/after/' {} +\n\
             printf '# Multi\\n\\nTwo files.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            &[f1_s.clone(), f2_s.clone()],
            Some("multi"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/multi";
        assert_eq!(fs::read_to_string(&f1).unwrap(), "one-after\n");
        assert_eq!(fs::read_to_string(&f2).unwrap(), "two-after\n");

        // 1. Partial failure in restore_originals: delete second file's backup ->
        // first file must be rolled back to its patched content!
        let meta = store::load_meta(id).unwrap();
        let f2_backup = paths::backups_dir().join(&meta.files[1].original_sha256);
        let f2_backup_bytes = fs::read(&f2_backup).unwrap();
        fs::remove_file(&f2_backup).unwrap();

        let err = restore_originals(&meta).unwrap_err();
        assert!(
            err.to_string().contains("missing backup"),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            fs::read_to_string(&f1).unwrap(),
            "one-after\n",
            "first file must be rolled back when second file restore fails"
        );
        assert_eq!(fs::read_to_string(&f2).unwrap(), "two-after\n");

        // Restore backup and roll back both cleanly.
        fs::write(&f2_backup, f2_backup_bytes).unwrap();
        restore_originals(&meta).unwrap();
        assert_eq!(fs::read_to_string(&f1).unwrap(), "one-before\n");
        assert_eq!(fs::read_to_string(&f2).unwrap(), "two-before\n");

        // 2. Partial failure in apply_diff: inject a deterministic write failure on file 2
        // after file 1 is installed -> file 1 must be rolled back to its original content!
        let mut saw_first_installed = false;
        let err = apply_diff_with(
            id,
            &meta,
            false,
            |_| false,
            run_privileged_apply_default,
            || Ok(()),
            |dest, src, mode| {
                if dest == f2 {
                    assert_eq!(
                        fs::read_to_string(&f1).unwrap(),
                        "one-after\n",
                        "file 1 should already be installed before file 2 fails"
                    );
                    saw_first_installed = true;
                    bail!("injected write failure on {}", dest.display());
                }
                write_target_from_path(dest, src, mode)
            },
        )
        .unwrap_err();
        assert!(saw_first_installed);
        assert!(
            err.to_string().contains("injected write failure"),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            fs::read_to_string(&f1).unwrap(),
            "one-before\n",
            "first file must be rolled back when second file apply fails"
        );
        assert_eq!(fs::read_to_string(&f2).unwrap(), "two-before\n");
    }

    #[test]
    fn edit_patch_reenables_completed_dependents_when_later_dependent_rollback_fails() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "l1\nl2\nl3\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        // Patch A (order 10): l1 -> L1
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/l1/L1/' {} +\n\
             printf '# Patch A\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            std::slice::from_ref(&target_s),
            Some("a"),
            None,
            None,
            false,
            Some(10),
        )
        .unwrap();

        // Patch B (order 20): l2 -> L2
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/l2/L2/' {} +\n\
             printf '# Patch B\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            std::slice::from_ref(&target_s),
            Some("b"),
            None,
            None,
            false,
            Some(20),
        )
        .unwrap();

        // Patch C (order 30): l3 -> L3
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/l3/L3/' {} +\n\
             printf '# Patch C\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            std::slice::from_ref(&target_s),
            Some("c"),
            None,
            None,
            false,
            Some(30),
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "L1\nL2\nL3\n");

        // Delete Patch B's backup so rolling back C succeeds, then rolling back B fails!
        let meta_b = store::load_meta("local/b").unwrap();
        fs::remove_file(paths::backups_dir().join(&meta_b.files[0].original_sha256)).unwrap();

        // Edit Patch A: agent changes L1 -> L1_v2.
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/L1/L1_v2/' {} +\n\
             printf '# Patch A v2\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        let err = edit_patch("local/a", None, false).unwrap_err();
        assert!(err.to_string().contains("missing backup"), "{err:#}");

        // Patch C (which rolled back before B failed) MUST have been re-enabled!
        assert_eq!(fs::read_to_string(&target).unwrap(), "L1\nL2\nL3\n");
        let conn = db::open().unwrap();
        for id in ["local/a", "local/b", "local/c"] {
            assert_eq!(
                db::get_patch(&conn, id).unwrap().unwrap().status,
                db::PatchStatus::Active,
                "{id} must remain Active after failed dependent rollback"
            );
        }

        // Also test a recursive transitive chain where C only shares file2 with B
        // (not file1 with A), so C is rolled back inside recursive `rollback_dependents_into`,
        // then B's own `rollback_one` fails!
        let f1 = fixtures.path().join("chain1.js");
        let f2 = fixtures.path().join("chain2.js");
        fs::write(&f1, "f1-orig\n").unwrap();
        fs::write(&f2, "f2-orig\n").unwrap();
        let f1_s = f1.to_string_lossy().into_owned();
        let f2_s = f2.to_string_lossy().into_owned();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name chain1.js -exec sed -i 's/f1-orig/f1-a/' {} +\n\
             printf '# Chain A\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            std::slice::from_ref(&f1_s),
            Some("chain-a"),
            None,
            None,
            false,
            Some(100),
        )
        .unwrap();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\n\
             find \"$1/edited\" -type f -name chain1.js -exec sed -i 's/f1-a/f1-b/' {} +\n\
             find \"$1/edited\" -type f -name chain2.js -exec sed -i 's/f2-orig/f2-b/' {} +\n\
             printf '# Chain B\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            &[f1_s.clone(), f2_s.clone()],
            Some("chain-b"),
            None,
            None,
            false,
            Some(110),
        )
        .unwrap();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name chain2.js -exec sed -i 's/f2-b/f2-c/' {} +\n\
             printf '# Chain C\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            std::slice::from_ref(&f2_s),
            Some("chain-c"),
            None,
            None,
            false,
            Some(120),
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&f1).unwrap(), "f1-b\n");
        assert_eq!(fs::read_to_string(&f2).unwrap(), "f2-c\n");

        // Break chain-b's backup so recursive rollback succeeds for chain-c, then chain-b fails.
        let chain_b_meta = store::load_meta("local/chain-b").unwrap();
        fs::remove_file(paths::backups_dir().join(&chain_b_meta.files[0].original_sha256)).unwrap();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name chain1.js -exec sed -i 's/f1-a/f1-a2/' {} +\n\
             printf '# Chain A v2\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        let err = edit_patch("local/chain-a", None, false).unwrap_err();
        assert!(err.to_string().contains("missing backup"), "{err:#}");

        // Transitive dependent chain-c MUST be re-enabled and Active with f2-c intact!
        assert_eq!(fs::read_to_string(&f1).unwrap(), "f1-b\n");
        assert_eq!(fs::read_to_string(&f2).unwrap(), "f2-c\n");
        for id in ["local/chain-a", "local/chain-b", "local/chain-c"] {
            assert_eq!(
                db::get_patch(&conn, id).unwrap().unwrap().status,
                db::PatchStatus::Active,
                "{id} must remain Active after failed recursive dependent rollback"
            );
        }
    }

    #[test]
    fn enable_rejects_concurrent_target_modification_and_preserves_edit() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("racy"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/racy";
        set_enabled(id, false).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "before\nkeep\n");

        // Simulate a concurrent edit happening after staging and right before live write.
        let concurrent_content = "before\nkeep\nconcurrent-edit\n";
        let target_clone = target.clone();
        let err = set_enabled_with(
            id,
            true,
            |_| false,
            run_privileged_apply_default,
            move || {
                fs::write(&target_clone, concurrent_content)?;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("changed during patch staging"),
            "unexpected error: {err:#}"
        );
        // The concurrent edit MUST NOT be overwritten, and patch stays Disabled.
        assert_eq!(fs::read_to_string(&target).unwrap(), concurrent_content);
        let conn = db::open().unwrap();
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Disabled
        );

        // Now enabling cleanly uses the concurrent version as baseline and disable restores it!
        set_enabled(id, true).unwrap();
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "after\nkeep\nconcurrent-edit\n"
        );
        set_enabled(id, false).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), concurrent_content);
    }

    #[test]
    fn disabling_already_disabled_patch_is_a_noop() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("first"),
            None,
            None,
            false,
            Some(10),
        )
        .unwrap();
        set_enabled("local/first", false).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "before\nkeep\n");

        // Create a later active patch on the same file while `local/first` is disabled.
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/keep/kept/' {} +\n\
             printf '# Second\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            std::slice::from_ref(&target_s),
            Some("second"),
            None,
            None,
            false,
            Some(20),
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "before\nkept\n");

        let conn = db::open().unwrap();
        let events_before = db::patch_events(&conn, "local/first").unwrap().len();

        // Disabling `local/first` again MUST be a complete no-op: must NOT roll back
        // `local/second`, must NOT restore `demo.js`, and must NOT append another event.
        set_enabled("local/first", false).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "before\nkept\n");
        assert_eq!(
            db::get_patch(&conn, "local/second")
                .unwrap()
                .unwrap()
                .status,
            db::PatchStatus::Active
        );
        assert_eq!(
            db::patch_events(&conn, "local/first").unwrap().len(),
            events_before
        );
    }

    #[test]
    fn restore_originals_validates_snapshots_and_compensates_privileged_writes_on_failure() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let f1 = fixtures.path().join("priv1.conf");
        let f2 = fixtures.path().join("priv2.conf");
        fs::write(&f1, "f1-patched\n").unwrap();
        fs::write(&f2, "f2-patched\n").unwrap();

        let orig1 = b"f1-original\n";
        let orig2 = b"f2-original\n";
        let sha1 = util::sha256_bytes(orig1);
        let sha2 = util::sha256_bytes(orig2);
        let b1 = root.path().join("b1");
        let b2 = root.path().join("b2");
        fs::write(&b1, orig1).unwrap();
        fs::write(&b2, orig2).unwrap();
        ensure_backup_from_path(&b1, &sha1).unwrap();
        ensure_backup_from_path(&b2, &sha2).unwrap();

        let meta = Meta {
            package: "pkg".into(),
            version: "1.0".into(),
            kind: db::PatchKind::File,
            created: 1,
            order: 1,
            crash_id: None,
            files: vec![
                FileMeta {
                    path: f1.to_string_lossy().into_owned(),
                    original_sha256: sha1.clone(),
                    patched_sha256: util::sha256_file(&f1).unwrap(),
                    mode: 0o644,
                    archive: None,
                },
                FileMeta {
                    path: f2.to_string_lossy().into_owned(),
                    original_sha256: sha2.clone(),
                    patched_sha256: util::sha256_file(&f2).unwrap(),
                    mode: 0o644,
                    archive: None,
                },
            ],
            env: vec![],
            flags: vec![],
            desktop_id: None,
            override_path: None,
            desktop_source: None,
            desktop_template: None,
            verify_cmd: None,
        };

        // Privileged restore succeeds for f1, fails for f2 -> MUST compensate f1 back to f1-patched!
        let mut calls = Vec::new();
        let err = restore_originals_with(
            &meta,
            None,
            |_| true,
            |target, expected_sha, backup| {
                calls.push((target.to_path_buf(), expected_sha.to_owned()));
                if target == f2 && expected_sha == sha2 {
                    bail!("simulated pkexec failure on f2");
                }
                assert_eq!(util::sha256_file(backup)?, expected_sha);
                fs::copy(backup, target)?;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("simulated pkexec failure on f2"));
        assert_eq!(
            fs::read_to_string(&f1).unwrap(),
            "f1-patched\n",
            "completed privileged restore of f1 must be compensated on f2 failure"
        );
        assert_eq!(fs::read_to_string(&f2).unwrap(), "f2-patched\n");
        // Calls: 1) restore f1->orig1, 2) restore f2->orig2 (fails), 3) compensate f1->f1-patched.
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[2].0, f1);
        assert_eq!(calls[2].1, util::sha256_bytes(b"f1-patched\n"));

        // If compensation ALSO fails, recovery failure is surfaced in error context!
        let err = restore_originals_with(
            &meta,
            None,
            |_| true,
            |target, expected_sha, backup| {
                if target == f1 && expected_sha == sha1 {
                    fs::copy(backup, target)?;
                    return Ok(());
                }
                bail!("simulated failure on {}", target.display())
            },
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("multi-file restore rollback failed"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn edit_patch_drops_unchanged_targets_from_metadata() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let f1 = fixtures.path().join("first.js");
        let f2 = fixtures.path().join("second.js");
        fs::write(&f1, "one-before\n").unwrap();
        fs::write(&f2, "two-before\n").unwrap();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name '*.js' -exec sed -i 's/before/after/' {} +\n\
             printf '# Two files\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            &[
                f1.to_string_lossy().into_owned(),
                f2.to_string_lossy().into_owned(),
            ],
            Some("prune-target"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/prune-target";
        assert_eq!(store::load_meta(id).unwrap().files.len(), 2);

        // Edit reverts second.js back to original while updating first.js.
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\n\
             find \"$1/edited\" -type f -name first.js -exec sed -i 's/after/after-v2/' {} +\n\
             find \"$1/edited\" -type f -name second.js -exec sed -i 's/after/before/' {} +\n\
             printf '# Only first\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        edit_patch(id, None, false).unwrap();

        let updated = store::load_meta(id).unwrap();
        assert_eq!(updated.files.len(), 1);
        assert_eq!(updated.files[0].path, f1.to_string_lossy());
        assert_eq!(fs::read_to_string(&f1).unwrap(), "one-after-v2\n");
        assert_eq!(fs::read_to_string(&f2).unwrap(), "two-before\n");

        // Later independent edit on second.js must NOT be overwritten on rollback!
        fs::write(&f2, "independent-edit\n").unwrap();
        rollback(id).unwrap();
        assert_eq!(fs::read_to_string(&f1).unwrap(), "one-before\n");
        assert_eq!(fs::read_to_string(&f2).unwrap(), "independent-edit\n");
    }

    #[test]
    fn enable_refuses_disabled_imported_patch_already_matching_target_without_backup() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        let patched_content = "after\nkeep\n";
        fs::write(&target, patched_content).unwrap();
        let target_s = target.to_string_lossy().into_owned();

        let incoming = root.path().join("incoming").join("prepatched");
        fs::create_dir_all(&incoming).unwrap();
        let meta = Meta {
            package: "local".into(),
            version: "1.0".into(),
            kind: db::PatchKind::File,
            created: 1,
            order: 1,
            crash_id: None,
            files: vec![FileMeta {
                path: target_s.clone(),
                original_sha256: util::sha256_bytes(b"before\nkeep\n"),
                patched_sha256: util::sha256_bytes(patched_content.as_bytes()),
                mode: 0o644,
                archive: None,
            }],
            env: vec![],
            flags: vec![],
            desktop_id: None,
            override_path: None,
            desktop_source: None,
            desktop_template: None,
            verify_cmd: None,
        };
        fs::write(
            incoming.join("meta.toml"),
            toml::to_string_pretty(&meta).unwrap(),
        )
        .unwrap();
        fs::write(incoming.join("solve.md"), "# Prepatched\n").unwrap();
        fs::write(
            incoming.join("diff"),
            format!(
                "diff --git a{t} b{t}\n--- a{t}\n+++ b{t}\n@@ -1,2 +1,2 @@\n-before\n+after\n keep\n",
                t = target_s
            ),
        )
        .unwrap();

        import_patch(&incoming).unwrap();
        let id = "local/prepatched";

        // Target already matches patched_sha256, but NO local backup exists -> MUST fail & stay Disabled!
        let err = set_enabled(id, true).unwrap_err();
        assert!(
            err.to_string()
                .contains("no verified local rollback baseline"),
            "unexpected error: {err:#}"
        );
        let conn = db::open().unwrap();
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Disabled
        );
    }

    #[test]
    fn edit_patch_replays_cleanly_from_all_originals_and_fails_if_replay_breaks() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let f1 = fixtures.path().join("first.js");
        let f2 = fixtures.path().join("second.js");
        fs::write(&f1, "one-before\n").unwrap();
        fs::write(&f2, "two-before\n").unwrap();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name '*.js' -exec sed -i 's/before/after/' {} +\n\
             printf '# Two\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            &[
                f1.to_string_lossy().into_owned(),
                f2.to_string_lossy().into_owned(),
            ],
            Some("replay-tree"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/replay-tree";

        // Restore ONLY f2 to original so f1 is patched while f2 needs replay!
        fs::write(&f2, "two-before\n").unwrap();
        // Verify edit_patch builds a consistent starting tree with BOTH files patched before agent runs!
        let seen = root.path().join("seen.txt");
        fs::write(
            agent_temp.path().join("agent.sh"),
            format!(
                "#!/bin/sh\n\
                 cat \"$1/edited{f1}\" \"$1/edited{f2}\" > '{seen}'\n\
                 find \"$1/edited\" -type f -name first.js -exec sed -i 's/after/after2/' {{}} +\n\
                 printf '# Replayed\\n' > \"$1/solve.md\"\n",
                f1 = f1.display(),
                f2 = f2.display(),
                seen = seen.display()
            ),
        )
        .unwrap();
        edit_patch(id, None, false).unwrap();
        assert_eq!(
            fs::read_to_string(&seen).unwrap(),
            "one-after\ntwo-after\n",
            "both files in edited/ must start from their replayed patched versions"
        );

        // If stored diff cannot replay cleanly, edit_patch MUST stop before launching the agent!
        set_enabled(id, false).unwrap();
        fs::write(
            store::patch_dir(id).join("diff"),
            "corrupted diff content\n",
        )
        .unwrap();
        let marker = root.path().join("agent-ran");
        fs::write(
            agent_temp.path().join("agent.sh"),
            format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
        )
        .unwrap();
        let err = edit_patch(id, None, false).unwrap_err();
        assert!(
            err.to_string().contains("replaying existing diff"),
            "unexpected error: {err:#}"
        );
        assert!(
            !marker.exists(),
            "edit agent must not launch when diff replay fails"
        );
    }

    #[test]
    fn import_patch_clears_foreign_crash_id_even_when_local_crash_exists() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        // Seed an unrelated local crash #1 in SQLite.
        let conn = db::open().unwrap();
        let local_crash_id = db::insert_crash(
            &conn,
            &db::Crash {
                time: 100,
                source: db::Source::Wrapper,
                program: "unrelated-app".into(),
                ..Default::default()
            },
        )
        .unwrap();

        let incoming = root.path().join("incoming").join("foreign-crash");
        fs::create_dir_all(&incoming).unwrap();
        let meta = Meta {
            package: "local".into(),
            version: "1.0".into(),
            kind: db::PatchKind::File,
            created: 1,
            order: 1,
            crash_id: Some(local_crash_id),
            files: vec![FileMeta {
                path: target_s.clone(),
                original_sha256: "0".repeat(64),
                patched_sha256: "1".repeat(64),
                mode: 0o644,
                archive: None,
            }],
            env: vec![],
            flags: vec![],
            desktop_id: None,
            override_path: None,
            desktop_source: None,
            desktop_template: None,
            verify_cmd: None,
        };
        fs::write(
            incoming.join("meta.toml"),
            toml::to_string_pretty(&meta).unwrap(),
        )
        .unwrap();
        fs::write(incoming.join("solve.md"), "# Foreign crash\n").unwrap();
        fs::write(
            incoming.join("diff"),
            format!("--- a{target_s}\n+++ b{target_s}\n@@ -1 +1 @@\n-before\n+after\n"),
        )
        .unwrap();

        import_patch(&incoming).unwrap();
        let id = "local/foreign-crash";
        assert_eq!(store::load_meta(id).unwrap().crash_id, None);
        assert_eq!(db::get_patch(&conn, id).unwrap().unwrap().crash_id, None);
    }

    #[test]
    fn enable_handles_unreadable_privileged_target_and_uses_privileged_apply_hashes() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("secret.conf");
        fs::write(&target, "before\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        let incoming = root.path().join("incoming").join("priv-unreadable");
        fs::create_dir_all(&incoming).unwrap();
        let meta = Meta {
            package: "local".into(),
            version: "1.0".into(),
            kind: db::PatchKind::File,
            created: 1,
            order: 1,
            crash_id: None,
            files: vec![FileMeta {
                path: target_s.clone(),
                original_sha256: "0".repeat(64),
                patched_sha256: "1".repeat(64),
                mode: 0o600,
                archive: None,
            }],
            env: vec![],
            flags: vec![],
            desktop_id: None,
            override_path: None,
            desktop_source: None,
            desktop_template: None,
            verify_cmd: None,
        };
        fs::write(
            incoming.join("meta.toml"),
            toml::to_string_pretty(&meta).unwrap(),
        )
        .unwrap();
        fs::write(incoming.join("solve.md"), "# Priv unreadable\n").unwrap();
        fs::write(
            incoming.join("diff"),
            format!("--- a{target_s}\n+++ b{target_s}\n@@ -1 +1 @@\n-before\n+after\n"),
        )
        .unwrap();
        import_patch(&incoming).unwrap();
        let id = "local/priv-unreadable";

        // Make target unreadable to non-root user.
        fs::set_permissions(&target, fs::Permissions::from_mode(0o000)).unwrap();
        let expected_orig = util::sha256_bytes(b"before\n");
        let expected_patched = util::sha256_bytes(b"after\n");
        let res = set_enabled_with(
            id,
            true,
            |_| true,
            |_diff, targets, _archive| {
                assert_eq!(targets, std::slice::from_ref(&target_s));
                Ok(vec![ApplyFileResult {
                    path: target_s.clone(),
                    original_sha256: expected_orig.clone(),
                    patched_sha256: expected_patched.clone(),
                }])
            },
            || Ok(()),
        );
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        res.unwrap();

        let refreshed = store::load_meta(id).unwrap();
        assert_eq!(refreshed.files[0].original_sha256, expected_orig);
        assert_eq!(refreshed.files[0].patched_sha256, expected_patched);

        // A readable privileged target still gets its pre-apply user backup in backups_dir().
        let readable = fixtures.path().join("readable.conf");
        fs::write(&readable, "readable-before\n").unwrap();
        let readable_s = readable.to_string_lossy().into_owned();
        let readable_orig = util::sha256_bytes(b"readable-before\n");
        let readable_patched = util::sha256_bytes(b"readable-after\n");
        let incoming_readable = root.path().join("incoming").join("priv-readable");
        fs::create_dir_all(&incoming_readable).unwrap();
        let mut readable_meta = meta;
        readable_meta.files[0].path = readable_s.clone();
        fs::write(
            incoming_readable.join("meta.toml"),
            toml::to_string_pretty(&readable_meta).unwrap(),
        )
        .unwrap();
        fs::write(incoming_readable.join("solve.md"), "# Priv readable\n").unwrap();
        fs::write(
            incoming_readable.join("diff"),
            format!(
                "--- a{readable_s}\n+++ b{readable_s}\n@@ -1 +1 @@\n-readable-before\n+readable-after\n"
            ),
        )
        .unwrap();
        import_patch(&incoming_readable).unwrap();
        assert!(!paths::backups_dir().join(&readable_orig).exists());

        set_enabled_with(
            "local/priv-readable",
            true,
            |_| true,
            |_diff, _targets, _archive| {
                Ok(vec![ApplyFileResult {
                    path: readable_s.clone(),
                    original_sha256: readable_orig.clone(),
                    patched_sha256: readable_patched.clone(),
                }])
            },
            || Ok(()),
        )
        .unwrap();
        if unsafe { libc::geteuid() } != 0 {
            assert!(
                paths::backups_dir().join(&readable_orig).is_file(),
                "readable privileged target must still capture a user backup before pkexec"
            );
        }
        let refreshed_readable = store::load_meta("local/priv-readable").unwrap();
        assert_eq!(refreshed_readable.files[0].original_sha256, readable_orig);
        assert_eq!(refreshed_readable.files[0].patched_sha256, readable_patched);
    }

    #[test]
    fn local_apply_rollback_preserves_later_edit_and_reports_conflict() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let f1 = fixtures.path().join("first.js");
        let f2 = fixtures.path().join("second.js");
        fs::write(&f1, "one-before\n").unwrap();
        fs::write(&f2, "two-before\n").unwrap();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name '*.js' -exec sed -i 's/before/after/' {} +\n\
             printf '# Conflict\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            &[
                f1.to_string_lossy().into_owned(),
                f2.to_string_lossy().into_owned(),
            ],
            Some("rb-conflict"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/rb-conflict";
        let meta = store::load_meta(id).unwrap();
        restore_originals(&meta).unwrap();
        assert_eq!(fs::read_to_string(&f1).unwrap(), "one-before\n");
        assert_eq!(fs::read_to_string(&f2).unwrap(), "two-before\n");

        // Let file 1 install, then simulate another writer editing file 1 before file 2 fails.
        let later_edit = "later-external-edit\n";
        let err = apply_diff_with(
            id,
            &meta,
            false,
            |_| false,
            run_privileged_apply_default,
            || Ok(()),
            |dest, src, mode| {
                if dest == f2 {
                    fs::write(&f1, later_edit)?;
                    bail!("injected failure on {}", dest.display());
                }
                write_target_from_path(dest, src, mode)
            },
        )
        .unwrap_err();
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("rollback conflict"),
            "expected rollback conflict in error: {rendered}"
        );
        assert_eq!(
            fs::read_to_string(&f1).unwrap(),
            later_edit,
            "later edit on file 1 must be preserved instead of overwritten by rollback"
        );
        assert_eq!(fs::read_to_string(&f2).unwrap(), "two-before\n");
    }

    #[test]
    fn root_restore_uses_verified_root_backup_when_user_backup_missing() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let sys_dir = root.path().join("system");
        let prev_sys = std::env::var_os("MEND_SYSTEM_DIR");
        unsafe {
            std::env::set_var("MEND_SYSTEM_DIR", &sys_dir);
        }
        struct SysDirGuard(Option<std::ffi::OsString>);
        impl Drop for SysDirGuard {
            fn drop(&mut self) {
                unsafe {
                    if let Some(v) = self.0.take() {
                        std::env::set_var("MEND_SYSTEM_DIR", v);
                    } else {
                        std::env::remove_var("MEND_SYSTEM_DIR");
                    }
                }
            }
        }
        let _sys_guard = SysDirGuard(prev_sys);

        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        let original = b"before\nkeep\n";
        let patched = b"after\nkeep\n";
        let orig_sha = util::sha256_bytes(original);
        let patched_sha = util::sha256_bytes(patched);
        fs::write(&target, patched).unwrap();

        let root_backups = sys_dir.join("backups");
        fs::create_dir_all(&root_backups).unwrap();
        let root_backup = root_backups.join(&orig_sha);
        fs::write(&root_backup, original).unwrap();
        assert!(!paths::backups_dir().join(&orig_sha).exists());

        let meta = Meta {
            package: "local".into(),
            version: "1.0".into(),
            kind: db::PatchKind::File,
            created: 1,
            order: 1,
            crash_id: None,
            files: vec![FileMeta {
                path: target.to_string_lossy().into_owned(),
                original_sha256: orig_sha.clone(),
                patched_sha256: patched_sha,
                mode: 0o644,
                archive: None,
            }],
            env: vec![],
            flags: vec![],
            desktop_id: None,
            override_path: None,
            desktop_source: None,
            desktop_template: None,
            verify_cmd: None,
        };

        // Root (euid 0) accepts the verified root backup; non-root (euid 1000) does not.
        assert!(has_verified_local_baseline_for_euid(&meta.files[0], 0));
        assert!(!has_verified_local_baseline_for_euid(&meta.files[0], 1000));
        assert!(
            restore_originals_with_euid(
                &meta,
                None,
                |_| false,
                run_privileged_restore_default,
                1000
            )
            .is_err()
        );
        assert_eq!(fs::read(&target).unwrap(), patched);

        restore_originals_with_euid(&meta, None, |_| false, run_privileged_restore_default, 0)
            .unwrap();
        assert_eq!(fs::read(&target).unwrap(), original);

        // Corrupt root backup -> both baseline check and restore MUST reject!
        fs::write(&target, patched).unwrap();
        fs::write(&root_backup, b"corrupted\n").unwrap();
        assert!(!has_verified_local_baseline_for_euid(&meta.files[0], 0));
        let err =
            restore_originals_with_euid(&meta, None, |_| false, run_privileged_restore_default, 0)
                .unwrap_err();
        assert!(
            err.to_string().contains("backup hash mismatch"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read(&target).unwrap(), patched);
    }

    #[test]
    fn dependent_rollback_tracks_disabled_dependent_before_event_insert_can_fail() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "l1\nl2\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/l1/L1/' {} +\n\
             printf '# A\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            std::slice::from_ref(&target_s),
            Some("a"),
            None,
            None,
            false,
            Some(10),
        )
        .unwrap();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/l2/L2/' {} +\n\
             printf '# B\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            std::slice::from_ref(&target_s),
            Some("b"),
            None,
            None,
            false,
            Some(20),
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "L1\nL2\n");

        // Fail ONLY the `rolled-back` event insertion inside `rollback_one` for dependent `local/b`.
        let conn = db::open().unwrap();
        conn.execute(
            "CREATE TRIGGER fail_rolled_back_event
             BEFORE INSERT ON patch_events
             WHEN NEW.action = 'rolled-back'
             BEGIN
                 SELECT RAISE(ABORT, 'injected rolled-back event failure');
             END;",
            [],
        )
        .unwrap();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/L1/L1_v2/' {} +\n\
             printf '# A v2\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        let err = edit_patch("local/a", None, false).unwrap_err();
        assert!(
            err.to_string()
                .contains("injected rolled-back event failure"),
            "unexpected error: {err:#}"
        );

        // Because `local/b` was recorded before event insertion, edit recovery re-enabled it!
        assert_eq!(fs::read_to_string(&target).unwrap(), "L1\nL2\n");
        assert_eq!(
            db::get_patch(&conn, "local/a").unwrap().unwrap().status,
            db::PatchStatus::Active
        );
        assert_eq!(
            db::get_patch(&conn, "local/b").unwrap().unwrap().status,
            db::PatchStatus::Active
        );
    }

    #[test]
    fn disable_and_rollback_recover_dependents_on_failure_and_disable_all_on_success() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "l1\nl2\nl3\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        for (name, from, to, order) in [
            ("a", "l1", "L1", 10),
            ("b", "l2", "L2", 20),
            ("c", "l3", "L3", 30),
        ] {
            fs::write(
                agent_temp.path().join("agent.sh"),
                format!(
                    "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/{from}/{to}/' {{}} +\n\
                     printf '# {name}\\n' > \"$1/solve.md\"\n"
                ),
            )
            .unwrap();
            capture(
                std::slice::from_ref(&target_s),
                Some(name),
                None,
                None,
                false,
                Some(order),
            )
            .unwrap();
        }
        assert_eq!(fs::read_to_string(&target).unwrap(), "L1\nL2\nL3\n");

        let conn = db::open().unwrap();
        let meta_a = store::load_meta("local/a").unwrap();
        let meta_b = store::load_meta("local/b").unwrap();
        let backup_a = paths::backups_dir().join(&meta_a.files[0].original_sha256);
        let backup_b = paths::backups_dir().join(&meta_b.files[0].original_sha256);
        let bytes_a = fs::read(&backup_a).unwrap();
        let bytes_b = fs::read(&backup_b).unwrap();

        // 1. Dependent rollback failure (B missing backup after C rolled back):
        // both disable and rollback must re-enable C!
        fs::remove_file(&backup_b).unwrap();
        for op in [|id| set_enabled(id, false), rollback] {
            let err = op("local/a").unwrap_err();
            assert!(err.to_string().contains("missing backup"), "{err:#}");
            assert_eq!(fs::read_to_string(&target).unwrap(), "L1\nL2\nL3\n");
            for id in ["local/a", "local/b", "local/c"] {
                assert_eq!(
                    db::get_patch(&conn, id).unwrap().unwrap().status,
                    db::PatchStatus::Active,
                    "{id} must stay Active after failed dependent rollback"
                );
            }
        }
        fs::write(&backup_b, &bytes_b).unwrap();

        // 2. Requested patch restore failure (A missing backup after C and B rolled back):
        // both disable and rollback must re-enable B and C!
        fs::remove_file(&backup_a).unwrap();
        for op in [|id| set_enabled(id, false), rollback] {
            let err = op("local/a").unwrap_err();
            assert!(err.to_string().contains("missing backup"), "{err:#}");
            assert_eq!(fs::read_to_string(&target).unwrap(), "L1\nL2\nL3\n");
            for id in ["local/a", "local/b", "local/c"] {
                assert_eq!(
                    db::get_patch(&conn, id).unwrap().unwrap().status,
                    db::PatchStatus::Active,
                    "{id} must stay Active after failed target restoration"
                );
            }
        }
        fs::write(&backup_a, &bytes_a).unwrap();

        // 3. Full disable succeeds and leaves A, B, C disabled.
        set_enabled("local/a", false).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "l1\nl2\nl3\n");
        for id in ["local/a", "local/b", "local/c"] {
            assert_eq!(
                db::get_patch(&conn, id).unwrap().unwrap().status,
                db::PatchStatus::Disabled
            );
        }

        // 4. Re-enable all, then full rollback succeeds and leaves A, B, C disabled.
        for id in ["local/a", "local/b", "local/c"] {
            set_enabled(id, true).unwrap();
        }
        assert_eq!(fs::read_to_string(&target).unwrap(), "L1\nL2\nL3\n");
        rollback("local/a").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "l1\nl2\nl3\n");
        for id in ["local/a", "local/b", "local/c"] {
            assert_eq!(
                db::get_patch(&conn, id).unwrap().unwrap().status,
                db::PatchStatus::Disabled
            );
        }
    }

    #[test]
    fn rollback_one_tracks_dependent_before_db_open_and_status_update_failures() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "l1\nl2\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/l1/L1/' {} +\n\
             printf '# A\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            std::slice::from_ref(&target_s),
            Some("a"),
            None,
            None,
            false,
            Some(10),
        )
        .unwrap();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/l2/L2/' {} +\n\
             printf '# B\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            std::slice::from_ref(&target_s),
            Some("b"),
            None,
            None,
            false,
            Some(20),
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "L1\nL2\n");

        // 1. Fail status UPDATE inside rollback_one -> local/b remains Active in DB,
        //    yet recovery must still reinstall it onto disk.
        let conn = db::open().unwrap();
        conn.execute(
            "CREATE TRIGGER fail_patch_status_update
             BEFORE UPDATE ON patches
             BEGIN
                 SELECT RAISE(ABORT, 'injected status update failure');
             END;",
            [],
        )
        .unwrap();
        let err = set_enabled("local/a", false).unwrap_err();
        assert!(
            format!("{err:#}").contains("injected status update failure"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "L1\nL2\n");
        assert_eq!(
            db::get_patch(&conn, "local/a").unwrap().unwrap().status,
            db::PatchStatus::Active
        );
        assert_eq!(
            db::get_patch(&conn, "local/b").unwrap().unwrap().status,
            db::PatchStatus::Active
        );
        conn.execute("DROP TRIGGER fail_patch_status_update", [])
            .unwrap();

        // 2. Fail db::open inside rollback_one after target restore -> dependent must
        //    already be tracked and reinstalled by recovery even while DB is unavailable.
        let meta_b = store::load_meta("local/b").unwrap();
        let mut deps = Vec::new();
        let err = rollback_one_with_open("local/b", &meta_b, Some(&mut deps), || {
            bail!("injected db open failure")
        })
        .unwrap_err();
        assert!(err.to_string().contains("injected db open failure"));
        assert_eq!(fs::read_to_string(&target).unwrap(), "L1\nl2\n");
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].id, "local/b");
        assert!(!deps[0].status_disabled);

        let db_file = paths::db_path();
        let db_backup = root.path().join("mend.db.bak");
        fs::rename(&db_file, &db_backup).unwrap();
        fs::create_dir(&db_file).unwrap();
        let recovered_err = recover_rolled_back_dependents(err, &deps, "rollback local/a");
        fs::remove_dir(&db_file).unwrap();
        fs::rename(&db_backup, &db_file).unwrap();
        assert!(
            !format!("{recovered_err:#}").contains("recovery issues"),
            "recovery should succeed without DB when row stayed Active: {recovered_err:#}"
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "L1\nL2\n");
    }

    #[test]
    fn disable_recovers_target_and_dependents_when_record_db_fails_and_reports_incomplete_recovery()
    {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "l1\nl2\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/l1/L1/' {} +\n\
             printf '# A\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            std::slice::from_ref(&target_s),
            Some("a"),
            None,
            None,
            false,
            Some(10),
        )
        .unwrap();
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/l2/L2/' {} +\n\
             printf '# B\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            std::slice::from_ref(&target_s),
            Some("b"),
            None,
            None,
            false,
            Some(20),
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "L1\nL2\n");

        // 1. Disable DB commit fails -> must re-apply local/a AND re-enable dependent local/b.
        let conn = db::open().unwrap();
        conn.execute(
            "CREATE TRIGGER fail_disabled_event
             BEFORE INSERT ON patch_events
             WHEN NEW.action = 'disabled'
             BEGIN
                 SELECT RAISE(ABORT, 'injected disable event failure');
             END;",
            [],
        )
        .unwrap();
        let err = set_enabled("local/a", false).unwrap_err();
        assert!(
            format!("{err:#}").contains("injected disable event failure"),
            "unexpected error: {err:#}"
        );
        assert!(
            !format!("{err:#}").contains("recovery issues"),
            "clean compensation must not report recovery issues: {err:#}"
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "L1\nL2\n");
        assert_eq!(
            db::get_patch(&conn, "local/a").unwrap().unwrap().status,
            db::PatchStatus::Active
        );
        assert_eq!(
            db::get_patch(&conn, "local/b").unwrap().unwrap().status,
            db::PatchStatus::Active
        );

        // 2. If dependent recovery also fails, surface explicit recovery issues.
        conn.execute(
            "CREATE TRIGGER fail_enabled_event
             BEFORE INSERT ON patch_events
             WHEN NEW.action = 'enabled'
             BEGIN
                 SELECT RAISE(ABORT, 'injected enable event failure');
             END;",
            [],
        )
        .unwrap();
        let err = set_enabled("local/a", false).unwrap_err();
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("injected disable event failure"),
            "{rendered}"
        );
        assert!(rendered.contains("recovery issues:"), "{rendered}");
        assert!(
            rendered.contains("re-enable dependent local/b"),
            "{rendered}"
        );
        conn.execute("DROP TRIGGER fail_enabled_event", []).unwrap();

        // 3. Override patch disable DB failure also restores the launcher file.
        let apps = applications_dir();
        fs::create_dir_all(&apps).unwrap();
        let desktop = apps.join("mend-disable-rb.desktop");
        fs::write(
            &desktop,
            "[Desktop Entry]\nType=Application\nName=DisableRb\nExec=/bin/echo orig\n",
        )
        .unwrap();
        create_override("mend-disable-rb", "flag", vec![], vec!["--flag".into()]).unwrap();
        let active_launcher = fs::read_to_string(&desktop).unwrap();
        assert!(active_launcher.contains("--flag"));

        let err = set_enabled("mend-disable-rb/flag", false).unwrap_err();
        assert!(
            format!("{err:#}").contains("injected disable event failure"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read_to_string(&desktop).unwrap(), active_launcher);
        assert_eq!(
            db::get_patch(&conn, "mend-disable-rb/flag")
                .unwrap()
                .unwrap()
                .status,
            db::PatchStatus::Active
        );
    }

    #[test]
    fn export_patch_rejects_store_dir_and_file_aliases_without_truncating() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("export-alias"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/export-alias";
        let src = store::patch_dir(id);
        let orig_solve = fs::read(src.join("solve.md")).unwrap();
        let orig_diff = fs::read(src.join("diff")).unwrap();
        let orig_meta = fs::read(src.join("meta.toml")).unwrap();
        assert!(!orig_solve.is_empty() && !orig_diff.is_empty() && !orig_meta.is_empty());

        // 1. Direct export into patch store directory.
        assert!(export_patch(id, &src).is_err());

        // 2. Symlink to patch store directory.
        let dir_link = root.path().join("store-link");
        std::os::unix::fs::symlink(&src, &dir_link).unwrap();
        assert!(export_patch(id, &dir_link).is_err());

        // 3. Hard-link alias on the last file (meta.toml) must fail BEFORE copying solve.md.
        let hardlink_dir = root.path().join("hardlink-out");
        fs::create_dir_all(&hardlink_dir).unwrap();
        fs::hard_link(src.join("meta.toml"), hardlink_dir.join("meta.toml")).unwrap();
        assert!(export_patch(id, &hardlink_dir).is_err());
        assert!(!hardlink_dir.join("solve.md").exists());

        // 4. Cross-file symlink alias (diff -> src/solve.md) must fail BEFORE copying anything.
        let symlink_dir = root.path().join("symlink-out");
        fs::create_dir_all(&symlink_dir).unwrap();
        std::os::unix::fs::symlink(src.join("solve.md"), symlink_dir.join("diff")).unwrap();
        assert!(export_patch(id, &symlink_dir).is_err());
        assert!(!symlink_dir.join("solve.md").exists());

        // All store files must remain completely intact and non-truncated.
        assert_eq!(fs::read(src.join("solve.md")).unwrap(), orig_solve);
        assert_eq!(fs::read(src.join("diff")).unwrap(), orig_diff);
        assert_eq!(fs::read(src.join("meta.toml")).unwrap(), orig_meta);
    }

    #[test]
    fn sanitize_imported_verify_cmd_strips_command_without_exposing_value() {
        let secret = "TOKEN=secret_token_9911 \x1b[31mrm -rf /\x1b[0m";
        let mut meta = Meta {
            package: "local".into(),
            version: "1.0".into(),
            kind: db::PatchKind::File,
            created: 1,
            order: 1,
            crash_id: None,
            files: vec![],
            env: vec![],
            flags: vec![],
            desktop_id: None,
            override_path: None,
            desktop_source: None,
            desktop_template: None,
            verify_cmd: Some(secret.into()),
        };
        let notice = sanitize_imported_verify_cmd(&mut meta).expect("should emit fixed notice");
        assert!(meta.verify_cmd.is_none());
        assert!(notice.contains("stripped verify_cmd"));
        assert!(!notice.contains("secret_token_9911"));
        assert!(!notice.contains("TOKEN"));
        assert!(!notice.contains('\x1b'));
        assert!(sanitize_imported_verify_cmd(&mut meta).is_none());
    }

    #[test]
    fn restore_originals_verifies_expected_state_skips_already_restored_and_rejects_drift() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let f1 = fixtures.path().join("first.js");
        let f2 = fixtures.path().join("second.js");
        fs::write(&f1, "one-before\n").unwrap();
        fs::write(&f2, "two-before\n").unwrap();

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name '*.js' -exec sed -i 's/before/after/' {} +\n\
             printf '# Two\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture(
            &[
                f1.to_string_lossy().into_owned(),
                f2.to_string_lossy().into_owned(),
            ],
            Some("verify-restore"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let meta = store::load_meta("local/verify-restore").unwrap();

        // 1. Drifted content on f2 rejects without overwriting either f1 or f2.
        fs::write(&f2, "external-edit\n").unwrap();
        let err = restore_originals(&meta).unwrap_err();
        assert!(
            format!("{err:#}").contains("restore conflict"),
            "expected restore conflict: {err:#}"
        );
        assert_eq!(fs::read_to_string(&f1).unwrap(), "one-after\n");
        assert_eq!(fs::read_to_string(&f2).unwrap(), "external-edit\n");

        // 2. Already-restored f2 is treated as a no-op (even without its backup) while f1 restores.
        fs::write(&f2, "two-before\n").unwrap();
        fs::remove_file(paths::backups_dir().join(&meta.files[1].original_sha256)).unwrap();
        restore_originals(&meta).unwrap();
        assert_eq!(fs::read_to_string(&f1).unwrap(), "one-before\n");
        assert_eq!(fs::read_to_string(&f2).unwrap(), "two-before\n");

        // 3. restore_originals_expecting honors an explicit installed digest map.
        let custom_installed = "one-custom-installed\n";
        fs::write(&f1, custom_installed).unwrap();
        assert!(restore_originals(&meta).is_err());
        assert_eq!(fs::read_to_string(&f1).unwrap(), custom_installed);

        let mut expected = HashMap::new();
        expected.insert(
            f1.to_string_lossy().into_owned(),
            util::sha256_bytes(custom_installed.as_bytes()),
        );
        restore_originals_expecting(&meta, &expected).unwrap();
        assert_eq!(fs::read_to_string(&f1).unwrap(), "one-before\n");
        assert_eq!(fs::read_to_string(&f2).unwrap(), "two-before\n");
    }
}
