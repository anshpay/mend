use super::fs_util::creation_order;
use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

/// File identity bound at user-approval time so `--auto-fix` cannot be
/// redirected via a symlink or file replacement between confirmation and write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExpectedTargetIdentity {
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
}

fn verify_expected_target_identity(expected: &ExpectedTargetIdentity) -> Result<()> {
    ensure!(
        !privileged::path_has_symlink_component(&expected.path)?,
        "approved target now traverses or points to a symlink: {}",
        expected.path.display()
    );
    let meta = fs::symlink_metadata(&expected.path).with_context(|| {
        format!(
            "approved target is no longer accessible: {}",
            expected.path.display()
        )
    })?;
    ensure!(
        meta.file_type().is_file(),
        "approved target is no longer a regular file: {}",
        expected.path.display()
    );
    ensure!(
        meta.dev() == expected.dev && meta.ino() == expected.ino,
        "approved target changed identity before patching: {}",
        expected.path.display()
    );
    Ok(())
}

/// Copy a verified target into `dest` using `open_regular_nofollow` (which opens
/// with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, never blocking on a FIFO), checks
/// `(dev, ino)` on the open descriptor, validates text-ness from the same
/// descriptor when `check_textish` is true, and enforces `MAX_FILE_SIZE` during
/// streaming so a growing file cannot exceed the limit.
fn copy_verified_target_snapshot(
    target: &Path,
    dest: &Path,
    expected: &ExpectedTargetIdentity,
    check_textish: bool,
) -> Result<u32> {
    use std::io::Read as _;

    let mut src = privileged::open_regular_nofollow(target)
        .with_context(|| format!("open approved target {}", target.display()))?;
    let meta = src.metadata()?;
    ensure!(
        meta.file_type().is_file(),
        "approved target is no longer a regular file: {}",
        target.display()
    );
    ensure!(
        meta.dev() == expected.dev && meta.ino() == expected.ino,
        "approved target changed identity during snapshot: {}",
        target.display()
    );
    ensure!(
        meta.len() <= MAX_FILE_SIZE,
        "target exceeds 200 MiB: {}",
        target.display()
    );
    let mut out =
        fs::File::create(dest).with_context(|| format!("create snapshot {}", dest.display()))?;
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    let mut sampled_bytes: usize = 0;
    let copy_res: Result<()> = (|| {
        loop {
            let n = match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(err).with_context(|| format!("read {}", target.display()));
                }
            };
            if check_textish && sampled_bytes < 8192 {
                let take = (8192 - sampled_bytes).min(n);
                ensure!(
                    !buf[..take].contains(&0),
                    "target is not a supported text file: {}",
                    target.display()
                );
                sampled_bytes += take;
            }
            total = total.saturating_add(n as u64);
            ensure!(
                total <= MAX_FILE_SIZE,
                "target exceeds 200 MiB: {}",
                target.display()
            );
            out.write_all(&buf[..n])
                .with_context(|| format!("snapshot {}", target.display()))?;
        }
        out.flush()?;
        Ok(())
    })();
    drop(out);
    if let Err(err) = copy_res {
        let _ = fs::remove_file(dest);
        return Err(err);
    }
    Ok(meta.permissions().mode())
}

fn copy_bounded_snapshot(target: &Path, dest: &Path) -> Result<()> {
    use std::io::Read as _;

    let mut src = fs::File::open(target).with_context(|| format!("open {}", target.display()))?;
    let mut out =
        fs::File::create(dest).with_context(|| format!("create snapshot {}", dest.display()))?;
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    let copy_res: Result<()> = (|| {
        loop {
            let n = match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err).with_context(|| format!("read {}", target.display())),
            };
            total = total.saturating_add(n as u64);
            ensure!(
                total <= MAX_FILE_SIZE,
                "target exceeds 200 MiB: {}",
                target.display()
            );
            out.write_all(&buf[..n])
                .with_context(|| format!("snapshot {}", target.display()))?;
        }
        out.flush()?;
        Ok(())
    })();
    drop(out);
    if let Err(err) = copy_res {
        let _ = fs::remove_file(dest);
        return Err(err);
    }
    Ok(())
}

/// Atomically create a new patch directory so concurrent captures/imports/overrides
/// racing on the same patch ID cannot overwrite or delete each other's files.
pub(super) fn create_patch_dir_exclusive(patch_dir: &Path, id: &str) -> Result<()> {
    if let Some(parent) = patch_dir.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::create_dir(patch_dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            bail!("patch already exists: {id}");
        }
        Err(err) => {
            Err(err).with_context(|| format!("create patch directory {}", patch_dir.display()))
        }
    }
}

/// Create a content-addressed backup under `paths::backups_dir()` by streaming
/// from `src` to a temporary file and atomically renaming, avoiding buffering
/// large files (such as 200 MiB ASAR archives) in memory.
pub(super) fn ensure_backup_from_path(src: &Path, expected_hash: &str) -> Result<PathBuf> {
    let directory = paths::backups_dir();
    fs::create_dir_all(&directory)?;
    let path = directory.join(expected_hash);
    if path.exists() {
        ensure!(
            util::sha256_file(&path)? == expected_hash,
            "existing backup hash mismatch: {}",
            path.display()
        );
        return Ok(path);
    }
    let mut temp = tempfile::NamedTempFile::new_in(&directory)
        .with_context(|| format!("create temporary backup in {}", directory.display()))?;
    {
        let mut reader =
            fs::File::open(src).with_context(|| format!("open {} for backup", src.display()))?;
        io::copy(&mut reader, temp.as_file_mut())
            .with_context(|| format!("copy {} to backup", src.display()))?;
    }
    temp.as_file_mut().flush()?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    temp.as_file().sync_all()?;
    ensure!(
        util::sha256_file(temp.path())? == expected_hash,
        "refusing to save content under a mismatched backup hash"
    );
    match temp.persist_noclobber(&path) {
        Ok(_) => Ok(path),
        Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => {
            ensure!(
                util::sha256_file(&path)? == expected_hash,
                "existing backup hash mismatch: {}",
                path.display()
            );
            Ok(path)
        }
        Err(err) => Err(err.error).with_context(|| format!("persist backup {}", path.display())),
    }
}

#[cfg(test)]
pub(super) fn capture(
    targets: &[String],
    name: Option<&str>,
    agent: Option<&str>,
    crash_id: Option<i64>,
    manual: bool,
    order: Option<i64>,
) -> Result<()> {
    capture_cmd(
        targets,
        name,
        agent,
        crash_id,
        manual,
        order,
        None,
        &[],
        None,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn capture_with_hooks<B, W>(
    targets: &[String],
    name: Option<&str>,
    agent: Option<&str>,
    crash_id: Option<i64>,
    manual: bool,
    order: Option<i64>,
    before_create_patch_dir: B,
    write_file: W,
) -> Result<()>
where
    B: FnOnce(&Path) -> Result<()>,
    W: FnMut(&Path, &Path, u32) -> Result<()>,
{
    capture_cmd_with(
        targets,
        name,
        agent,
        crash_id,
        manual,
        order,
        None,
        &[],
        None,
        None,
        before_create_patch_dir,
        write_file,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn capture_cmd(
    targets: &[String],
    name: Option<&str>,
    agent: Option<&str>,
    crash: Option<i64>,
    manual: bool,
    order: Option<i64>,
    verify_cmd: Option<&str>,
    file_filters: &[String],
    intent: Option<&str>,
) -> Result<()> {
    capture_cmd_with(
        targets,
        name,
        agent,
        crash,
        manual,
        order,
        verify_cmd,
        file_filters,
        intent,
        None,
        |_| Ok(()),
        apply::write_target_from_path,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn capture_cmd_verified(
    expected_identity: &ExpectedTargetIdentity,
    name: Option<&str>,
    agent: Option<&str>,
    crash: Option<i64>,
    manual: bool,
    order: Option<i64>,
    verify_cmd: Option<&str>,
    file_filters: &[String],
    intent: Option<&str>,
) -> Result<()> {
    verify_expected_target_identity(expected_identity)?;
    let target_arg = expected_identity.path.to_string_lossy().into_owned();
    let expected_for_write = expected_identity.clone();
    capture_cmd_with(
        &[target_arg],
        name,
        agent,
        crash,
        manual,
        order,
        verify_cmd,
        file_filters,
        intent,
        Some(expected_identity),
        |_| Ok(()),
        move |dest, src, mode| {
            ensure!(
                dest == expected_for_write.path,
                "refusing to write unexpected target: {}",
                dest.display()
            );
            privileged::write_verified_target_from_path(
                dest,
                src,
                mode,
                expected_for_write.dev,
                expected_for_write.ino,
            )
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn capture_cmd_with<B, W>(
    targets: &[String],
    name: Option<&str>,
    agent: Option<&str>,
    crash: Option<i64>,
    manual: bool,
    order: Option<i64>,
    verify_cmd: Option<&str>,
    file_filters: &[String],
    intent: Option<&str>,
    expected_identity: Option<&ExpectedTargetIdentity>,
    before_create_patch_dir: B,
    write_file: W,
) -> Result<()>
where
    B: FnOnce(&Path) -> Result<()>,
    W: FnMut(&Path, &Path, u32) -> Result<()>,
{
    let crash_id = crash;
    if let Some(expected) = expected_identity {
        verify_expected_target_identity(expected)?;
    }
    let (package, version, target_paths) = resolve_targets(targets, file_filters)?;
    ensure!(!target_paths.is_empty(), "no eligible regular files found");
    if let Some(expected) = expected_identity {
        ensure!(
            target_paths.len() == 1 && target_paths[0] == expected.path,
            "resolved targets did not match approved target {}",
            expected.path.display()
        );
        verify_expected_target_identity(expected)?;
    }
    let named_id = name.map(|name| format!("{package}/{}", slug(name)));
    if let Some(id) = named_id.as_deref() {
        validate_id(id)?;
        ensure!(!store::patch_dir(id).exists(), "patch already exists: {id}");
        let conn = db::open()?;
        ensure!(
            db::get_patch(&conn, id)?.is_none(),
            "patch already exists in database: {id}"
        );
    }
    let work = fresh_work_dir()?;
    let source_dir = work.join("original");
    let edited_dir = work.join("edited");
    fs::create_dir_all(&source_dir)?;
    fs::create_dir_all(&edited_dir)?;
    let mut originals = Vec::new();
    let mut archive_snapshots: std::collections::HashMap<PathBuf, PathBuf> =
        std::collections::HashMap::new();
    for (idx, target) in target_paths.iter().enumerate() {
        let is_asar = target.extension().is_some_and(|e| e == "asar");
        let rel = target.strip_prefix("/").unwrap_or(target);
        let original = source_dir.join(rel);
        let edited = edited_dir.join(rel);
        let mode = if let Some(expected) = expected_identity {
            if is_asar {
                let snapshot_asar = work.join(format!("original-{idx}.asar"));
                let mode = copy_verified_target_snapshot(target, &snapshot_asar, expected, false)?;
                asar::extract(&snapshot_asar, &original)
                    .with_context(|| format!("extract {}", target.display()))?;
                fs::create_dir_all(&edited)?;
                copy_tree(&original, &edited)?;
                archive_snapshots.insert(target.clone(), snapshot_asar);
                mode
            } else {
                fs::create_dir_all(original.parent().unwrap())?;
                fs::create_dir_all(edited.parent().unwrap())?;
                let mode = copy_verified_target_snapshot(target, &original, expected, true)?;
                fs::copy(&original, &edited)?;
                mode
            }
        } else {
            ensure!(
                target.is_file(),
                "target is not a regular file: {}",
                target.display()
            );
            let metadata = fs::metadata(target)?;
            ensure!(
                metadata.len() <= MAX_FILE_SIZE,
                "target exceeds 200 MiB: {}",
                target.display()
            );
            ensure!(
                is_textish(target),
                "target is not a supported text file: {}",
                target.display()
            );
            if is_asar {
                let snapshot_asar = work.join(format!("original-{idx}.asar"));
                copy_bounded_snapshot(target, &snapshot_asar)?;
                asar::extract(&snapshot_asar, &original)
                    .with_context(|| format!("extract {}", target.display()))?;
                fs::create_dir_all(&edited)?;
                copy_tree(&original, &edited)?;
                archive_snapshots.insert(target.clone(), snapshot_asar);
            } else {
                fs::create_dir_all(original.parent().unwrap())?;
                fs::create_dir_all(edited.parent().unwrap())?;
                copy_bounded_snapshot(target, &original)?;
                fs::copy(&original, &edited)?;
            }
            metadata.permissions().mode()
        };
        originals.push((target.clone(), original, edited, mode));
    }
    let solve_md = work.join("solve.md");
    if let Some(intent_text) = intent {
        let starter_slug = name
            .map(slug)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| derive_intent_slug(intent_text));
        fs::write(
            &solve_md,
            format!("# {starter_slug}\n\n## Intent\n{intent_text}\n"),
        )?;
    }
    let edited_list = target_paths
        .iter()
        .map(|p| format!("edited/{}", p.strip_prefix("/").unwrap_or(p).display()))
        .collect::<Vec<_>>()
        .join(", ");
    let prompt = if let Some(intent_text) = intent {
        format!(
            "Intent: {intent_text}\n\nEdit only under {}/edited, never installed files. The exact edited paths are: {edited_list}. Update solve.md in {} with intent, reason, and how to verify.",
            work.display(),
            work.display()
        )
    } else {
        format!(
            "Edit only under {}/edited, never installed files. The exact edited paths are: {edited_list}. Write or update solve.md in {} with intent, reason, and how to verify.",
            work.display(),
            work.display()
        )
    };
    if manual {
        println!(
            "Edit the files in {} and create solve.md there. Press Enter when done.",
            work.display()
        );
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
    } else {
        crate::agent::launch(agent, &prompt, &work, true)?;
    }
    ensure!(solve_md.is_file(), "{} is required", solve_md.display());
    let name = named_id.unwrap_or_else(|| {
        let heading = fs::read_to_string(&solve_md)
            .unwrap_or_default()
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix('#')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .map(slug)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("patch-{}", util::now_unix()));
        format!("{package}/{heading}")
    });
    let id = name;
    validate_id(&id)?;
    ensure!(
        !store::patch_dir(&id).exists(),
        "patch already exists: {id}"
    );
    {
        let conn = db::open()?;
        ensure!(
            db::get_patch(&conn, &id)?.is_none(),
            "patch already exists in database: {id}"
        );
    }
    let backup_lock = crate::gc::lock_backups(&paths::data_dir())?;
    let mut file_meta = Vec::new();
    let mut diff = String::new();
    for (target, original, edited, mode) in &originals {
        if let Some(snapshot_asar) = archive_snapshots.get(target) {
            let before = util::sha256_file(snapshot_asar)?;
            let staged_asar = work.join("patched.asar");
            asar::pack(edited, &staged_asar, snapshot_asar)?;
            let after = util::sha256_file(&staged_asar)?;
            let mut changes = Vec::new();
            tree_diff(original, edited, target, &mut changes)?;
            if changes.is_empty() {
                continue;
            }
            diff.push_str(&changes.join(""));
            file_meta.push(FileMeta {
                path: target.to_string_lossy().into_owned(),
                original_sha256: before,
                patched_sha256: after,
                mode: *mode,
                archive: Some("asar".into()),
            });
            continue;
        }
        let before = util::sha256_file(original)?;
        let after = util::sha256_file(edited)
            .with_context(|| format!("read edited file {}", edited.display()))?;
        if before == after {
            continue;
        }
        let target_path = target.to_string_lossy().into_owned();
        diff.push_str(&make_diff(original, edited, &target_path)?);
        file_meta.push(FileMeta {
            path: target_path,
            original_sha256: before,
            patched_sha256: after,
            mode: *mode,
            archive: None,
        });
    }
    ensure!(
        !file_meta.is_empty(),
        "agent/manual edit did not change any target"
    );
    let patch_dir = store::patch_dir(&id);
    {
        let conn = db::open()?;
        ensure!(
            db::get_patch(&conn, &id)?.is_none(),
            "patch already exists in database: {id}"
        );
    }
    before_create_patch_dir(&patch_dir)?;
    create_patch_dir_exclusive(&patch_dir, &id)?;
    let created = util::now_unix();
    let mut meta = Meta {
        package: package.clone(),
        version: version.clone(),
        kind: db::PatchKind::File,
        created,
        order: order.unwrap_or_else(creation_order),
        crash_id,
        files: file_meta,
        env: vec![],
        flags: vec![],
        desktop_id: None,
        override_path: None,
        desktop_source: None,
        desktop_template: None,
        verify_cmd: verify_cmd
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    };
    let mut applied = false;
    let mut expected_installed = std::collections::HashMap::new();
    let mut meta_saved_after_apply = false;
    let write_and_apply = (|| -> Result<()> {
        fs::copy(&solve_md, patch_dir.join("solve.md"))?;
        fs::write(patch_dir.join("diff"), diff)?;
        save_meta(&patch_dir, &meta)?;
        let expected_for_priv: Vec<ExpectedTargetIdentity> =
            expected_identity.into_iter().cloned().collect();
        let results = apply::apply_diff_with(
            &id,
            &meta,
            true,
            |target| is_package_owned(target) && !can_write_file(target),
            |diff_path, targets, archive| {
                apply::run_privileged_apply_with_identities(
                    diff_path,
                    targets,
                    archive,
                    &expected_for_priv,
                )
            },
            || Ok(()),
            write_file,
        )?;
        applied = true;
        let by_path: std::collections::HashMap<&str, &ApplyFileResult> =
            results.iter().map(|r| (r.path.as_str(), r)).collect();
        let mut meta_changed = false;
        let mut missing_result = None;
        for file in &mut meta.files {
            if let Some(res) = by_path.get(file.path.as_str()) {
                expected_installed.insert(file.path.clone(), res.patched_sha256.clone());
                if file.original_sha256 != res.original_sha256
                    || file.patched_sha256 != res.patched_sha256
                {
                    file.original_sha256 = res.original_sha256.clone();
                    file.patched_sha256 = res.patched_sha256.clone();
                    meta_changed = true;
                }
            } else if missing_result.is_none() {
                missing_result = Some(file.path.clone());
            }
        }
        if let Some(missing) = missing_result {
            bail!("apply did not report result for {missing}");
        }
        if meta_changed {
            let encoded = toml::to_string_pretty(&meta)?;
            atomic_write(&patch_dir.join("meta.toml"), encoded.as_bytes(), 0o644)?;
        }
        meta_saved_after_apply = true;
        Ok(())
    })();
    if let Err(err) = write_and_apply {
        let apply_rollback_incomplete = !applied && {
            let rendered = format!("{err:#}");
            rendered.contains("partial multi-file apply rollback failed")
                || rendered.contains("rollback also failed")
        };
        if applied {
            if let Err(restore_err) = apply::restore_originals_expecting(&meta, &expected_installed)
            {
                let baseline_note = if meta_saved_after_apply {
                    String::new()
                } else {
                    preserve_applied_baselines(&patch_dir, &meta)
                };
                drop(backup_lock);
                eprintln!(
                    "mend: capture {id} failed and restoration also failed: {restore_err:#}; preserved patch files at {}{baseline_note}",
                    patch_dir.display()
                );
                return Err(err).with_context(|| {
                    format!(
                        "capture {id} failed; recovery failed: {restore_err:#}; preserved patch files at {}{baseline_note}",
                        patch_dir.display()
                    )
                });
            }
        } else if apply_rollback_incomplete {
            drop(backup_lock);
            eprintln!(
                "mend: capture {id} failed with incomplete apply rollback; preserved patch files at {}",
                patch_dir.display()
            );
            return Err(err).with_context(|| {
                format!(
                    "capture {id} failed; recovery incomplete; preserved patch files at {}",
                    patch_dir.display()
                )
            });
        }
        drop(backup_lock);
        let _ = fs::remove_dir_all(&patch_dir);
        if let Some(parent) = patch_dir.parent() {
            let _ = fs::remove_dir(parent);
        }
        return Err(err);
    }
    drop(backup_lock);
    let verify_note = check_post_apply_verify(&id, &meta);
    store::commit(&format!("capture {id}"))?;
    let conn = db::open()?;
    db::upsert_patch(
        &conn,
        &db::PatchRow {
            id: id.clone(),
            package,
            kind: db::PatchKind::File,
            status: db::PatchStatus::Active,
            created: meta.created,
            order: meta.order,
            crash_id,
        },
    )?;
    db::add_patch_event(&conn, &id, Some(&version), db::PatchAction::Created, None)?;
    db::add_patch_event(
        &conn,
        &id,
        Some(&version),
        db::PatchAction::Applied,
        verify_note.as_deref(),
    )?;
    println!("Captured and applied {id}");
    Ok(())
}

fn preserve_applied_baselines(patch_dir: &Path, meta: &Meta) -> String {
    let encoded = match toml::to_string_pretty(meta) {
        Ok(text) => text,
        Err(err) => return format!("; could not serialize apply baselines ({err:#})"),
    };
    let meta_path = patch_dir.join("meta.toml");
    if atomic_write(&meta_path, encoded.as_bytes(), 0o644).is_ok() {
        return String::new();
    }
    let recovery_meta = patch_dir.join("meta.recovery.toml");
    match atomic_write(&recovery_meta, encoded.as_bytes(), 0o644) {
        Ok(()) => format!(
            "; actual apply baselines saved to {}",
            recovery_meta.display()
        ),
        Err(err) => {
            let baselines = meta
                .files
                .iter()
                .map(|f| {
                    format!(
                        "{}: original={} patched={}",
                        f.path, f.original_sha256, f.patched_sha256
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!("; could not save apply baselines ({err:#}; baselines: {baselines})")
        }
    }
}

fn derive_intent_slug(intent: &str) -> String {
    let raw = slug(intent);
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch == '-' {
            if !prev_dash && !out.is_empty() {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(ch);
            prev_dash = false;
        }
        if out.len() >= 48 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "tweak".to_owned()
    } else {
        trimmed.to_owned()
    }
}

pub(super) fn resolve_targets(
    targets: &[String],
    file_filters: &[String],
) -> Result<(String, String, Vec<PathBuf>)> {
    if targets.len() == 1 && Path::new(&targets[0]).exists() {
        let target = fs::canonicalize(&targets[0])?;
        let (package, version) =
            util::owning_package(&target).unwrap_or_else(|| ("local".into(), "unknown".into()));
        return Ok((package, version, vec![target]));
    }
    if targets.len() == 1 && !Path::new(&targets[0]).exists() {
        let pkg = &targets[0];
        let paths = util::list_package_files(pkg)?
            .into_iter()
            .filter(|p| p.is_file() && is_textish(p) && !skip_package_path(p))
            .filter(|p| matches_file_filter(p, file_filters))
            .filter(|p| {
                fs::metadata(p)
                    .map(|m| m.len() <= MAX_FILE_SIZE)
                    .unwrap_or(false)
            })
            .collect();
        return Ok((
            pkg.clone(),
            util::package_version(pkg).unwrap_or_else(|| "unknown".into()),
            paths,
        ));
    }
    let mut package = "local".to_string();
    let mut version = "unknown".to_string();
    let mut result = Vec::new();
    for input in targets {
        let target = fs::canonicalize(input).with_context(|| format!("resolve target {input}"))?;
        if let Some((pkg, ver)) = util::owning_package(&target)
            && package == "local"
        {
            package = pkg;
            version = ver;
        }
        result.push(target);
    }
    Ok((package, version, result))
}

pub(super) fn matches_file_filter(path: &Path, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    filters
        .iter()
        .any(|filter| matches_single_filter(path, filter))
}

fn matches_single_filter(path: &Path, filter: &str) -> bool {
    if filter.is_empty() {
        return false;
    }
    let full = path.to_string_lossy();
    if filter.contains('*') || filter.contains('?') {
        if glob_match(filter, &full) {
            return true;
        }
        if !filter.contains('/')
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
        {
            return glob_match(filter, name);
        }
        false
    } else {
        full.contains(filter)
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star_pi, mut star_ti) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub(super) fn is_textish(path: &Path) -> bool {
    if path.extension().is_some_and(|e| e == "asar") {
        return true;
    }
    fs::File::open(path)
        .ok()
        .and_then(|mut file| {
            use std::io::Read;
            let mut sample = [0u8; 8192];
            let n = file.read(&mut sample).ok()?;
            Some(!sample[..n].contains(&0))
        })
        .unwrap_or(false)
}

pub(super) fn skip_package_path(path: &Path) -> bool {
    let p = path.to_string_lossy();
    [
        "/usr/share/doc/",
        "/usr/share/man/",
        "/usr/share/licenses/",
        "/usr/share/locale/",
        "/usr/share/icons/",
    ]
    .iter()
    .any(|prefix| p.starts_with(prefix))
}

pub(super) fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir_all(to)?;
    for e in fs::read_dir(from)? {
        let e = e?;
        let target = to.join(e.file_name());
        let ty = e.file_type()?;
        if ty.is_dir() {
            copy_tree(&e.path(), &target)?;
        } else if ty.is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(e.path())?, target)?;
        } else {
            fs::copy(e.path(), target)?;
        }
    }
    Ok(())
}

pub(super) fn tree_diff(
    original: &Path,
    edited: &Path,
    archive: &Path,
    out: &mut Vec<String>,
) -> Result<()> {
    ensure!(
        collect_links(original)? == collect_links(edited)?,
        "ASAR symbolic-link additions, removals, or retargeting are not supported"
    );
    let mut before = Vec::new();
    let mut after = Vec::new();
    collect_files(original, original, &mut before)?;
    collect_files(edited, edited, &mut after)?;
    let mut files = std::collections::BTreeMap::new();
    for (path, rel) in before {
        files.entry(rel).or_insert((None, None)).0 = Some(path);
    }
    for (path, rel) in after {
        files.entry(rel).or_insert((None, None)).1 = Some(path);
    }
    for (rel, (before, after)) in files {
        let changed = match (&before, &after) {
            (Some(a), Some(b)) => util::sha256_file(a)? != util::sha256_file(b)?,
            _ => true,
        };
        if changed {
            let virtual_target = archive.join(&rel).to_string_lossy().into_owned();
            out.push(make_optional_diff(
                before.as_deref(),
                after.as_deref(),
                &virtual_target,
            )?);
        }
    }
    Ok(())
}

pub(super) fn collect_links(root: &Path) -> Result<std::collections::BTreeMap<PathBuf, PathBuf>> {
    fn visit(
        root: &Path,
        dir: &Path,
        links: &mut std::collections::BTreeMap<PathBuf, PathBuf>,
    ) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            if kind.is_dir() {
                visit(root, &path, links)?;
            } else if kind.is_symlink() {
                links.insert(path.strip_prefix(root)?.to_path_buf(), fs::read_link(path)?);
            }
        }
        Ok(())
    }
    let mut links = std::collections::BTreeMap::new();
    visit(root, root, &mut links)?;
    Ok(links)
}

pub(super) fn collect_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<()> {
    for e in fs::read_dir(dir)? {
        let e = e?;
        let p = e.path();
        if e.file_type()?.is_dir() {
            collect_files(root, &p, out)?;
        } else if e.file_type()?.is_file() {
            out.push((p.clone(), p.strip_prefix(root)?.to_path_buf()));
        }
    }
    Ok(())
}

pub(super) fn make_diff(original: &Path, edited: &Path, target: &str) -> Result<String> {
    make_optional_diff(Some(original), Some(edited), target)
}

pub(super) fn make_optional_diff(
    original: Option<&Path>,
    edited: Option<&Path>,
    target: &str,
) -> Result<String> {
    let a = format!("a{}", target);
    let b = format!("b{}", target);
    let left = original
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/dev/null"));
    let right = edited
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/dev/null"));
    let left_label = if original.is_some() {
        a.as_str()
    } else {
        "/dev/null"
    };
    let right_label = if edited.is_some() {
        b.as_str()
    } else {
        "/dev/null"
    };
    let output = Command::new("diff")
        .args([
            "-u",
            "--label",
            left_label,
            "--label",
            right_label,
            "--",
            &left.to_string_lossy(),
            &right.to_string_lossy(),
        ])
        .output()
        .context("run diff")?;
    ensure!(output.status.code().is_some_and(|c| c <= 1), "diff failed");
    let text = String::from_utf8(output.stdout).context("diff is not UTF-8")?;
    if text.is_empty() {
        return Ok(match (original, edited) {
            (None, Some(_)) => {
                format!("diff --git {a} {b}\nnew file mode 100644\n--- /dev/null\n+++ {b}\n")
            }
            (Some(_), None) => {
                format!("diff --git {a} {b}\ndeleted file mode 100644\n--- {a}\n+++ /dev/null\n")
            }
            _ => String::new(),
        });
    }
    let header = match (original, edited) {
        (None, Some(_)) => format!("diff --git {a} {b}\nnew file mode 100644\n"),
        (Some(_), None) => format!("diff --git {a} {b}\ndeleted file mode 100644\n"),
        _ => format!("diff --git {a} {b}\n"),
    };
    Ok(format!("{header}{text}"))
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::matches_file_filter;
    use crate::patch::reapply::reapply_one;
    use crate::patch::test_support::{ENV_LOCK, configure_test_home};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn capture_rollback_enable_and_upgrade_reapply_lifecycle() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();
        capture(
            std::slice::from_ref(&target_s),
            Some("lifecycle"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/lifecycle";
        assert_eq!(fs::read_to_string(&target).unwrap(), "after\nkeep\n");
        assert!(store::patch_dir(id).join("diff").is_file());
        assert!(
            Command::new("git")
                .args([
                    "-C",
                    &store::patch_dir(id).parent().unwrap().to_string_lossy(),
                    "log",
                    "-1",
                    "--oneline"
                ])
                .output()
                .unwrap()
                .status
                .success()
        );
        rollback(id).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "before\nkeep\n");
        set_enabled(id, true).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "after\nkeep\n");
        fs::write(&target, "before\nkeep\nupstream addition\n").unwrap();
        reapply_one(id).unwrap();
        assert!(
            fs::read_to_string(&target)
                .unwrap()
                .starts_with("after\nkeep\n")
        );
        let conn = db::open().unwrap();
        assert!(
            db::patch_events(&conn, id)
                .unwrap()
                .iter()
                .any(|e| e.action == db::PatchAction::Applied
                    && e.detail.as_deref() == Some("reapplied on updated files"))
        );
        fs::write(&target, "completely incompatible\n").unwrap();
        reapply_one(id).unwrap();
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::NeedsRebase
        );
        assert!(
            db::patch_events(&conn, id)
                .unwrap()
                .iter()
                .any(|e| e.action == db::PatchAction::UpdateConflict)
        );
    }

    #[test]
    fn enabling_an_active_patch_keeps_patched_content_and_rejects_drift() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o751)).unwrap();
        let target_s = target.to_string_lossy().into_owned();
        let capture_as = |name: &str| {
            capture(
                std::slice::from_ref(&target_s),
                Some(name),
                None,
                None,
                false,
                None,
            )
            .unwrap()
        };
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        capture_as("base");
        let id = "local/base";
        assert_eq!(fs::read(&target).unwrap(), b"after\nkeep\n");
        assert_eq!(mode(&target), 0o751);

        set_enabled(id, true).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"after\nkeep\n");
        assert_eq!(mode(&target), 0o751);
        let conn = db::open().unwrap();
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Active
        );
        let last = db::patch_events(&conn, id).unwrap().pop().unwrap();
        assert_eq!(last.action, db::PatchAction::Enabled);
        assert_eq!(last.detail.as_deref(), Some("target already patched"));

        set_enabled(id, false).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"before\nkeep\n");
        set_enabled(id, true).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"after\nkeep\n");
        let last = db::patch_events(&conn, id).unwrap().pop().unwrap();
        assert_eq!(last.action, db::PatchAction::Enabled);
        assert_eq!(last.detail, None);

        // A later patch on the same file already contains this patch's edit.
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/keep/kept/' {} +\n\
             printf '# Dependent\\n\\nIntent: x.\\nReason: y.\\nHow to verify: z.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        capture_as("dependent");
        assert_eq!(fs::read(&target).unwrap(), b"after\nkept\n");
        set_enabled(id, true).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"after\nkept\n");
        assert_eq!(
            db::get_patch(&conn, "local/dependent")
                .unwrap()
                .unwrap()
                .status,
            db::PatchStatus::Active
        );

        fs::write(&target, "unrelated drift\n").unwrap();
        assert!(set_enabled(id, true).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"unrelated drift\n");
    }

    #[test]
    fn capture_asar_target_round_trips_and_applies() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let src = fixtures.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("demo.js"), "before\nkeep\n").unwrap();
        let seed = fixtures.path().join("seed.asar");
        let json = serde_json::json!({"files":{}});
        let encoded = serde_json::to_vec(&json).unwrap();
        let padded = (encoded.len() + 3) & !3;
        let payload = 4 + padded;
        let mut bytes = Vec::new();
        for n in [
            4u32,
            (4 + payload) as u32,
            payload as u32,
            encoded.len() as u32,
        ] {
            bytes.extend(n.to_le_bytes());
        }
        bytes.extend(encoded);
        bytes.resize(16 + padded, 0);
        fs::write(&seed, bytes).unwrap();
        let archive = fixtures.path().join("app.asar");
        asar::pack(&src, &archive, &seed).unwrap();
        let target = archive.to_string_lossy().into_owned();
        capture(
            std::slice::from_ref(&target),
            Some("asar-lifecycle"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let extracted = fixtures.path().join("result");
        asar::extract(&archive, &extracted).unwrap();
        assert_eq!(
            fs::read_to_string(extracted.join("demo.js")).unwrap(),
            "after\nkeep\n"
        );
        rollback("local/asar-lifecycle").unwrap();
        let restored = fixtures.path().join("restored");
        asar::extract(&archive, &restored).unwrap();
        assert_eq!(
            fs::read_to_string(restored.join("demo.js")).unwrap(),
            "before\nkeep\n"
        );
        set_enabled("local/asar-lifecycle", true).unwrap();
        let enabled = fixtures.path().join("enabled");
        asar::extract(&archive, &enabled).unwrap();
        assert_eq!(
            fs::read_to_string(enabled.join("demo.js")).unwrap(),
            "after\nkeep\n"
        );
    }

    #[test]
    fn captured_diff_reapplies_to_a_matching_file_and_rejects_drift() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original");
        let edited = dir.path().join("edited");
        let mirror_root = dir.path().join("stage");
        fs::create_dir_all(&mirror_root).unwrap();
        fs::write(&original, "before\nkeep\n").unwrap();
        fs::write(&edited, "after\nkeep\n").unwrap();
        let target = dir.path().join("app.js");
        let diff = make_diff(&original, &edited, target.to_str().unwrap()).unwrap();
        let diff_file = dir.path().join("diff");
        fs::write(&diff_file, &diff).unwrap();

        let mirror = mirror_root.join(target.strip_prefix("/").unwrap());
        fs::create_dir_all(mirror.parent().unwrap()).unwrap();
        fs::write(&mirror, "before\nkeep\n").unwrap();
        let applied = Command::new("git")
            .args(["apply", "-p1"])
            .arg(&diff_file)
            .current_dir(&mirror_root)
            .status()
            .unwrap();
        assert!(applied.success());
        assert_eq!(fs::read_to_string(&mirror).unwrap(), "after\nkeep\n");

        fs::write(&mirror, "upstream changed incompatibly\n").unwrap();
        let check = Command::new("git")
            .args(["apply", "--check", "-p1"])
            .arg(&diff_file)
            .current_dir(&mirror_root)
            .status()
            .unwrap();
        assert!(!check.success());
    }

    #[test]
    fn one_megabyte_minified_line_diff_applies() {
        let dir = tempfile::tempdir().unwrap();
        let before = dir.path().join("before.js");
        let after = dir.path().join("after.js");
        let target = dir.path().join("bundle.js");
        let mut original = "const payload='".to_owned();
        original.push_str(&"x".repeat(1024 * 1024));
        original.push_str("';\n");
        let mut patched = original.clone();
        let index = patched.find("payload").unwrap();
        patched.replace_range(index..index + 7, "result ");
        fs::write(&before, &original).unwrap();
        fs::write(&after, &patched).unwrap();
        let diff = make_diff(&before, &after, target.to_str().unwrap()).unwrap();
        let patch = dir.path().join("diff");
        fs::write(&patch, diff).unwrap();
        let stage = dir.path().join("stage");
        let mirror = stage.join(target.strip_prefix("/").unwrap());
        fs::create_dir_all(mirror.parent().unwrap()).unwrap();
        fs::copy(&before, &mirror).unwrap();
        let result = Command::new("git")
            .args(["apply", "--unidiff-zero", "-p1"])
            .arg(&patch)
            .current_dir(&stage)
            .status()
            .unwrap();
        assert!(result.success());
        assert_eq!(fs::read(mirror).unwrap(), patched.as_bytes());
    }

    #[test]
    fn asar_tree_diff_applies_file_additions_and_deletions() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original");
        let edited = dir.path().join("edited");
        fs::create_dir_all(&original).unwrap();
        fs::create_dir_all(&edited).unwrap();
        fs::write(original.join("keep.js"), "before\n").unwrap();
        fs::write(original.join("remove.js"), "remove me\n").unwrap();
        fs::write(edited.join("keep.js"), "after\n").unwrap();
        fs::write(edited.join("added.js"), "new file\n").unwrap();
        let mut diffs = Vec::new();
        tree_diff(
            &original,
            &edited,
            Path::new("/usr/lib/app.asar"),
            &mut diffs,
        )
        .unwrap();
        let diff = dir.path().join("diff");
        fs::write(&diff, diffs.join("")).unwrap();
        let stage = dir.path().join("stage");
        let archive_tree = stage.join("usr/lib/app.asar");
        fs::create_dir_all(&archive_tree).unwrap();
        copy_tree(&original, &archive_tree).unwrap();
        let result = Command::new("git")
            .args(["apply", "--unidiff-zero", "-p1"])
            .arg(&diff)
            .current_dir(&stage)
            .status()
            .unwrap();
        assert!(result.success());
        assert_eq!(
            fs::read_to_string(archive_tree.join("keep.js")).unwrap(),
            "after\n"
        );
        assert_eq!(
            fs::read_to_string(archive_tree.join("added.js")).unwrap(),
            "new file\n"
        );
        assert!(!archive_tree.join("remove.js").exists());
    }

    #[test]
    fn meta_roundtrips_for_file_and_override_kinds() {
        let meta = Meta {
            package: "local".into(),
            version: "unknown".into(),
            kind: db::PatchKind::File,
            created: 1,
            order: 1,
            crash_id: None,
            files: vec![FileMeta {
                path: "/tmp/a.js".into(),
                original_sha256: "a".into(),
                patched_sha256: "b".into(),
                mode: 0o644,
                archive: None,
            }],
            env: vec![],
            flags: vec![],
            desktop_id: None,
            override_path: None,
            desktop_source: None,
            desktop_template: None,
            verify_cmd: Some("true".into()),
        };
        let encoded = toml::to_string(&meta).unwrap();
        let decoded: Meta = toml::from_str(&encoded).unwrap();
        assert_eq!(decoded.files[0].path, "/tmp/a.js");
        assert_eq!(decoded.kind, db::PatchKind::File);
        assert_eq!(decoded.verify_cmd.as_deref(), Some("true"));
    }

    #[test]
    fn file_filters_support_substring_and_glob_patterns() {
        let js = Path::new("/usr/lib/app/resources/main.js");
        let css = Path::new("/usr/lib/app/resources/style.css");
        assert!(matches_file_filter(js, &[]));
        assert!(matches_file_filter(js, &["*.js".into()]));
        assert!(!matches_file_filter(css, &["*.js".into()]));
        assert!(matches_file_filter(js, &["resources/".into()]));
        assert!(matches_file_filter(
            js,
            &["/usr/lib/*/main?.js".into(), "main.js".into()]
        ));
        assert!(matches_file_filter(js, &["main.??".into()]));
        assert!(!matches_file_filter(css, &["main.??".into()]));
    }

    #[test]
    fn capture_with_intent_prepopulates_solve_md_and_stores_verify_cmd() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let agent = agent_temp.path().join("agent.sh");
        let prompt_dump = root.path().join("prompt.txt");
        let pre_solve_dump = root.path().join("pre_solve.md");
        fs::write(
            &agent,
            format!(
                "#!/bin/sh\ncp \"$1/solve.md\" \"{}\"\nprintf '%s' \"$2\" > \"{}\"\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/before/after/' {{}} +\n",
                pre_solve_dump.display(),
                prompt_dump.display()
            ),
        )
        .unwrap();
        fs::write(
            paths::agents_toml(),
            format!(
                "default = \"fixture\"\n[agents.fixture]\ncmd = [\"{}\", \"{{dir}}\", \"{{prompt}}\"]\nterminal = false\n",
                agent.display()
            ),
        )
        .unwrap();
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();
        capture_cmd(
            std::slice::from_ref(&target_s),
            None,
            None,
            None,
            false,
            None,
            Some("grep -q after"),
            &[],
            Some("Make demo print after"),
        )
        .unwrap();

        let pre_solve = fs::read_to_string(&pre_solve_dump).unwrap();
        assert!(
            pre_solve.starts_with("# make-demo-print-after\n\n## Intent\nMake demo print after\n")
        );
        let prompt = fs::read_to_string(&prompt_dump).unwrap();
        assert!(prompt.contains("Make demo print after"));
        let meta = store::load_meta("local/make-demo-print-after").unwrap();
        assert_eq!(meta.verify_cmd.as_deref(), Some("grep -q after"));
    }

    #[test]
    fn capture_cmd_rejects_id_already_present_in_database() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        // Seed a DB row for "local/db-only" without creating a patch_dir on disk.
        let conn = db::open().unwrap();
        db::upsert_patch(
            &conn,
            &db::PatchRow {
                id: "local/db-only".into(),
                package: "local".into(),
                kind: db::PatchKind::File,
                status: db::PatchStatus::Disabled,
                created: 1,
                order: 1,
                crash_id: None,
            },
        )
        .unwrap();
        assert!(!store::patch_dir("local/db-only").exists());

        // Named capture fails before creating patch_dir.
        let err = capture(
            std::slice::from_ref(&target_s),
            Some("db-only"),
            None,
            None,
            false,
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("already exists in database"),
            "unexpected error: {err:#}"
        );
        assert!(!store::patch_dir("local/db-only").exists());
        assert_eq!(fs::read_to_string(&target).unwrap(), "before\n");

        // Heading-derived capture also checks DB before creating patch_dir.
        db::upsert_patch(
            &conn,
            &db::PatchRow {
                id: "local/repair-demo".into(),
                package: "local".into(),
                kind: db::PatchKind::File,
                status: db::PatchStatus::Disabled,
                created: 2,
                order: 2,
                crash_id: None,
            },
        )
        .unwrap();
        let err = capture(
            std::slice::from_ref(&target_s),
            None,
            None,
            None,
            false,
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("already exists in database"),
            "unexpected error: {err:#}"
        );
        assert!(!store::patch_dir("local/repair-demo").exists());
        assert_eq!(fs::read_to_string(&target).unwrap(), "before\n");
    }

    #[test]
    fn asar_tree_diff_handles_zero_byte_file_additions_and_deletions() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original");
        let edited = dir.path().join("edited");
        fs::create_dir_all(&original).unwrap();
        fs::create_dir_all(&edited).unwrap();
        fs::write(original.join("keep.js"), "before\n").unwrap();
        fs::write(original.join("empty_del.txt"), "").unwrap();
        fs::write(edited.join("keep.js"), "after\n").unwrap();
        fs::write(edited.join("empty_add.txt"), "").unwrap();

        let mut diffs = Vec::new();
        tree_diff(
            &original,
            &edited,
            Path::new("/usr/lib/app.asar"),
            &mut diffs,
        )
        .unwrap();
        let combined = diffs.join("");
        assert!(combined.contains("new file mode 100644"), "{combined}");
        assert!(combined.contains("deleted file mode 100644"), "{combined}");
        assert!(
            super::super::privileged::validate_diff_targets(
                combined.as_bytes(),
                &["/usr/lib/app.asar".to_owned()]
            )
            .is_ok(),
            "validate_diff_targets rejected 0-byte diff:\n{combined}"
        );

        let diff_file = dir.path().join("diff");
        fs::write(&diff_file, &combined).unwrap();
        let stage = dir.path().join("stage");
        let archive_tree = stage.join("usr/lib/app.asar");
        fs::create_dir_all(&archive_tree).unwrap();
        copy_tree(&original, &archive_tree).unwrap();

        let applied = Command::new("git")
            .args(["apply", "--unidiff-zero", "-p1"])
            .arg(&diff_file)
            .current_dir(&stage)
            .status()
            .unwrap();
        assert!(applied.success());
        assert!(archive_tree.join("empty_add.txt").is_file());
        assert_eq!(fs::read(archive_tree.join("empty_add.txt")).unwrap(), b"");
        assert!(!archive_tree.join("empty_del.txt").exists());
        assert_eq!(
            fs::read_to_string(archive_tree.join("keep.js")).unwrap(),
            "after\n"
        );

        // Reverse-apply also restores the 0-byte deleted file and removes the 0-byte added file.
        let reversed = Command::new("git")
            .args(["apply", "-R", "--unidiff-zero", "-p1"])
            .arg(&diff_file)
            .current_dir(&stage)
            .status()
            .unwrap();
        assert!(reversed.success());
        assert!(!archive_tree.join("empty_add.txt").exists());
        assert!(archive_tree.join("empty_del.txt").is_file());
        assert_eq!(
            fs::read_to_string(archive_tree.join("keep.js")).unwrap(),
            "before\n"
        );
    }

    #[test]
    fn ensure_backup_from_path_streams_atomically_and_checks_hash() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let src = root.path().join("blob.bin");
        fs::write(&src, b"streaming backup payload\n").unwrap();
        let digest = util::sha256_file(&src).unwrap();

        let backup = super::ensure_backup_from_path(&src, &digest).unwrap();
        assert!(backup.is_file());
        assert_eq!(fs::read(&backup).unwrap(), b"streaming backup payload\n");
        assert_eq!(
            fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Second call is idempotent.
        let again = super::ensure_backup_from_path(&src, &digest).unwrap();
        assert_eq!(again, backup);

        // Mismatched hash is rejected and leaves no corrupt backup file.
        let wrong = "0".repeat(64);
        assert!(super::ensure_backup_from_path(&src, &wrong).is_err());
        assert!(!paths::backups_dir().join(&wrong).exists());
    }

    #[test]
    fn glob_filter_treats_star_as_wildcard_even_for_literal_star_filenames() {
        assert!(matches_file_filter(
            Path::new("/usr/share/pkg/*ba"),
            &["*a".into()]
        ));
        assert!(matches_file_filter(
            Path::new("/usr/share/pkg/ba"),
            &["*a".into()]
        ));
        assert!(!matches_file_filter(
            Path::new("/usr/share/pkg/*b"),
            &["*a".into()]
        ));
        assert!(super::glob_match("*a", "*ba"));
        assert!(super::glob_match("*a", "ba"));
        assert!(!super::glob_match("*a", "*"));
    }

    #[test]
    fn capture_runs_verify_cmd_after_initial_apply_and_records_failure_without_aborting() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target_ok = fixtures.path().join("demo.js");
        let target_fail_dir = fixtures.path().join("sub");
        fs::create_dir_all(&target_fail_dir).unwrap();
        let target_fail = target_fail_dir.join("demo.js");
        fs::write(&target_ok, "before\n").unwrap();
        fs::write(&target_fail, "before\n").unwrap();

        let observed = fixtures.path().join("verify-ran.txt");
        let verify_ok = format!("cp '{}' '{}'", target_ok.display(), observed.display());
        capture_cmd(
            &[target_ok.to_string_lossy().into_owned()],
            Some("verify-pass"),
            None,
            None,
            false,
            None,
            Some(&verify_ok),
            &[],
            None,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&target_ok).unwrap(), "after\n");

        capture_cmd(
            &[target_fail.to_string_lossy().into_owned()],
            Some("verify-fail"),
            None,
            None,
            false,
            None,
            Some("exit 1"),
            &[],
            None,
        )
        .unwrap();
        // Files were still applied even though verify_cmd returned failure.
        assert_eq!(fs::read_to_string(&target_fail).unwrap(), "after\n");

        let conn = db::open().unwrap();
        let pass_events = db::patch_events(&conn, "local/verify-pass").unwrap();
        let pass_applied = pass_events
            .iter()
            .find(|e| e.action == db::PatchAction::Applied)
            .unwrap();
        assert_eq!(pass_applied.detail, None);

        let fail_events = db::patch_events(&conn, "local/verify-fail").unwrap();
        let fail_applied = fail_events
            .iter()
            .find(|e| e.action == db::PatchAction::Applied)
            .unwrap();
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(fs::read_to_string(&observed).unwrap(), "after\n");
            assert_eq!(fail_applied.detail.as_deref(), Some("verify_cmd failed"));
        } else {
            assert!(!observed.exists());
            assert_eq!(fail_applied.detail, None);
        }
    }

    #[test]
    fn concurrent_capture_loser_fails_at_dir_creation_without_deleting_winner_files() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\n").unwrap();

        let patch_dir = store::patch_dir("local/raced");
        let sentinel = patch_dir.join("winner.txt");
        let mut reached_exclusive_create = false;

        // Simulate a competing capture creating `patch_dir` AFTER capture's early
        // directory checks and immediately before `create_patch_dir_exclusive`.
        let err = super::capture_with_hooks(
            &[target.to_string_lossy().into_owned()],
            Some("raced"),
            None,
            None,
            false,
            None,
            |dir| {
                assert_eq!(dir, patch_dir);
                assert!(
                    !dir.exists(),
                    "capture must reach exclusive creation before patch_dir exists"
                );
                reached_exclusive_create = true;
                fs::create_dir_all(dir)?;
                fs::write(&sentinel, "winner-data")?;
                Ok(())
            },
            apply::write_target_from_path,
        )
        .unwrap_err();
        assert!(
            reached_exclusive_create,
            "competing capture hook must run right before create_patch_dir_exclusive"
        );
        assert!(
            err.to_string().contains("patch already exists"),
            "unexpected error: {err:#}"
        );
        // Winner's patch_dir and files MUST remain intact!
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "winner-data");
        assert_eq!(fs::read_to_string(&target).unwrap(), "before\n");

        // Direct test of create_patch_dir_exclusive against an existing directory.
        let err = super::create_patch_dir_exclusive(&patch_dir, "local/raced").unwrap_err();
        assert!(err.to_string().contains("patch already exists"), "{err:#}");
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "winner-data");
    }

    #[test]
    fn capture_records_applied_baseline_and_output_when_target_changes_during_agent_run() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();

        // While the agent edits the staged copy, simulate an external compatible
        // modification to the live target outside the hunk.
        fs::write(
            agent_temp.path().join("agent.sh"),
            format!(
                "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/before/after/' {{}} +\n\
                 printf '# Changed baseline\\n' > \"$1/solve.md\"\n\
                 printf 'before\\nkeep\\nexternal-addition\\n' > '{}'\n",
                target.display()
            ),
        )
        .unwrap();

        let target_s = target.to_string_lossy().into_owned();
        capture(
            std::slice::from_ref(&target_s),
            Some("changed-base"),
            None,
            None,
            false,
            None,
        )
        .unwrap();

        let id = "local/changed-base";
        let expected_patched = "after\nkeep\nexternal-addition\n";
        let expected_baseline = "before\nkeep\nexternal-addition\n";
        assert_eq!(fs::read_to_string(&target).unwrap(), expected_patched);

        let meta = store::load_meta(id).unwrap();
        assert_eq!(
            meta.files[0].original_sha256,
            util::sha256_bytes(expected_baseline.as_bytes())
        );
        assert_eq!(
            meta.files[0].patched_sha256,
            util::sha256_bytes(expected_patched.as_bytes())
        );
        // Verification reports patched (not drift).
        assert!(verify_patches_cmd(Some(id), false, false).unwrap());
        // Rollback restores the applied baseline (preserving the external addition).
        rollback(id).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), expected_baseline);
    }

    #[test]
    fn capture_preserves_patch_files_and_actual_baselines_when_post_apply_restore_fails() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();

        // While the agent edits the staged copy, compatibly append a line to live target so
        // post-apply metadata hashes differ from the pre-apply snapshot.
        fs::write(
            agent_temp.path().join("agent.sh"),
            format!(
                "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/before/after/' {{}} +\n\
                 printf '# Post apply fail\\n' > \"$1/solve.md\"\n\
                 printf 'before\\nkeep\\nexternal\\n' > '{}'\n",
                target.display()
            ),
        )
        .unwrap();

        // 1. Metadata save fails AND restoration fails (conflict after write) ->
        //    preserve patch_dir and actual apply baselines, and report both errors + location.
        let id_fail = "local/preserve-on-restore-fail";
        let patch_dir_fail = store::patch_dir(id_fail);
        let target_s = target.to_string_lossy().into_owned();
        let err = super::capture_with_hooks(
            std::slice::from_ref(&target_s),
            Some("preserve-on-restore-fail"),
            None,
            None,
            false,
            None,
            |_| Ok(()),
            |dest, src, mode| {
                apply::write_target_from_path(dest, src, mode)?;
                // Obstruct meta.toml (EUID-0 safe) to force post-apply metadata save failure.
                let meta_path = patch_dir_fail.join("meta.toml");
                fs::remove_file(&meta_path)?;
                fs::create_dir(&meta_path)?;
                // Simulate concurrent drift after apply so restore_originals refuses to overwrite.
                fs::write(dest, "after\nkeep\nexternal\nlater-edit\n")?;
                Ok(())
            },
        )
        .unwrap_err();

        let rendered = format!("{err:#}");
        assert!(rendered.contains("recovery failed:"), "{rendered}");
        assert!(rendered.contains("restore conflict"), "{rendered}");
        assert!(
            rendered.contains(&patch_dir_fail.display().to_string()),
            "{rendered}"
        );
        assert!(patch_dir_fail.join("solve.md").is_file());
        assert!(patch_dir_fail.join("diff").is_file());
        let recovery_meta_path = patch_dir_fail.join("meta.recovery.toml");
        assert!(recovery_meta_path.is_file());
        let recovery_meta: Meta =
            toml::from_str(&fs::read_to_string(&recovery_meta_path).unwrap()).unwrap();
        assert_eq!(
            recovery_meta.files[0].original_sha256,
            util::sha256_bytes(b"before\nkeep\nexternal\n")
        );
        assert_eq!(
            recovery_meta.files[0].patched_sha256,
            util::sha256_bytes(b"after\nkeep\nexternal\n")
        );
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "after\nkeep\nexternal\nlater-edit\n"
        );

        // 2. Metadata save fails BUT restoration succeeds -> target restored to actual apply
        //    baseline and patch_dir is cleaned up.
        fs::write(&target, "before\nkeep\n").unwrap();
        let id_ok_restore = "local/cleanup-on-restore-ok";
        let patch_dir_ok = store::patch_dir(id_ok_restore);
        let err = super::capture_with_hooks(
            std::slice::from_ref(&target_s),
            Some("cleanup-on-restore-ok"),
            None,
            None,
            false,
            None,
            |_| Ok(()),
            |dest, src, mode| {
                apply::write_target_from_path(dest, src, mode)?;
                let meta_path = patch_dir_ok.join("meta.toml");
                fs::remove_file(&meta_path)?;
                fs::create_dir(&meta_path)?;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!format!("{err:#}").contains("recovery failed:"));
        assert!(!patch_dir_ok.exists());
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "before\nkeep\nexternal\n"
        );

        // 3. Multi-file apply fails partway and its rollback conflicts -> preserve patch_dir.
        let f1 = fixtures.path().join("first.js");
        let f2 = fixtures.path().join("second.js");
        fs::write(&f1, "one-before\n").unwrap();
        fs::write(&f2, "two-before\n").unwrap();
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name '*.js' -exec sed -i 's/before/after/' {} +\n\
             printf '# Multi fail\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        let id_partial = "local/preserve-on-partial-rollback-fail";
        let patch_dir_partial = store::patch_dir(id_partial);
        let err = super::capture_with_hooks(
            &[
                f1.to_string_lossy().into_owned(),
                f2.to_string_lossy().into_owned(),
            ],
            Some("preserve-on-partial-rollback-fail"),
            None,
            None,
            false,
            None,
            |_| Ok(()),
            |dest, src, mode| {
                if dest == f2 {
                    fs::write(&f1, "external-later-edit\n")?;
                    bail!("injected f2 write failure");
                }
                apply::write_target_from_path(dest, src, mode)
            },
        )
        .unwrap_err();
        let rendered = format!("{err:#}");
        assert!(rendered.contains("injected f2 write failure"), "{rendered}");
        assert!(rendered.contains("recovery incomplete"), "{rendered}");
        assert!(
            rendered.contains(&patch_dir_partial.display().to_string()),
            "{rendered}"
        );
        assert!(patch_dir_partial.join("meta.toml").is_file());
        assert_eq!(fs::read_to_string(&f1).unwrap(), "external-later-edit\n");
    }

    #[test]
    fn capture_cmd_verified_rejects_swapped_symlink_or_inode() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().unwrap();
        let real_root = fs::canonicalize(dir.path()).unwrap();
        let target = real_root.join("app.js");
        let decoy = real_root.join("decoy.js");
        fs::write(&target, "original\n").unwrap();
        fs::write(&decoy, "secret\n").unwrap();

        let meta = fs::symlink_metadata(&target).unwrap();
        let approved = ExpectedTargetIdentity {
            path: target.clone(),
            dev: meta.dev(),
            ino: meta.ino(),
        };

        // Keep the original inode alive under a different name so the filesystem
        // allocator cannot reuse its inode number for replacement files.
        let kept_original = real_root.join("kept-original.js");
        fs::rename(&target, &kept_original).unwrap();

        // Case 1: Target replaced by a symlink before capture starts.
        std::os::unix::fs::symlink(&decoy, &target).unwrap();
        let err = capture_cmd_verified(&approved, None, None, None, true, None, None, &[], None)
            .unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");
        assert_eq!(fs::read_to_string(&decoy).unwrap(), "secret\n");

        // Case 2: Target replaced by a new regular file (guaranteed different inode).
        fs::remove_file(&target).unwrap();
        fs::write(&target, "replaced\n").unwrap();
        let err = capture_cmd_verified(&approved, None, None, None, true, None, None, &[], None)
            .unwrap_err();
        assert!(format!("{err:#}").contains("changed identity"), "{err:#}");
        assert!(kept_original.exists());
    }
}
