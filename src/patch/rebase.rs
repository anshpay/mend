use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;

use super::apply::{apply_diff_results, restore_originals_expecting};
use super::capture::{copy_tree, make_diff, tree_diff};
use super::*;

struct TargetBaseline {
    installed_on_disk: bool,
    initial_live_sha: String,
    prior_installed_copy: Option<PathBuf>,
    prior_mode: u32,
}

struct PreRestoredTarget {
    path: String,
    expected_after_restore_sha: String,
    prior_copy: PathBuf,
    prior_sha: String,
    prior_mode: u32,
    is_retained: bool,
}

fn is_valid_sha256(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

fn verified_baseline_backup(target_path: &str, expected_sha: &str) -> Result<PathBuf> {
    ensure!(
        is_valid_sha256(expected_sha),
        "invalid baseline backup hash for {target_path}"
    );
    let mut candidates = vec![paths::backups_dir().join(expected_sha)];
    if unsafe { libc::geteuid() } == 0 {
        candidates.push(paths::system_dir().join("backups").join(expected_sha));
    }
    let mut saw_mismatch = false;
    for candidate in &candidates {
        let Ok(meta) = fs::symlink_metadata(candidate) else {
            continue;
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            continue;
        }
        if util::sha256_file(candidate)? == expected_sha {
            return Ok(candidate.clone());
        }
        saw_mismatch = true;
    }
    if saw_mismatch {
        bail!("baseline backup hash mismatch for {target_path} ({expected_sha})");
    }
    bail!("missing verified baseline backup for {target_path} ({expected_sha})")
}

fn atomic_copy_with_mode(dest: &Path, src: &Path, mode: u32) -> Result<()> {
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

fn verify_live_target_matches(
    target: &Path,
    expected_sha: &str,
) -> std::result::Result<(), String> {
    let is_regular = fs::symlink_metadata(target)
        .ok()
        .is_some_and(|m| m.is_file() && !m.file_type().is_symlink());
    if !is_regular {
        return Err(format!(
            "recovery conflict for {}: target is no longer a regular file; preserving current state",
            target.display()
        ));
    }
    match util::sha256_file(target) {
        Ok(live_sha) if live_sha == expected_sha => Ok(()),
        Ok(live_sha) => Err(format!(
            "recovery conflict for {}: target changed after apply (expected {expected_sha}, found {live_sha}); preserving live bytes",
            target.display()
        )),
        Err(err) => Err(format!(
            "recovery conflict for {}: could not verify target before restore: {err:#}; preserving current state",
            target.display()
        )),
    }
}

fn restore_single_file_expecting(
    meta_template: &Meta,
    file: &FileMeta,
    expected_live_sha: &str,
) -> std::result::Result<(), String> {
    let mut single = meta_template.clone();
    single.files = vec![file.clone()];
    let expected = HashMap::from([(file.path.clone(), expected_live_sha.to_owned())]);
    restore_originals_expecting(&single, &expected).map_err(|err| {
        let rendered = format!("{err:#}");
        if rendered.contains("restore conflict") {
            rendered.replacen("restore conflict", "recovery conflict", 1)
        } else {
            format!("restore {}: {rendered}", file.path)
        }
    })
}

fn restore_prior_snapshot_expecting(
    target: &Path,
    expected_live_sha: &str,
    prior_copy: &Path,
    prior_sha: &str,
    prior_mode: u32,
) -> std::result::Result<(), String> {
    verify_live_target_matches(target, expected_live_sha)?;
    match util::sha256_file(prior_copy) {
        Ok(copy_sha) if copy_sha == prior_sha => {}
        Ok(copy_sha) => {
            return Err(format!(
                "recovery conflict for {}: pre-rebase snapshot digest mismatch (expected {prior_sha}, found {copy_sha})",
                target.display()
            ));
        }
        Err(err) => {
            return Err(format!(
                "recovery conflict for {}: could not verify pre-rebase snapshot: {err:#}",
                target.display()
            ));
        }
    }
    if !(can_write_file(target) || unsafe { libc::geteuid() } == 0) {
        return Err(format!(
            "recovery conflict for {}: restoring pre-rebase installed state requires privilege",
            target.display()
        ));
    }
    atomic_copy_with_mode(target, prior_copy, prior_mode)
        .map_err(|err| format!("restore pre-rebase {}: {err:#}", target.display()))
}

fn rollback_pre_restored(pre_restored: &[PreRestoredTarget], recovery_issues: &mut Vec<String>) {
    for entry in pre_restored.iter().rev() {
        if let Err(issue) = restore_prior_snapshot_expecting(
            Path::new(&entry.path),
            &entry.expected_after_restore_sha,
            &entry.prior_copy,
            &entry.prior_sha,
            entry.prior_mode,
        ) {
            recovery_issues.push(issue);
        }
    }
}

pub(crate) fn rebase_cmd(id: &str, agent: Option<&str>, manual: bool) -> Result<()> {
    rebase_cmd_with_hooks_and_line_reader(
        id,
        agent,
        manual,
        &mut |buf| io::stdin().read_line(buf),
        || {},
        || {},
    )
}

#[cfg(test)]
fn rebase_cmd_with_reader(
    id: &str,
    agent: Option<&str>,
    manual: bool,
    reader: &mut impl io::BufRead,
) -> Result<()> {
    rebase_cmd_with_hooks(id, agent, manual, reader, || {}, || {})
}

#[cfg(test)]
fn rebase_cmd_with_hooks<B, F>(
    id: &str,
    agent: Option<&str>,
    manual: bool,
    reader: &mut impl io::BufRead,
    before_apply: B,
    before_finalize: F,
) -> Result<()>
where
    B: FnOnce(),
    F: FnOnce(),
{
    rebase_cmd_with_hooks_and_line_reader(
        id,
        agent,
        manual,
        &mut |buf| reader.read_line(buf),
        before_apply,
        before_finalize,
    )
}

fn rebase_cmd_with_hooks_and_line_reader<B, F>(
    id: &str,
    agent: Option<&str>,
    manual: bool,
    read_line: &mut impl FnMut(&mut String) -> io::Result<usize>,
    before_apply: B,
    before_finalize: F,
) -> Result<()>
where
    B: FnOnce(),
    F: FnOnce(),
{
    validate_id(id)?;
    let meta = store::load_meta(id)?;
    ensure!(
        meta.kind == db::PatchKind::File,
        "rebase is only supported for file patches (got {})",
        meta.kind
    );
    ensure!(!meta.files.is_empty(), "patch {id} has no target files");

    let (check_dependents, all_rows, current_row) = {
        let conn = db::open()?;
        let row = db::get_patch(&conn, id)?.with_context(|| format!("unknown patch {id}"))?;
        let check = row.status != db::PatchStatus::Disabled;
        let rows = if check {
            db::list_patches(&conn)?
        } else {
            Vec::new()
        };
        (check, rows, row)
    };

    let work = fresh_work_dir()?;
    let originals_dir = work.join("original");
    let edited_dir = work.join("edited");
    fs::create_dir_all(&originals_dir)?;
    fs::create_dir_all(&edited_dir)?;
    let solve_md = store::patch_dir(id).join("solve.md");
    fs::copy(&solve_md, work.join("solve.md"))?;
    let prompt = build_rebase_prompt(&meta);

    let mut baselines = Vec::with_capacity(meta.files.len());
    for (idx, file) in meta.files.iter().enumerate() {
        let target = Path::new(&file.path);
        let rel = target.strip_prefix("/")?;
        let original = originals_dir.join(rel);
        let edited = edited_dir.join(rel);
        let live_sha = util::sha256_file(target)
            .with_context(|| format!("cannot rebase {id}: failed to read target {}", file.path))?;
        let prior_mode = fs::metadata(target)
            .with_context(|| format!("stat {}", file.path))?
            .permissions()
            .mode()
            & 0o7777;
        if check_dependents
            && is_covered_by_later(&all_rows, &current_row, &file.path, &live_sha, |other_id| {
                store::load_meta(other_id).ok()
            })
        {
            bail!(
                "cannot rebase {id}: target {} is covered by an active later patch; disable or roll back dependent patches first",
                file.path
            );
        }
        if live_sha == file.patched_sha256 {
            ensure!(
                file.original_sha256 != file.patched_sha256,
                "cannot rebase {id}: target {} has identical original and patched digests ({}); cannot distinguish unpatched baseline from installed edits",
                file.path,
                file.patched_sha256
            );
            let backup_path = verified_baseline_backup(&file.path, &file.original_sha256)
                .with_context(|| {
                    format!(
                        "cannot rebase {id}: target {} still carries installed patch edits without a verified unpatched baseline",
                        file.path
                    )
                })?;
            let prior_copy = work.join(format!("prior-installed-{idx}"));
            fs::copy(target, &prior_copy)?;
            if file.archive.as_deref() == Some("asar") {
                asar::extract(&backup_path, &original)?;
                asar::extract(target, &edited)?;
            } else {
                fs::create_dir_all(original.parent().unwrap())?;
                fs::create_dir_all(edited.parent().unwrap())?;
                fs::copy(&backup_path, &original)?;
                fs::copy(target, &edited)?;
            }
            baselines.push(TargetBaseline {
                installed_on_disk: true,
                initial_live_sha: live_sha,
                prior_installed_copy: Some(prior_copy),
                prior_mode,
            });
        } else {
            if file.archive.as_deref() == Some("asar") {
                asar::extract(target, &original)?;
                copy_tree(&original, &edited)?;
            } else {
                fs::create_dir_all(original.parent().unwrap())?;
                fs::create_dir_all(edited.parent().unwrap())?;
                fs::copy(target, &original)?;
                fs::copy(target, &edited)?;
            }
            baselines.push(TargetBaseline {
                installed_on_disk: false,
                initial_live_sha: live_sha,
                prior_installed_copy: None,
                prior_mode,
            });
        }
    }
    if manual {
        println!(
            "Edit the files in {} and update solve.md there. Press Enter when done.",
            work.display()
        );
        let mut line = String::new();
        read_line(&mut line)?;
    } else {
        crate::agent::launch(agent, &prompt, &work, true)?;
    }

    let mut new_diff = String::new();
    let mut retained_files: Vec<(FileMeta, usize)> = Vec::new();
    let mut retired_files: Vec<(FileMeta, usize)> = Vec::new();
    for (idx, file) in meta.files.iter().enumerate() {
        let target = Path::new(&file.path);
        let rel = target.strip_prefix("/")?;
        let original = originals_dir.join(rel);
        let edited = edited_dir.join(rel);
        let file_diff = if file.archive.as_deref() == Some("asar") {
            let mut changes = Vec::new();
            tree_diff(&original, &edited, target, &mut changes)?;
            changes.join("")
        } else {
            make_diff(&original, &edited, &file.path)?
        };
        if file_diff.trim().is_empty() {
            retired_files.push((file.clone(), idx));
        } else {
            new_diff.push_str(&file_diff);
            retained_files.push((file.clone(), idx));
        }
    }

    if retained_files.is_empty() || new_diff.trim().is_empty() {
        let updated_solve = fs::read_to_string(work.join("solve.md")).unwrap_or_default();
        let noted_fixed = updated_solve
            .to_ascii_uppercase()
            .contains("FIXED UPSTREAM");
        if noted_fixed {
            println!("No changes were made; solve.md notes FIXED UPSTREAM.");
        } else {
            println!("No changes were made (the issue may already be fixed upstream).");
        }
        println!("The update may have already fixed this. Disable your old patch {id}? [y/N]");
        let mut answer = String::new();
        read_line(&mut answer)?;
        if answer.trim().eq_ignore_ascii_case("y") {
            retire_patch(id, &meta, &work.join("solve.md"))?;
            println!("Retired (disabled) {id}");
        } else {
            println!("Rebase cancelled; patch left unchanged.");
        }
        return Ok(());
    }

    println!("Proposed diff:\n{new_diff}");
    if !retired_files.is_empty() {
        let retired_paths = retired_files
            .iter()
            .map(|(f, _)| f.path.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        println!("Retired targets (no diff retained): {retired_paths}");
    }
    println!("Apply this updated fix? [y/N]");
    let mut answer = String::new();
    read_line(&mut answer)?;
    if !answer.trim().eq_ignore_ascii_case("y") {
        println!("Rebase cancelled");
        return Ok(());
    }

    let backup_lock = crate::gc::lock_backups(&paths::data_dir())?;
    let dir = store::patch_dir(id);
    let old_diff = fs::read(dir.join("diff"))?;
    let old_solve = fs::read(dir.join("solve.md"))?;
    let old_meta = fs::read(dir.join("meta.toml"))?;

    before_apply();

    // Verify every target's live disposition before touching any file or replacing the manifest.
    let mut to_restore_before_apply: Vec<(&FileMeta, usize, bool)> = Vec::new();
    for (file, idx) in retained_files
        .iter()
        .map(|(f, i)| (f, *i))
        .chain(retired_files.iter().map(|(f, i)| (f, *i)))
    {
        let is_retained = retained_files.iter().any(|(_, i)| *i == idx);
        let baseline = &baselines[idx];
        let target = Path::new(&file.path);
        let live_sha = util::sha256_file(target).with_context(|| {
            format!(
                "cannot rebase {id}: failed to verify target {} before applying replacement",
                file.path
            )
        })?;
        if baseline.installed_on_disk {
            let is_regular = fs::symlink_metadata(target)
                .ok()
                .is_some_and(|m| m.is_file() && !m.file_type().is_symlink());
            ensure!(
                is_regular && live_sha == baseline.initial_live_sha,
                "cannot rebase {id}: target {} changed on disk before applying replacement (expected installed digest {}, found {live_sha})",
                file.path,
                baseline.initial_live_sha
            );
            verified_baseline_backup(&file.path, &file.original_sha256)?;
            to_restore_before_apply.push((file, idx, is_retained));
        } else if !is_retained {
            ensure!(
                live_sha != file.patched_sha256
                    && !(check_dependents
                        && is_covered_by_later(
                            &all_rows,
                            &current_row,
                            &file.path,
                            &live_sha,
                            |other_id| store::load_meta(other_id).ok(),
                        )),
                "cannot rebase {id}: retired target {} unexpectedly carries installed patch edits; aborting before applying replacement",
                file.path
            );
        } else if file.original_sha256 != file.patched_sha256 {
            ensure!(
                live_sha != file.patched_sha256,
                "cannot rebase {id}: target {} unexpectedly carries installed patch edits; aborting before applying replacement",
                file.path
            );
        }
    }

    let mut pre_restored: Vec<PreRestoredTarget> =
        Vec::with_capacity(to_restore_before_apply.len());
    for (file, idx, is_retained) in to_restore_before_apply {
        let baseline = &baselines[idx];
        let mut single = meta.clone();
        single.files = vec![file.clone()];
        let expected = HashMap::from([(file.path.clone(), baseline.initial_live_sha.clone())]);
        if let Err(err) = restore_originals_expecting(&single, &expected) {
            let mut recovery_issues = Vec::new();
            rollback_pre_restored(&pre_restored, &mut recovery_issues);
            drop(backup_lock);
            if recovery_issues.is_empty() {
                return Err(err).with_context(|| {
                    format!(
                        "restore baseline for {} before applying rebase {id}",
                        file.path
                    )
                });
            }
            return Err(err).with_context(|| {
                format!(
                    "restore baseline for {} before applying rebase {id} failed; recovery issues: {}",
                    file.path,
                    recovery_issues.join("; ")
                )
            });
        }
        pre_restored.push(PreRestoredTarget {
            path: file.path.clone(),
            expected_after_restore_sha: file.original_sha256.clone(),
            prior_copy: baseline
                .prior_installed_copy
                .clone()
                .expect("installed_on_disk targets record pre-rebase snapshot"),
            prior_sha: baseline.initial_live_sha.clone(),
            prior_mode: baseline.prior_mode,
            is_retained,
        });
    }

    let mut new_meta = meta.clone();
    new_meta.files = retained_files.into_iter().map(|(file, _)| file).collect();
    new_meta.version = util::package_version(&new_meta.package).unwrap_or_else(|| "unknown".into());

    let write_and_apply = (|| -> Result<Vec<ApplyFileResult>> {
        fs::write(dir.join("diff"), &new_diff)?;
        fs::copy(work.join("solve.md"), dir.join("solve.md"))?;
        save_meta(&dir, &new_meta)?;
        apply_diff_results(id, &new_meta, true)
    })();
    let applied_results = match write_and_apply {
        Ok(results) => results,
        Err(err) => {
            let mut recovery_issues = Vec::new();
            rollback_pre_restored(&pre_restored, &mut recovery_issues);
            if let Err(e) = fs::write(dir.join("diff"), &old_diff) {
                recovery_issues.push(format!("restore diff: {e}"));
            }
            if let Err(e) = fs::write(dir.join("solve.md"), &old_solve) {
                recovery_issues.push(format!("restore solve.md: {e}"));
            }
            if let Err(e) = fs::write(dir.join("meta.toml"), &old_meta) {
                recovery_issues.push(format!("restore meta.toml: {e}"));
            }
            drop(backup_lock);
            if recovery_issues.is_empty() {
                return Err(err);
            }
            return Err(err).with_context(|| {
                format!(
                    "apply rebase {id} failed; recovery issues: {}",
                    recovery_issues.join("; ")
                )
            });
        }
    };

    let by_path: HashMap<&str, &ApplyFileResult> = applied_results
        .iter()
        .map(|res| (res.path.as_str(), res))
        .collect();
    let mut missing_result = None;
    let mut unchanged_result = None;
    let mut installed_digests: HashMap<String, String> =
        HashMap::with_capacity(new_meta.files.len());
    for file in new_meta.files.iter_mut() {
        if let Some(res) = by_path.get(file.path.as_str()) {
            if res.original_sha256 == res.patched_sha256 && unchanged_result.is_none() {
                unchanged_result = Some(file.path.clone());
            }
            file.original_sha256 = res.original_sha256.clone();
            file.patched_sha256 = res.patched_sha256.clone();
            installed_digests.insert(file.path.clone(), res.patched_sha256.clone());
        } else if missing_result.is_none() {
            missing_result = Some(file.path.clone());
        }
    }

    before_finalize();

    let mut committed = false;
    let finalize = (|| -> Result<()> {
        if let Some(missing) = missing_result {
            bail!("apply did not report result for {missing}");
        }
        if let Some(unchanged) = unchanged_result {
            bail!("apply reported unchanged target {unchanged} for retained rebase edit");
        }
        save_meta(&dir, &new_meta)?;
        store::commit(&format!("rebase {id}"))?;
        committed = true;
        let mut conn = db::open()?;
        let tx = conn.transaction()?;
        db::set_patch_status(&tx, id, db::PatchStatus::Active)?;
        db::add_patch_event(
            &tx,
            id,
            Some(&new_meta.version),
            db::PatchAction::Rebased,
            None,
        )?;
        tx.commit()?;
        Ok(())
    })();
    if let Err(err) = finalize {
        let mut recovery_issues = Vec::new();
        for file in &new_meta.files {
            let Some(expected_sha) = installed_digests.get(&file.path) else {
                recovery_issues.push(format!(
                    "recovery conflict for {}: apply did not report installed digest; preserving live bytes",
                    file.path
                ));
                continue;
            };
            if let Some(prior) = pre_restored
                .iter()
                .find(|entry| entry.is_retained && entry.path == file.path)
            {
                if let Err(issue) = restore_prior_snapshot_expecting(
                    Path::new(&file.path),
                    expected_sha,
                    &prior.prior_copy,
                    &prior.prior_sha,
                    prior.prior_mode,
                ) {
                    recovery_issues.push(issue);
                }
            } else if let Err(issue) = restore_single_file_expecting(&new_meta, file, expected_sha)
            {
                recovery_issues.push(issue);
            }
        }
        for entry in pre_restored.iter().rev().filter(|entry| !entry.is_retained) {
            if let Err(issue) = restore_prior_snapshot_expecting(
                Path::new(&entry.path),
                &entry.expected_after_restore_sha,
                &entry.prior_copy,
                &entry.prior_sha,
                entry.prior_mode,
            ) {
                recovery_issues.push(issue);
            }
        }
        if let Err(e) = fs::write(dir.join("diff"), &old_diff) {
            recovery_issues.push(format!("restore diff: {e}"));
        }
        if let Err(e) = fs::write(dir.join("solve.md"), &old_solve) {
            recovery_issues.push(format!("restore solve.md: {e}"));
        }
        if let Err(e) = fs::write(dir.join("meta.toml"), &old_meta) {
            recovery_issues.push(format!("restore meta.toml: {e}"));
        }
        if committed && let Err(e) = store::commit(&format!("revert failed rebase {id}")) {
            recovery_issues.push(format!("revert store commit: {e:#}"));
        }
        drop(backup_lock);
        if recovery_issues.is_empty() {
            return Err(err)
                .with_context(|| format!("finalize rebase {id} failed (prior state restored)"));
        }
        eprintln!(
            "mend: rebase finalization failed and recovery was incomplete: {}",
            recovery_issues.join("; ")
        );
        return Err(err).with_context(|| {
            format!(
                "finalize rebase {id} failed; recovery issues: {}",
                recovery_issues.join("; ")
            )
        });
    }
    drop(backup_lock);

    if let Some(cmd) = new_meta.verify_cmd.as_deref() {
        match run_verify_cmd(cmd) {
            Ok(true) => println!("Verify check (`{cmd}`): passed"),
            Ok(false) => println!("Verify check (`{cmd}`): failed"),
            Err(err) => println!("Verify check (`{cmd}`): error ({err:#})"),
        }
    }
    Ok(())
}

fn build_rebase_prompt(meta: &Meta) -> String {
    format!(
        "Re-derive this patch for current installed files. Exact target paths: {}. \
         Edit only under edited/, never installed files. Read original/ and solve.md, \
         make changes under edited/, and update solve.md (intent, reason, how to verify). \
         If upstream has already fixed the bug described in solve.md, leave edited/ unchanged \
         and note FIXED UPSTREAM in solve.md.",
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
            .join(", ")
    )
}

fn retire_patch(id: &str, meta: &Meta, work_solve_md: &Path) -> Result<()> {
    retire_patch_with_hasher(id, meta, work_solve_md, util::sha256_file)
}

fn retire_patch_with_hasher<H>(
    id: &str,
    meta: &Meta,
    work_solve_md: &Path,
    mut hash_file: H,
) -> Result<()>
where
    H: FnMut(&Path) -> Result<String>,
{
    let dir = store::patch_dir(id);
    let (was_active, installed_count) = {
        let conn = db::open()?;
        let row = db::get_patch(&conn, id)?.with_context(|| format!("unknown patch {id}"))?;
        if row.status == db::PatchStatus::Active {
            let rows = db::list_patches(&conn)?;
            let mut installed = 0usize;
            for file in &meta.files {
                let current = hash_file(Path::new(&file.path)).with_context(|| {
                    format!(
                        "cannot retire {id}: failed to inspect target {}; resolve target access and retry",
                        file.path
                    )
                })?;
                if current == file.patched_sha256
                    || is_covered_by_later(&rows, &row, &file.path, &current, |other_id| {
                        store::load_meta(other_id).ok()
                    })
                {
                    installed += 1;
                }
            }
            (true, installed)
        } else {
            (false, 0)
        }
    };

    if was_active && installed_count > 0 {
        ensure!(
            installed_count == meta.files.len(),
            "cannot safely retire {id}: some targets still contain installed patch edits while others were replaced upstream; inspect and resolve manually"
        );
        // Live targets still carry this active patch's edits: use normal disable
        // and restore semantics (including rolling back stacked dependents) first.
        set_enabled(id, false)?;
        if work_solve_md.is_file() {
            fs::copy(work_solve_md, dir.join("solve.md"))?;
        }
        store::commit(&format!("retire {id}"))?;
        return Ok(());
    }

    if work_solve_md.is_file() {
        fs::copy(work_solve_md, dir.join("solve.md"))?;
    }
    store::commit(&format!("retire {id}"))?;
    let mut conn = db::open()?;
    let tx = conn.transaction()?;
    db::set_patch_status(&tx, id, db::PatchStatus::Disabled)?;
    db::add_patch_event(
        &tx,
        id,
        Some(&meta.version),
        db::PatchAction::Disabled,
        Some("retired during rebase (fixed upstream / no changes)"),
    )?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::test_support::{ENV_LOCK, configure_test_home};

    #[test]
    fn rebase_prompt_includes_upstream_fix_guidance() {
        let meta = Meta {
            package: "demo".into(),
            version: "1.0".into(),
            kind: db::PatchKind::File,
            created: 1,
            order: 1,
            crash_id: None,
            files: vec![FileMeta {
                path: "/usr/lib/demo/app.js".into(),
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
            verify_cmd: None,
        };
        let prompt = build_rebase_prompt(&meta);
        assert!(prompt.contains("edited/usr/lib/demo/app.js"));
        assert!(prompt.contains("FIXED UPSTREAM"));
    }

    #[test]
    fn retire_patch_disables_and_preserves_non_empty_diff() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("upstream-fixed"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/upstream-fixed";
        let orig_diff = fs::read_to_string(store::patch_dir(id).join("diff")).unwrap();
        assert!(!orig_diff.trim().is_empty());

        let meta = store::load_meta(id).unwrap();
        let updated_solve = root.path().join("solve.md");
        fs::write(&updated_solve, "# Fixed\n\nFIXED UPSTREAM in 2.0.\n").unwrap();
        retire_patch(id, &meta, &updated_solve).unwrap();

        // Active patch whose edits were still live on disk must be restored before retiring.
        assert_eq!(fs::read_to_string(&target).unwrap(), "before\nkeep\n");

        let conn = db::open().unwrap();
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Disabled
        );
        // Existing diff is preserved (not overwritten with empty string).
        assert_eq!(
            fs::read_to_string(store::patch_dir(id).join("diff")).unwrap(),
            orig_diff
        );
        assert!(
            fs::read_to_string(store::patch_dir(id).join("solve.md"))
                .unwrap()
                .contains("FIXED UPSTREAM")
        );
    }

    #[test]
    fn retire_patch_preserves_upstream_update_when_active_target_was_replaced() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("upstream-replaced"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/upstream-replaced";
        assert_eq!(fs::read_to_string(&target).unwrap(), "after\nkeep\n");

        // Upstream replaced the target while patch status is still Active in DB.
        fs::write(&target, "fixed-upstream-v2\nkeep\n").unwrap();
        let meta = store::load_meta(id).unwrap();
        let updated_solve = root.path().join("solve.md");
        fs::write(&updated_solve, "# Fixed\n\nFIXED UPSTREAM in 2.0.\n").unwrap();
        retire_patch(id, &meta, &updated_solve).unwrap();

        // Must disable without overwriting upstream's new content with the old backup.
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "fixed-upstream-v2\nkeep\n"
        );
        let conn = db::open().unwrap();
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Disabled
        );
    }

    #[test]
    fn rebase_runs_verify_cmd_only_after_confirmation_and_apply() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        let observed = fixtures.path().join("verify-observed.txt");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        // verify_cmd copies the target's live content to `observed` so we can prove
        // both WHETHER it ran and WHAT content was on disk when it ran.
        let verify_cmd = format!("cp '{}' '{}'", target.display(), observed.display());
        capture_cmd(
            std::slice::from_ref(&target_s),
            Some("rebase-verify"),
            None,
            None,
            false,
            None,
            Some(&verify_cmd),
            &[],
            None,
        )
        .unwrap();
        let id = "local/rebase-verify";
        // Clear any output produced by verify_cmd during initial capture.
        let _ = fs::remove_file(&observed);

        // Simulate upstream rewrite that needs rebasing.
        fs::write(&target, "upstream-v2\nkeep\n").unwrap();
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/upstream-v2/rebased-v2/' {} +\n\
             printf '# Rebased\\n\\nRebased on v2.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();

        // Declining `[y/N]` must NOT run verify_cmd and must leave target unchanged.
        let mut decline = io::Cursor::new(b"n\n");
        rebase_cmd_with_reader(id, None, false, &mut decline).unwrap();
        assert!(
            !observed.exists(),
            "verify_cmd must not execute when user declines rebase"
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "upstream-v2\nkeep\n");

        // Confirming `[y/N]` applies the rebased patch FIRST, then runs verify_cmd.
        let mut confirm = io::Cursor::new(b"y\n");
        rebase_cmd_with_reader(id, None, false, &mut confirm).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "rebased-v2\nkeep\n");
        if unsafe { libc::geteuid() } == 0 {
            assert!(
                !observed.exists(),
                "verify_cmd must not execute when running as root"
            );
        } else {
            assert!(
                observed.is_file(),
                "verify_cmd should run after confirmed rebase apply"
            );
            assert_eq!(
                fs::read_to_string(&observed).unwrap(),
                "rebased-v2\nkeep\n",
                "verify_cmd must observe the newly rebased target on disk"
            );
        }
    }

    #[test]
    fn rebase_recovers_target_and_patch_files_when_commit_fails() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("commit-fail"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/commit-fail";
        let conn = db::open().unwrap();
        db::set_patch_status(&conn, id, db::PatchStatus::NeedsRebase).unwrap();

        let dir = store::patch_dir(id);
        let old_diff = fs::read_to_string(dir.join("diff")).unwrap();
        let old_solve = fs::read_to_string(dir.join("solve.md")).unwrap();
        let old_meta = fs::read_to_string(dir.join("meta.toml")).unwrap();

        fs::write(&target, "upstream-v2\nkeep\n").unwrap();
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/upstream-v2/rebased-v2/' {} +\n\
             printf '# Rebased\\n\\nRebased on v2.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();

        // Force `store::commit` to fail AFTER `apply_diff` has installed the rebased target.
        let lock_file = paths::patches_dir().join(".git/index.lock");
        fs::write(&lock_file, b"locked").unwrap();

        let mut confirm = io::Cursor::new(b"y\n");
        let err = rebase_cmd_with_reader(id, None, false, &mut confirm).unwrap_err();
        assert!(
            format!("{err:#}").contains("prior state restored"),
            "unexpected error: {err:#}"
        );

        // Target file and patch store files must all be restored; DB must remain NeedsRebase
        // with no Rebased event recorded.
        assert_eq!(fs::read_to_string(&target).unwrap(), "upstream-v2\nkeep\n");
        assert_eq!(fs::read_to_string(dir.join("diff")).unwrap(), old_diff);
        assert_eq!(fs::read_to_string(dir.join("solve.md")).unwrap(), old_solve);
        assert_eq!(fs::read_to_string(dir.join("meta.toml")).unwrap(), old_meta);
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::NeedsRebase
        );
        assert!(
            !db::patch_events(&conn, id)
                .unwrap()
                .iter()
                .any(|e| e.action == db::PatchAction::Rebased)
        );

        // Clearing the lock lets a retry succeed cleanly.
        fs::remove_file(&lock_file).unwrap();
        let mut retry = io::Cursor::new(b"y\n");
        rebase_cmd_with_reader(id, None, false, &mut retry).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "rebased-v2\nkeep\n");
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Active
        );
        assert!(
            db::patch_events(&conn, id)
                .unwrap()
                .iter()
                .any(|e| e.action == db::PatchAction::Rebased)
        );
    }

    struct HookedReader<F> {
        inner: io::Cursor<Vec<u8>>,
        on_read: Option<F>,
    }

    impl<F: FnOnce()> io::Read for HookedReader<F> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if let Some(hook) = self.on_read.take() {
                hook();
            }
            self.inner.read(buf)
        }
    }

    impl<F: FnOnce()> io::BufRead for HookedReader<F> {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if let Some(hook) = self.on_read.take() {
                hook();
            }
            self.inner.fill_buf()
        }

        fn consume(&mut self, amt: usize) {
            self.inner.consume(amt);
        }
    }

    #[test]
    fn rebase_records_installed_patched_sha256_and_restores_old_patch_on_apply_failure() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nline2\nline3\nline4\nline5\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("hash-sync"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/hash-sync";
        let dir = store::patch_dir(id);

        // Simulate upstream update; agent edits line 1.
        fs::write(&target, "upstream\nline2\nline3\nline4\nline5\n").unwrap();
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/upstream/rebased/' {} +\n\
             printf '# Rebased\\n\\nRebased.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();

        // 1. If the live target drifts outside the hunk before `apply_diff`, `patched_sha256`
        //    must reflect the actual installed bytes (not the stale `edited` snapshot).
        let target_clone = target.clone();
        let mut confirm = HookedReader {
            inner: io::Cursor::new(b"y\n".to_vec()),
            on_read: Some(move || {
                fs::write(
                    &target_clone,
                    "upstream\nline2\nline3\nline4\nline5\nextra-tail\n",
                )
                .unwrap();
            }),
        };
        rebase_cmd_with_reader(id, None, false, &mut confirm).unwrap();
        let installed = fs::read_to_string(&target).unwrap();
        assert_eq!(
            installed,
            "rebased\nline2\nline3\nline4\nline5\nextra-tail\n"
        );
        let meta = store::load_meta(id).unwrap();
        assert_eq!(
            meta.files[0].patched_sha256,
            util::sha256_file(&target).unwrap()
        );
        assert_eq!(
            meta.files[0].original_sha256,
            util::sha256_bytes(b"upstream\nline2\nline3\nline4\nline5\nextra-tail\n")
        );

        // 2. If `apply_diff` fails due to a conflict on disk, old patch files are preserved.
        let old_diff = fs::read_to_string(dir.join("diff")).unwrap();
        let old_solve = fs::read_to_string(dir.join("solve.md")).unwrap();
        let old_meta = fs::read_to_string(dir.join("meta.toml")).unwrap();

        fs::write(&target, "upstream\nline2\nline3\nline4\nline5\n").unwrap();
        let target_conflict = target.clone();
        let mut conflict_confirm = HookedReader {
            inner: io::Cursor::new(b"y\n".to_vec()),
            on_read: Some(move || {
                fs::write(&target_conflict, "completely-different-content\n").unwrap();
            }),
        };
        assert!(rebase_cmd_with_reader(id, None, false, &mut conflict_confirm).is_err());
        assert_eq!(fs::read_to_string(dir.join("diff")).unwrap(), old_diff);
        assert_eq!(fs::read_to_string(dir.join("solve.md")).unwrap(), old_solve);
        assert_eq!(fs::read_to_string(dir.join("meta.toml")).unwrap(), old_meta);
    }

    #[test]
    fn rebase_asar_target_records_packed_archive_sha256() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();

        // Build a minimal valid ASAR archive.
        let build_asar = |path: &Path, main_js: &[u8]| {
            let hdr = serde_json::json!({
                "files": {
                    "main.js": { "size": main_js.len(), "offset": "0" }
                }
            });
            let json = serde_json::to_vec(&hdr).unwrap();
            let padded = (json.len() + 3) & !3;
            let payload = 4 + padded;
            let mut raw = Vec::new();
            for n in [
                4u32,
                (4 + payload) as u32,
                payload as u32,
                json.len() as u32,
            ] {
                raw.extend(n.to_le_bytes());
            }
            raw.extend(&json);
            raw.resize(16 + padded, 0);
            raw.extend_from_slice(main_js);
            fs::write(path, raw).unwrap();
        };

        let target = fixtures.path().join("app.asar");
        build_asar(&target, b"before\nkeep\n");
        let target_s = target.to_string_lossy().into_owned();
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name main.js -exec sed -i 's/before/after/' {} +\n\
             printf '# ASAR patch\\n\\nPatched main.js.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();

        capture(
            std::slice::from_ref(&target_s),
            Some("asar-rebase"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/asar-rebase";

        // Upstream updates app.asar, requiring a rebase.
        build_asar(&target, b"upstream-v2\nkeep\n");
        let upstream_sha = util::sha256_file(&target).unwrap();
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name main.js -exec sed -i 's/upstream-v2/rebased-v2/' {} +\n\
             printf '# ASAR rebased\\n\\nRebased on v2.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();

        let mut confirm = io::Cursor::new(b"y\n");
        rebase_cmd_with_reader(id, None, false, &mut confirm).unwrap();

        let meta = store::load_meta(id).unwrap();
        assert_eq!(meta.files[0].original_sha256, upstream_sha);
        assert_eq!(
            meta.files[0].patched_sha256,
            util::sha256_file(&target).unwrap()
        );
        let verify_dir = fixtures.path().join("verify-extract");
        asar::extract(&target, &verify_dir).unwrap();
        assert_eq!(
            fs::read_to_string(verify_dir.join("main.js")).unwrap(),
            "rebased-v2\nkeep\n"
        );
    }

    #[test]
    fn rebase_records_apply_digest_not_later_live_read_and_recovers_actual_apply_input() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nline2\nline3\nline4\nline5\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("rebase-digests"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/rebase-digests";

        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/upstream/rebased/' {} +\n\
             printf '# Rebased\\n\\nRebased.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();

        // 1. Concurrent modification AFTER apply and BEFORE finalization must NOT be adopted as
        //    `patched_sha256`; metadata must record the digest produced by apply.
        fs::write(&target, "upstream\nline2\nline3\nline4\nline5\n").unwrap();
        let target_post = target.clone();
        let mut confirm = io::Cursor::new(b"y\n");
        rebase_cmd_with_hooks(
            id,
            None,
            false,
            &mut confirm,
            || {},
            move || {
                fs::write(&target_post, "later-concurrent-write\n").unwrap();
            },
        )
        .unwrap();
        let meta = store::load_meta(id).unwrap();
        assert_eq!(
            meta.files[0].patched_sha256,
            util::sha256_bytes(b"rebased\nline2\nline3\nline4\nline5\n")
        );
        assert_ne!(
            meta.files[0].patched_sha256,
            util::sha256_bytes(b"later-concurrent-write\n")
        );
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "later-concurrent-write\n"
        );

        // 2. If the target gains a non-conflicting edit right before apply, and finalization then
        //    fails (`index.lock`), rollback must restore the exact snapshot used by apply (with
        //    the non-conflicting edit preserved), NOT an earlier pre-apply snapshot.
        fs::write(&target, "upstream\nline2\nline3\nline4\nline5\n").unwrap();
        let lock_file = paths::patches_dir().join(".git/index.lock");
        fs::write(&lock_file, b"locked").unwrap();
        let target_pre = target.clone();
        let mut confirm2 = io::Cursor::new(b"y\n");
        let err = rebase_cmd_with_hooks(
            id,
            None,
            false,
            &mut confirm2,
            move || {
                fs::write(
                    &target_pre,
                    "upstream\nline2\nline3\nline4\nline5\nretained-edit\n",
                )
                .unwrap();
            },
            || {},
        )
        .unwrap_err();
        fs::remove_file(&lock_file).unwrap();
        assert!(
            format!("{err:#}").contains("prior state restored"),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "upstream\nline2\nline3\nline4\nline5\nretained-edit\n"
        );
    }

    #[test]
    fn rebase_resolves_multi_file_target_dispositions_before_replacing_manifest() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();

        let file_a = fixtures.path().join("a.js");
        let file_b = fixtures.path().join("b.js");
        fs::write(&file_a, "before\nkeep\n").unwrap();
        fs::write(&file_b, "before\nkeep\n").unwrap();
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name '*.js' -exec sed -i 's/before/after/' {} +\n\
             printf '# Multi\\n\\nPatched a and b.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        let targets = vec![
            file_a.to_string_lossy().into_owned(),
            file_b.to_string_lossy().into_owned(),
        ];
        capture(&targets, Some("multi-disp"), None, None, false, None).unwrap();
        let id = "local/multi-disp";
        assert_eq!(fs::read_to_string(&file_a).unwrap(), "after\nkeep\n");
        assert_eq!(fs::read_to_string(&file_b).unwrap(), "after\nkeep\n");

        // 1. Upstream updates ONLY `file_a`; `file_b` still carries old installed edits.
        //    Agent edits `edited/.../a.js` and leaves `edited/.../b.js` as-is -> BOTH retained
        //    with non-empty diffs and their true unpatched baselines!
        fs::write(&file_a, "upstream-a\nkeep\n").unwrap();
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name a.js -exec sed -i 's/upstream-a/rebased-a/' {} +\n\
             printf '# Rebased\\n\\nRetained a and b.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        let mut confirm = io::Cursor::new(b"y\n");
        rebase_cmd_with_reader(id, None, false, &mut confirm).unwrap();
        let meta = store::load_meta(id).unwrap();
        assert_eq!(meta.files.len(), 2);
        let meta_a = meta.files.iter().find(|f| f.path == targets[0]).unwrap();
        let meta_b = meta.files.iter().find(|f| f.path == targets[1]).unwrap();
        assert_eq!(
            meta_a.original_sha256,
            util::sha256_bytes(b"upstream-a\nkeep\n")
        );
        assert_eq!(
            meta_a.patched_sha256,
            util::sha256_bytes(b"rebased-a\nkeep\n")
        );
        assert_eq!(
            meta_b.original_sha256,
            util::sha256_bytes(b"before\nkeep\n")
        );
        assert_eq!(meta_b.patched_sha256, util::sha256_bytes(b"after\nkeep\n"));
        let stored_diff = fs::read_to_string(store::patch_dir(id).join("diff")).unwrap();
        assert!(stored_diff.contains("a.js") && stored_diff.contains("b.js"));

        // 2. Agent retires `file_b` by reverting `edited/.../b.js` to `original/.../b.js`:
        //    - When finalization fails (`index.lock`), both `file_a` and `file_b` recover cleanly.
        //    - When finalization succeeds, `file_b` is safely restored to unpatched baseline and
        //      dropped from `meta.toml`.
        fs::write(&file_a, "upstream-a2\nkeep\n").unwrap();
        let rel_b = file_b
            .strip_prefix("/")
            .unwrap()
            .to_string_lossy()
            .into_owned();
        fs::write(
            agent_temp.path().join("agent.sh"),
            format!(
                "#!/bin/sh\nfind \"$1/edited\" -type f -name a.js -exec sed -i 's/upstream-a2/rebased-a2/' {{}} +\n\
                 cp \"$1/original/{rel_b}\" \"$1/edited/{rel_b}\"\n\
                 printf '# Rebased\\n\\nRetired b.\\n' > \"$1/solve.md\"\n"
            ),
        )
        .unwrap();
        let lock_file = paths::patches_dir().join(".git/index.lock");
        fs::write(&lock_file, b"locked").unwrap();
        let mut confirm_fail = io::Cursor::new(b"y\n");
        let err = rebase_cmd_with_reader(id, None, false, &mut confirm_fail).unwrap_err();
        fs::remove_file(&lock_file).unwrap();
        assert!(
            format!("{err:#}").contains("prior state restored"),
            "{err:#}"
        );
        assert_eq!(fs::read_to_string(&file_a).unwrap(), "upstream-a2\nkeep\n");
        assert_eq!(fs::read_to_string(&file_b).unwrap(), "after\nkeep\n");
        assert_eq!(store::load_meta(id).unwrap().files.len(), 2);

        let mut confirm_ok = io::Cursor::new(b"y\n");
        rebase_cmd_with_reader(id, None, false, &mut confirm_ok).unwrap();
        assert_eq!(fs::read_to_string(&file_a).unwrap(), "rebased-a2\nkeep\n");
        assert_eq!(fs::read_to_string(&file_b).unwrap(), "before\nkeep\n");
        let meta_after = store::load_meta(id).unwrap();
        assert_eq!(meta_after.files.len(), 1);
        assert_eq!(meta_after.files[0].path, targets[0]);

        // 3. Multi-file patch where `file_d` was already replaced upstream and left untouched:
        //    `file_d` is retired without overwriting upstream bytes or saving equal hashes.
        let file_c = fixtures.path().join("c.js");
        let file_d = fixtures.path().join("d.js");
        fs::write(&file_c, "before\nkeep\n").unwrap();
        fs::write(&file_d, "before\nkeep\n").unwrap();
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name '*.js' -exec sed -i 's/before/after/' {} +\n\
             printf '# Multi2\\n\\nPatched c and d.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        let targets2 = vec![
            file_c.to_string_lossy().into_owned(),
            file_d.to_string_lossy().into_owned(),
        ];
        capture(&targets2, Some("multi-upstream"), None, None, false, None).unwrap();
        let id2 = "local/multi-upstream";

        fs::write(&file_c, "upstream-c\nkeep\n").unwrap();
        fs::write(&file_d, "fixed-upstream-d\nkeep\n").unwrap();
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name c.js -exec sed -i 's/upstream-c/rebased-c/' {} +\n\
             printf '# Rebased\\n\\nOnly c needed.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        let mut confirm2 = io::Cursor::new(b"y\n");
        rebase_cmd_with_reader(id2, None, false, &mut confirm2).unwrap();
        let meta2 = store::load_meta(id2).unwrap();
        assert_eq!(meta2.files.len(), 1);
        assert_eq!(meta2.files[0].path, targets2[0]);
        assert_eq!(fs::read_to_string(&file_c).unwrap(), "rebased-c\nkeep\n");
        assert_eq!(
            fs::read_to_string(&file_d).unwrap(),
            "fixed-upstream-d\nkeep\n"
        );

        // 4. Still-patched target with missing unpatched baseline backup must stop before apply.
        let file_e = fixtures.path().join("e.js");
        let file_f = fixtures.path().join("f.js");
        fs::write(&file_e, "before\nkeep\n").unwrap();
        fs::write(&file_f, "before-f\nkeep\n").unwrap();
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name '*.js' -exec sed -i 's/before/after/' {} +\n\
             printf '# Multi3\\n\\nPatched e and f.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        let targets3 = vec![
            file_e.to_string_lossy().into_owned(),
            file_f.to_string_lossy().into_owned(),
        ];
        capture(&targets3, Some("multi-nobase"), None, None, false, None).unwrap();
        let id3 = "local/multi-nobase";
        let meta3 = store::load_meta(id3).unwrap();
        let orig_f_sha = meta3
            .files
            .iter()
            .find(|f| f.path == targets3[1])
            .unwrap()
            .original_sha256
            .clone();
        fs::remove_file(paths::backups_dir().join(&orig_f_sha)).unwrap();
        fs::write(&file_e, "upstream-e\nkeep\n").unwrap();
        let old_meta3 = fs::read_to_string(store::patch_dir(id3).join("meta.toml")).unwrap();
        let mut confirm3 = io::Cursor::new(b"y\n");
        let err = rebase_cmd_with_reader(id3, None, false, &mut confirm3).unwrap_err();
        assert!(
            format!("{err:#}").contains(&targets3[1]),
            "expected missing baseline error naming affected target, got: {err:#}"
        );
        assert_eq!(fs::read_to_string(&file_e).unwrap(), "upstream-e\nkeep\n");
        assert_eq!(fs::read_to_string(&file_f).unwrap(), "after-f\nkeep\n");
        assert_eq!(
            fs::read_to_string(store::patch_dir(id3).join("meta.toml")).unwrap(),
            old_meta3
        );
    }

    #[test]
    fn rebase_finalize_failure_preserves_post_apply_edits_and_reports_recovery_conflict() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nline2\nline3\nline4\nline5\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("recovery-conflict"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/recovery-conflict";
        let dir = store::patch_dir(id);
        let old_diff = fs::read_to_string(dir.join("diff")).unwrap();
        let old_solve = fs::read_to_string(dir.join("solve.md")).unwrap();
        let old_meta = fs::read_to_string(dir.join("meta.toml")).unwrap();

        fs::write(&target, "upstream\nline2\nline3\nline4\nline5\n").unwrap();
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name demo.js -exec sed -i 's/upstream/rebased/' {} +\n\
             printf '# Rebased\\n\\nRebased.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();

        let lock_file = paths::patches_dir().join(".git/index.lock");
        fs::write(&lock_file, b"locked").unwrap();

        // Concurrent edit AFTER Apply and BEFORE finalize failure: compensation MUST preserve
        // live bytes and report a recovery conflict.
        let target_post = target.clone();
        let mut confirm = io::Cursor::new(b"y\n");
        let err = rebase_cmd_with_hooks(
            id,
            None,
            false,
            &mut confirm,
            || {},
            move || {
                fs::write(&target_post, "concurrent-post-apply-edit\n").unwrap();
            },
        )
        .unwrap_err();
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("recovery conflict") && rendered.contains(&target_s),
            "expected recovery conflict mentioning target, got: {rendered}"
        );
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "concurrent-post-apply-edit\n",
            "compensation must preserve concurrent post-apply bytes"
        );
        assert_eq!(fs::read_to_string(dir.join("diff")).unwrap(), old_diff);
        assert_eq!(fs::read_to_string(dir.join("solve.md")).unwrap(), old_solve);
        assert_eq!(fs::read_to_string(dir.join("meta.toml")).unwrap(), old_meta);

        // Compatible edit BEFORE Apply still recovers cleanly on finalize failure.
        fs::write(&target, "upstream\nline2\nline3\nline4\nline5\n").unwrap();
        let target_pre = target.clone();
        let mut confirm2 = io::Cursor::new(b"y\n");
        let err2 = rebase_cmd_with_hooks(
            id,
            None,
            false,
            &mut confirm2,
            move || {
                fs::write(
                    &target_pre,
                    "upstream\nline2\nline3\nline4\nline5\ncompatible-pre-edit\n",
                )
                .unwrap();
            },
            || {},
        )
        .unwrap_err();
        fs::remove_file(&lock_file).unwrap();
        assert!(
            format!("{err2:#}").contains("prior state restored"),
            "unexpected error: {err2:#}"
        );
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "upstream\nline2\nline3\nline4\nline5\ncompatible-pre-edit\n"
        );
    }

    #[test]
    fn retire_patch_stops_on_unreadable_target_and_preserves_confirmed_replacement() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("unreadable-retire"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/unreadable-retire";
        let meta = store::load_meta(id).unwrap();
        let orig_solve = fs::read_to_string(store::patch_dir(id).join("solve.md")).unwrap();
        let updated_solve = root.path().join("solve.md");
        fs::write(&updated_solve, "# Fixed\n\nFIXED UPSTREAM.\n").unwrap();
        let conn = db::open().unwrap();

        // 1. Injected PermissionDenied read error (EUID-0 safe) stops retirement and reports path.
        let err = retire_patch_with_hasher(id, &meta, &updated_solve, |p| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "permission denied",
            ))
            .with_context(|| format!("open {}", p.display()))
        })
        .unwrap_err();
        assert!(
            format!("{err:#}").contains(&target_s),
            "error must report affected path, got: {err:#}"
        );
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Active
        );
        assert_eq!(
            fs::read_to_string(store::patch_dir(id).join("solve.md")).unwrap(),
            orig_solve
        );

        // 2. Real unreadable target on disk (replaced with directory; fails even under EUID 0)
        //    also stops retirement and reports path.
        fs::remove_file(&target).unwrap();
        fs::create_dir(&target).unwrap();
        let err = retire_patch(id, &meta, &updated_solve).unwrap_err();
        assert!(
            format!("{err:#}").contains(&target_s),
            "error must report affected path, got: {err:#}"
        );
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Active
        );
        assert_eq!(
            fs::read_to_string(store::patch_dir(id).join("solve.md")).unwrap(),
            orig_solve
        );

        // 3. Confirmed upstream replacement preserves the no-write retirement path.
        fs::remove_dir(&target).unwrap();
        fs::write(&target, "fixed-upstream-v2\nkeep\n").unwrap();
        retire_patch(id, &meta, &updated_solve).unwrap();
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "fixed-upstream-v2\nkeep\n"
        );
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Disabled
        );
        assert!(
            fs::read_to_string(store::patch_dir(id).join("solve.md"))
                .unwrap()
                .contains("FIXED UPSTREAM")
        );
    }
}
