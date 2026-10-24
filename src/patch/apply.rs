use super::*;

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

pub(super) fn list() -> Result<()> {
    let conn = db::open()?;
    let rows = db::list_patches(&conn)?;
    if rows.is_empty() {
        println!("No patches.");
        return Ok(());
    }
    println!("ID\tKIND\tSTATUS\tTARGET\tINSTALLED\tLAST RESULT\tLAST APPLY");
    for row in rows {
        let meta = store::load_meta(&row.id)
            .map(|m| m.version)
            .unwrap_or_else(|_| "?".into());
        let installed = util::package_version(&row.package).unwrap_or_else(|| "unknown".into());
        let last = db::patch_events(&conn, &row.id)?
            .into_iter()
            .rev()
            .find(|event| {
                matches!(
                    event.action,
                    db::PatchAction::Applied
                        | db::PatchAction::AlreadyApplied
                        | db::PatchAction::NeedsRebase
                        | db::PatchAction::SkippedDisabled
                        | db::PatchAction::TargetMissing
                        | db::PatchAction::UpdateRemoved
                        | db::PatchAction::UpdateConflict
                        | db::PatchAction::Failed
                )
            });
        let (result, time) = last
            .map(|event| (event.action.to_string(), util::format_unix(event.time)))
            .unwrap_or_else(|| ("-".into(), "-".into()));
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            row.id, row.kind, row.status, meta, installed, result, time
        );
    }
    Ok(())
}

pub(super) fn verify(id: Option<&str>) -> Result<()> {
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
    if selected.is_empty() {
        println!("No active patches.");
        return Ok(());
    }
    println!("ID\tSTATE\tTARGETS");
    for row in selected {
        if row.status != db::PatchStatus::Active {
            println!("{}\tskipped-{}\t-", row.id, row.status);
            continue;
        }
        let meta = store::load_meta(&row.id)?;
        if meta.kind == db::PatchKind::Override {
            println!(
                "{}\toverride\t{}",
                row.id,
                meta.desktop_id.as_deref().unwrap_or("?")
            );
            continue;
        }
        let states = meta
            .files
            .iter()
            .map(|file| -> Result<TargetState> {
                let hash = util::sha256_file(Path::new(&file.path)).ok();
                let covered_by_later = if let Some(current) = hash.as_deref() {
                    covered_by_later(&all_rows, &row, &file.path, current)?
                } else {
                    false
                };
                if covered_by_later {
                    Ok(TargetState::Patched)
                } else {
                    Ok(target_state(
                        &file.patched_sha256,
                        &file.original_sha256,
                        hash.as_deref(),
                    ))
                }
            })
            .collect::<Result<Vec<_>>>()?;
        let state = if states.iter().all(|value| *value == TargetState::Patched) {
            TargetState::Patched
        } else if states.iter().all(|value| *value == TargetState::Original) {
            TargetState::Original
        } else {
            TargetState::Drift
        };
        println!("{}\t{}\t{}", row.id, state.label(), meta.files.len());
    }
    Ok(())
}

fn covered_by_later(
    rows: &[db::PatchRow],
    row: &db::PatchRow,
    target: &str,
    current_hash: &str,
) -> Result<bool> {
    for later in rows {
        if later.id == row.id
            || later.status != db::PatchStatus::Active
            || !super::reapply::is_ordered_after(later, row)
        {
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

pub(super) fn rollback(id: &str) -> Result<()> {
    validate_id(id)?;
    let meta = store::load_meta(id)?;
    rollback_dependents(id, &meta)?;
    rollback_one(id, &meta)?;
    println!("Rolled back {id}");
    Ok(())
}

/// Rolls back active later patches on the same files, newest first, so that
/// restoring this patch's originals does not silently drop their edits.
fn rollback_dependents(id: &str, meta: &Meta) -> Result<()> {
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
        rollback(&dependent_id)?;
    }
    Ok(())
}

fn rollback_one(id: &str, meta: &Meta) -> Result<()> {
    if meta.kind == db::PatchKind::Override {
        remove_override(meta)?;
    } else {
        restore_originals(meta)?;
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
    Ok(())
}

pub(super) fn set_enabled(id: &str, enabled: bool) -> Result<()> {
    validate_id(id)?;
    let meta = store::load_meta(id)?;
    let mut detail = None;
    if enabled {
        if meta.kind == db::PatchKind::Override {
            write_override(&meta)?;
        } else if targets_already_patched(id, &meta)? {
            detail = Some("target already patched");
        } else {
            apply_diff(id, &meta)?;
        }
    } else {
        rollback_dependents(id, &meta)?;
        if meta.kind == db::PatchKind::Override {
            remove_override(&meta)?;
        } else {
            restore_originals(&meta)?;
        }
    }
    let conn = db::open()?;
    db::set_patch_status(
        &conn,
        id,
        if enabled {
            db::PatchStatus::Active
        } else {
            db::PatchStatus::Disabled
        },
    )?;
    db::add_patch_event(
        &conn,
        id,
        Some(&meta.version),
        if enabled {
            db::PatchAction::Enabled
        } else {
            db::PatchAction::Disabled
        },
        detail,
    )?;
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
        if current != file.patched_sha256 && !covered_by_later(&rows, &row, &file.path, &current)? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn restore_originals(meta: &Meta) -> Result<()> {
    for file in &meta.files {
        let target = Path::new(&file.path);
        if is_package_owned(target) && !can_write_file(target) && unsafe { libc::geteuid() } != 0 {
            let executable = std::env::current_exe()?;
            let status = Command::new("pkexec")
                .arg(executable)
                .args(["privileged-apply", "--restore"])
                .arg(format!("{}={}", target.display(), file.original_sha256))
                .arg("--backup")
                .arg(paths::backups_dir().join(&file.original_sha256))
                .status()?;
            ensure!(status.success(), "could not restore {}", target.display());
            continue;
        }
        let backup = paths::backups_dir().join(&file.original_sha256);
        let data =
            fs::read(&backup).with_context(|| format!("missing backup {}", backup.display()))?;
        ensure!(
            util::sha256_bytes(&data) == file.original_sha256,
            "backup hash mismatch for {}",
            file.path
        );
        atomic_write(Path::new(&file.path), &data, file.mode)?;
    }
    Ok(())
}

pub(super) fn apply_diff(id: &str, meta: &Meta) -> Result<()> {
    let targets = meta
        .files
        .iter()
        .map(|file| Path::new(&file.path))
        .collect::<Vec<_>>();
    let privileged = targets
        .iter()
        .filter(|target| is_package_owned(target) && !can_write_file(target))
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
        let executable = std::env::current_exe().context("locate mend executable")?;
        let diff = store::patch_dir(id).join("diff");
        if unsafe { libc::geteuid() } == 0 {
            let targets = meta
                .files
                .iter()
                .map(|file| file.path.clone())
                .collect::<Vec<_>>();
            let archive = meta.files.first().and_then(|file| file.archive.as_deref());
            privileged_apply_bytes(&fs::read(diff)?, &targets, archive, true)?;
            return Ok(());
        }
        let mut command = Command::new("pkexec");
        command
            .arg(executable)
            .args(["privileged-apply", "--diff"])
            .arg(diff);
        for target in &targets {
            command.arg("--target").arg(target);
        }
        if meta
            .files
            .iter()
            .all(|file| file.archive.as_deref() == Some("asar"))
        {
            command.args(["--archive", "asar"]);
        }
        let status = command.status().context("run pkexec privileged apply")?;
        ensure!(status.success(), "privileged patch application failed");
        return Ok(());
    }
    let stage = fresh_work_dir()?;
    for file in &meta.files {
        let target = Path::new(&file.path);
        let mirror = stage.join(target.strip_prefix("/")?);
        if file.archive.as_deref() == Some("asar") {
            asar::extract(target, &mirror)?;
        } else {
            fs::create_dir_all(mirror.parent().unwrap())?;
            fs::copy(target, mirror)?;
        }
    }
    let diff = store::patch_dir(id).join("diff");
    let status = Command::new("git")
        .args(["apply", "--unidiff-zero", "-p1"])
        .arg(&diff)
        .current_dir(&stage)
        .status()
        .context("apply patch diff")?;
    ensure!(status.success(), "patch does not apply cleanly");
    for file in &meta.files {
        let target = Path::new(&file.path);
        let mirror = stage.join(target.strip_prefix("/")?);
        if file.archive.as_deref() == Some("asar") {
            let packed = stage.join("packed.asar");
            asar::pack(&mirror, &packed, target)?;
            write_target(target, &fs::read(packed)?, file.mode)?;
        } else {
            write_target(target, &fs::read(mirror)?, file.mode)?;
        }
    }
    Ok(())
}

pub(super) fn install_staged(id: &str, meta: &Meta, stage: &Path) -> Result<()> {
    let targets = meta
        .files
        .iter()
        .map(|file| Path::new(&file.path))
        .collect::<Vec<_>>();
    if targets
        .iter()
        .any(|target| is_package_owned(target) && !can_write_file(target))
    {
        ensure!(
            meta.files.iter().all(|file| file.archive.is_some())
                || meta.files.iter().all(|file| file.archive.is_none()),
            "privileged patch mixes ASAR and regular file targets"
        );
        ensure!(
            targets
                .iter()
                .all(|target| is_package_owned(target) && !can_write_file(target)),
            "patch mixes privileged and user-writable targets; split the patch before applying"
        );
        apply_diff(id, meta)?;
        return Ok(());
    }
    for file in &meta.files {
        let target = Path::new(&file.path);
        let mirror = stage.join(target.strip_prefix("/")?);
        if file.archive.as_deref() == Some("asar") {
            let packed = stage.join("staged.asar");
            asar::pack(&mirror, &packed, target)?;
            write_target(target, &fs::read(packed)?, file.mode)?;
        } else {
            write_target(target, &fs::read(mirror)?, file.mode)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
