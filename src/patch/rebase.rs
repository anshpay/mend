use super::capture::{copy_tree, make_diff, tree_diff};
use super::fs_util::ensure_backup;
use super::*;

pub(crate) fn rebase(id: &str) -> Result<()> {
    validate_id(id)?;
    let mut meta = store::load_meta(id)?;
    let work = fresh_work_dir()?;
    let originals_dir = work.join("original");
    let edited_dir = work.join("edited");
    fs::create_dir_all(&originals_dir)?;
    fs::create_dir_all(&edited_dir)?;
    let solve_md = store::patch_dir(id).join("solve.md");
    fs::copy(&solve_md, work.join("solve.md"))?;
    let prompt = format!(
        "Re-derive this patch for current installed files. Exact target paths: {}. Edit only under edited/, never installed files. Read original/ and solve.md, make changes under edited/, and update solve.md (intent, reason, how to verify).",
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
    );
    for file in &meta.files {
        let target = Path::new(&file.path);
        let rel = target.strip_prefix("/")?;
        let original = originals_dir.join(rel);
        let edited = edited_dir.join(rel);
        if file.archive.as_deref() == Some("asar") {
            asar::extract(target, &original)?;
            copy_tree(&original, &edited)?;
        } else {
            fs::create_dir_all(original.parent().unwrap())?;
            fs::create_dir_all(edited.parent().unwrap())?;
            fs::copy(target, &original)?;
            fs::copy(target, &edited)?;
        }
    }
    crate::agent::launch(None, &prompt, &work, true)?;
    let mut new_diff = String::new();
    for file in meta.files.iter_mut() {
        let target = Path::new(&file.path);
        let rel = target.strip_prefix("/")?;
        let original = originals_dir.join(rel);
        let edited = edited_dir.join(rel);
        let new_original_hash = util::sha256_file(target)?;
        ensure_backup(&fs::read(target)?, &new_original_hash)?;
        if file.archive.as_deref() == Some("asar") {
            let mut changes = Vec::new();
            tree_diff(&original, &edited, target, &mut changes)?;
            new_diff.push_str(&changes.join(""));
            let packed = work.join("rebased.asar");
            asar::pack(&edited, &packed, target)?;
            file.patched_sha256 = util::sha256_file(&packed)?;
        } else {
            new_diff.push_str(&make_diff(&original, &edited, &file.path)?);
            file.patched_sha256 = util::sha256_file(&edited)?;
        }
        file.original_sha256 = new_original_hash;
    }
    println!("Proposed diff:\n{new_diff}");
    println!("Apply this rebase? [y/N]");
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if !answer.trim().eq_ignore_ascii_case("y") {
        println!("Rebase cancelled");
        return Ok(());
    }
    let dir = store::patch_dir(id);
    fs::write(dir.join("diff"), new_diff)?;
    fs::copy(work.join("solve.md"), dir.join("solve.md"))?;
    meta.version = util::package_version(&meta.package).unwrap_or_else(|| "unknown".into());
    save_meta(&dir, &meta)?;
    store::commit(&format!("rebase {id}"))?;
    apply_diff(id, &meta)?;
    let conn = db::open()?;
    db::set_patch_status(&conn, id, db::PatchStatus::Active)?;
    db::add_patch_event(
        &conn,
        id,
        Some(&meta.version),
        db::PatchAction::Rebased,
        None,
    )?;
    Ok(())
}
