use super::fs_util::creation_order;
use super::fs_util::ensure_backup;
use super::*;
use std::os::unix::fs::PermissionsExt;

pub(super) fn capture(
    targets: &[String],
    name: Option<&str>,
    agent: Option<&str>,
    crash_id: Option<i64>,
    manual: bool,
    order: Option<i64>,
) -> Result<()> {
    let (package, version, target_paths) = resolve_targets(targets)?;
    ensure!(!target_paths.is_empty(), "no eligible regular files found");
    let named_id = name.map(|name| format!("{package}/{}", slug(name)));
    if let Some(id) = named_id.as_deref() {
        ensure!(!store::patch_dir(id).exists(), "patch already exists: {id}");
    }
    let work = fresh_work_dir()?;
    let source_dir = work.join("original");
    let edited_dir = work.join("edited");
    fs::create_dir_all(&source_dir)?;
    fs::create_dir_all(&edited_dir)?;
    let mut originals = Vec::new();
    let mut archive_targets = std::collections::HashSet::new();
    for target in &target_paths {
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
        let rel = target.strip_prefix("/").unwrap_or(target);
        let original = source_dir.join(rel);
        let edited = edited_dir.join(rel);
        if target.extension().is_some_and(|e| e == "asar") {
            asar::extract(target, &original)
                .with_context(|| format!("extract {}", target.display()))?;
            fs::create_dir_all(&edited)?;
            copy_tree(&original, &edited)?;
            archive_targets.insert(target.clone());
        } else {
            fs::create_dir_all(original.parent().unwrap())?;
            fs::create_dir_all(edited.parent().unwrap())?;
            fs::copy(target, &original)
                .with_context(|| format!("snapshot {}", target.display()))?;
            fs::copy(&original, &edited)?;
        }
        originals.push((
            target.clone(),
            original,
            edited,
            metadata.permissions().mode(),
        ));
    }
    let prompt = format!(
        "Edit only under {}/edited, never installed files. The exact edited paths are: {}. Write or update solve.md in {} with intent, reason, and how to verify.",
        work.display(),
        target_paths
            .iter()
            .map(|p| format!("edited/{}", p.strip_prefix("/").unwrap_or(p).display()))
            .collect::<Vec<_>>()
            .join(", "),
        work.display()
    );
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
    let solve_md = work.join("solve.md");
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
    ensure!(
        !store::patch_dir(&id).exists(),
        "patch already exists: {id}"
    );
    let mut file_meta = Vec::new();
    let mut diff = String::new();
    for (target, original, edited, mode) in &originals {
        if archive_targets.contains(target) {
            let before = util::sha256_file(target)?;
            let staged_asar = work.join("patched.asar");
            asar::pack(edited, &staged_asar, target)?;
            let after = util::sha256_file(&staged_asar)?;
            let mut changes = Vec::new();
            tree_diff(original, edited, target, &mut changes)?;
            if changes.is_empty() {
                continue;
            }
            ensure_backup(&fs::read(target)?, &before)?;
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
        ensure_backup(&fs::read(original)?, &before)?;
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
    ensure!(!patch_dir.exists(), "patch already exists: {id}");
    fs::create_dir_all(&patch_dir)?;
    fs::copy(&solve_md, patch_dir.join("solve.md"))?;
    fs::write(patch_dir.join("diff"), diff)?;
    let created = util::now_unix();
    let meta = Meta {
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
    };
    save_meta(&patch_dir, &meta)?;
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
    apply_diff(&id, &meta)?;
    db::add_patch_event(&conn, &id, Some(&version), db::PatchAction::Applied, None)?;
    println!("Captured and applied {id}");
    Ok(())
}

pub(super) fn resolve_targets(targets: &[String]) -> Result<(String, String, Vec<PathBuf>)> {
    if targets.len() == 1 && Path::new(&targets[0]).exists() {
        let target = fs::canonicalize(&targets[0])?;
        let (package, version) =
            util::owning_package(&target).unwrap_or_else(|| ("local".into(), "unknown".into()));
        return Ok((package, version, vec![target]));
    }
    if targets.len() == 1 && !Path::new(&targets[0]).exists() {
        let pkg = &targets[0];
        let output = Command::new("pacman")
            .args(["-Qlq", pkg])
            .output()
            .context("run pacman -Qlq")?;
        ensure!(
            output.status.success(),
            "pacman could not list package {pkg}"
        );
        let paths = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(PathBuf::from)
            .filter(|p| p.is_file() && is_textish(p) && !skip_package_path(p))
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
    String::from_utf8(output.stdout).context("diff is not UTF-8")
}

#[cfg(test)]
mod tests {
    use super::super::*;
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
        };
        let encoded = toml::to_string(&meta).unwrap();
        let decoded: Meta = toml::from_str(&encoded).unwrap();
        assert_eq!(decoded.files[0].path, "/tmp/a.js");
        assert_eq!(decoded.kind, db::PatchKind::File);
    }
}
