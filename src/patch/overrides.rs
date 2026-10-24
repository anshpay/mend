use super::fs_util::creation_order;
use super::*;
use crate::launch;

pub(super) fn create_override(
    target: &str,
    name: &str,
    env: Vec<String>,
    flags: Vec<String>,
) -> Result<()> {
    for pair in &env {
        ensure!(
            pair.split_once('=')
                .is_some_and(|(k, _)| !k.is_empty()
                    && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')),
            "invalid environment assignment: {pair}"
        );
    }
    let (desktop_id, desktop_path) = find_desktop(target)?;
    let contents = fs::read_to_string(&desktop_path)?;
    ensure!(
        contents.lines().any(|l| l.starts_with("Exec=")),
        "desktop file has no Exec field"
    );
    let pkg = if Path::new(target).exists() {
        util::owning_package(Path::new(target))
            .map(|x| x.0)
            .unwrap_or_else(|| "local".into())
    } else {
        desktop_stem(target).to_owned()
    };
    let version = util::package_version(&pkg).unwrap_or_else(|| "unknown".into());
    let id = format!("{}/{}", pkg, slug(name));
    let override_path = applications_dir().join(&desktop_id);
    fs::create_dir_all(override_path.parent().unwrap())?;
    let created = util::now_unix();
    let meta = Meta {
        package: pkg.clone(),
        version,
        kind: db::PatchKind::Override,
        created,
        order: creation_order(),
        crash_id: None,
        files: vec![],
        env,
        flags,
        desktop_id: Some(desktop_id),
        override_path: Some(override_path.to_string_lossy().into_owned()),
        desktop_source: Some(desktop_path.to_string_lossy().into_owned()),
        desktop_template: Some(contents.clone()),
    };
    let patch_dir = store::patch_dir(&id);
    ensure!(!patch_dir.exists(), "patch already exists: {id}");
    fs::create_dir_all(&patch_dir)?;
    fs::write(
        patch_dir.join("solve.md"),
        format!(
            "# Desktop override\n\nEnvironment: {}\nFlags: {}\n",
            meta.env.join(", "),
            meta.flags.join(" ")
        ),
    )?;
    fs::write(patch_dir.join("diff"), "")?;
    save_meta(&patch_dir, &meta)?;
    store::commit(&format!("capture {id}"))?;
    write_override(&meta)?;
    let conn = db::open()?;
    db::upsert_patch(
        &conn,
        &db::PatchRow {
            id: id.clone(),
            package: pkg,
            kind: db::PatchKind::Override,
            status: db::PatchStatus::Active,
            created: meta.created,
            order: meta.order,
            crash_id: None,
        },
    )?;
    db::add_patch_event(
        &conn,
        &id,
        Some(&meta.version),
        db::PatchAction::Created,
        None,
    )?;
    db::add_patch_event(
        &conn,
        &id,
        Some(&meta.version),
        db::PatchAction::Applied,
        None,
    )?;
    Ok(())
}

pub(super) fn find_desktop(target: &str) -> Result<(String, PathBuf)> {
    let mut dirs = launch::desktop_dirs(applications_dir());
    dirs.dedup();
    let stem = desktop_stem(target);
    let wanted = format!("{stem}.desktop");
    let mut files = Vec::new();
    for dir in dirs {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().is_some_and(|e| e == "desktop") {
                    files.push(p);
                }
            }
        }
    }
    if let Some(path) = files.iter().find(|p| {
        p.file_name()
            .is_some_and(|n| n == std::ffi::OsStr::new(&wanted))
    }) {
        return Ok((wanted, path.clone()));
    }
    for path in files {
        let text = fs::read_to_string(&path).unwrap_or_default();
        if text
            .lines()
            .any(|l| l.starts_with("Exec=") && l.contains(target))
        {
            let id = path.file_name().unwrap().to_string_lossy().into_owned();
            return Ok((id, path));
        }
    }
    bail!("no desktop entry found for {target}")
}

fn desktop_stem(target: &str) -> &str {
    target
        .strip_suffix(".desktop")
        .filter(|stem| !stem.is_empty())
        .unwrap_or(target)
}

pub(super) fn applications_dir() -> PathBuf {
    let data_home = if let Some(root) = std::env::var_os("MEND_HOME").map(PathBuf::from) {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute() && path.starts_with(&root))
            .unwrap_or_else(|| root.join("data"))
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| paths::home_dir().join(".local/share"))
    };
    data_home.join("applications")
}

pub(super) fn write_override(meta: &Meta) -> Result<bool> {
    meta.desktop_id
        .as_deref()
        .context("override missing desktop id")?;
    let source = meta.desktop_source.as_deref().map(Path::new);
    let override_path = meta.override_path.as_deref().map(Path::new);
    let content = match (source, override_path) {
        (Some(source), Some(output)) if source != output && source.is_file() => {
            fs::read_to_string(source)?
        }
        _ => meta
            .desktop_template
            .clone()
            .context("desktop source template missing")?,
    };
    ensure!(
        content.lines().any(|line| line.starts_with("Exec=")),
        "desktop Exec missing"
    );
    let content = content
        .lines()
        .map(|line| -> Result<String> {
            let Some(exec) = line.strip_prefix("Exec=") else {
                return Ok(line.to_owned());
            };
            let (fields, args): (Vec<_>, Vec<_>) = launch::split_exec(exec)?
                .into_iter()
                .partition(|arg| launch::is_field_code(arg));
            let mut base = Vec::new();
            if !meta.env.is_empty() {
                base.push("env".to_string());
                base.extend(meta.env.iter().map(|a| launch::quote_exec_arg(a)));
            }
            base.extend(
                args.iter()
                    .map(|a| launch::quote_exec_arg(&a.replace("%%", "%"))),
            );
            base.extend(meta.flags.iter().map(|a| launch::quote_exec_arg(a)));
            base.extend(fields);
            Ok(format!("Exec={}", base.join(" ")))
        })
        .collect::<Result<Vec<_>>>()?
        .join("\n")
        + "\n";
    let path = meta
        .override_path
        .as_deref()
        .context("override path missing")?;
    if fs::read_to_string(path).ok().as_deref() == Some(content.as_str()) {
        return Ok(false);
    }
    fs::write(path, content)?;
    Ok(true)
}

pub(super) fn remove_override(meta: &Meta) -> Result<()> {
    let Some(path) = meta.override_path.as_deref() else {
        return Ok(());
    };
    if meta.desktop_source.as_deref() == Some(path) {
        let template = meta
            .desktop_template
            .as_deref()
            .context("desktop source template missing")?;
        fs::write(path, template)?;
    } else if Path::new(path).exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::test_support::{ENV_LOCK, configure_test_home};

    #[test]
    fn override_accepts_desktop_id_with_or_without_suffix() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let source = applications_dir().join("mend-fixture.desktop");
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(
            &source,
            "[Desktop Entry]\nType=Application\nName=Mend Fixture\nExec=/bin/echo works\n",
        )
        .unwrap();

        create_override("mend-fixture", "plain", vec![], vec!["--plain".into()]).unwrap();
        create_override(
            "mend-fixture.desktop",
            "suffixed",
            vec![],
            vec!["--suffixed".into()],
        )
        .unwrap();

        let plain = store::load_meta("mend-fixture/plain").unwrap();
        let suffixed = store::load_meta("mend-fixture/suffixed").unwrap();
        for meta in [&plain, &suffixed] {
            assert_eq!(meta.package, "mend-fixture");
            assert_eq!(meta.desktop_id.as_deref(), Some("mend-fixture.desktop"));
        }
        assert_eq!(plain.override_path, suffixed.override_path);
        assert_eq!(
            suffixed.override_path.as_deref(),
            Some(source.to_str().unwrap())
        );
        assert!(
            fs::read_to_string(&source)
                .unwrap()
                .contains("Exec=/bin/echo works --plain --suffixed")
        );

        let fallback = applications_dir().join("mend-renamed-fixture.desktop");
        fs::write(
            &fallback,
            "[Desktop Entry]\nType=Application\nExec=/bin/mend-package-fixture\n",
        )
        .unwrap();
        assert_eq!(
            find_desktop("mend-package-fixture").unwrap(),
            ("mend-renamed-fixture.desktop".into(), fallback)
        );

        let err = create_override("missing-fixture.desktop", "x", vec![], vec![]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "no desktop entry found for missing-fixture.desktop"
        );
    }
}
