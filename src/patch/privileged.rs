use super::*;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

pub(super) fn system_approved_dir() -> PathBuf {
    paths::system_dir().join("approved")
}

pub(super) fn create_private_temp_dir(root: &Path, prefix: &str) -> Result<PathBuf> {
    fs::create_dir_all(root)?;
    for attempt in 0..100 {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = root.join(format!("{prefix}-{}-{nonce}-{attempt}", std::process::id()));
        match fs::create_dir(&path) {
            Ok(()) => {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
                return Ok(path);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    bail!("could not allocate a private temporary directory")
}

pub(super) fn create_temp_file(parent: &Path, prefix: &str) -> Result<(PathBuf, fs::File)> {
    use std::os::unix::fs::OpenOptionsExt;
    for attempt in 0..100 {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = parent.join(format!("{prefix}-{}-{nonce}-{attempt}", std::process::id()));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    bail!("could not allocate a temporary file")
}

pub(super) fn sha256(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Extract absolute targets from unified diff headers and require an exact allow-list.
pub(super) fn validate_diff_targets(diff: &[u8], allowed: &[String]) -> Result<Vec<PathBuf>> {
    let text = std::str::from_utf8(diff).context("patch diff must be UTF-8")?;
    let mut found = std::collections::BTreeSet::new();
    for line in text.lines() {
        let header = line
            .strip_prefix("+++ b")
            .or_else(|| line.strip_prefix("--- a"));
        if let Some(header) = header {
            let value = header.trim_start();
            if value != "/dev/null" {
                let p = PathBuf::from(value);
                ensure!(p.is_absolute(), "diff target is not absolute: {value}");
                ensure!(
                    p.components().all(|component| !matches!(
                        component,
                        std::path::Component::ParentDir | std::path::Component::CurDir
                    )),
                    "diff target contains traversal components: {value}"
                );
                found.insert(p);
            }
        }
    }
    ensure!(!found.is_empty(), "diff contains no file targets");
    let allowed = allowed
        .iter()
        .map(PathBuf::from)
        .collect::<std::collections::BTreeSet<_>>();
    for path in &found {
        ensure!(
            allowed.contains(path) || (archive_allowed(&allowed, path)),
            "diff names target outside allow-list: {}",
            path.display()
        );
    }
    let selected = allowed
        .into_iter()
        .filter(|p| found.contains(p) || archive_has_child(&found, p))
        .collect::<Vec<_>>();
    ensure!(!selected.is_empty(), "diff contains no allowed targets");
    Ok(selected)
}

pub(super) fn archive_allowed(allowed: &std::collections::BTreeSet<PathBuf>, path: &Path) -> bool {
    allowed
        .iter()
        .any(|root| root.extension().is_some_and(|ext| ext == "asar") && path.starts_with(root))
}

pub(super) fn archive_has_child(found: &std::collections::BTreeSet<PathBuf>, root: &Path) -> bool {
    root.extension().is_some_and(|ext| ext == "asar")
        && found.iter().any(|path| path.starts_with(root))
}

pub(super) fn path_has_symlink_component(path: &Path) -> Result<bool> {
    if !path.is_absolute() {
        return Ok(true);
    }
    let mut current = PathBuf::from("/");
    for component in path.components().skip(1) {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => return Ok(true),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(false)
}

pub(super) fn validate_privileged_target(path: &Path) -> Result<fs::Metadata> {
    ensure!(
        path.is_absolute(),
        "target must be absolute: {}",
        path.display()
    );
    ensure!(
        path.components().all(|component| !matches!(
            component,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )),
        "target path contains traversal components: {}",
        path.display()
    );
    ensure!(
        !path_has_symlink_component(path)?,
        "target path contains a symlink: {}",
        path.display()
    );
    validate_privileged_parent_chain(path)?;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file(),
        "target is not a regular file: {}",
        path.display()
    );
    ensure!(
        util::owning_package(path).is_some(),
        "target is not owned by a pacman package: {}",
        path.display()
    );
    Ok(metadata)
}

fn validate_privileged_parent_chain(path: &Path) -> Result<()> {
    let parent = path.parent().context("target has no parent")?;
    let mut current = PathBuf::from("/");
    for component in parent.components().skip(1) {
        current.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&current)
            .with_context(|| format!("inspect target parent {}", current.display()))?;
        ensure!(
            metadata.is_dir()
                && privileged_parent_permissions_safe(metadata.uid(), metadata.mode()),
            "target parent must be root-owned and not group/world writable: {}",
            current.display()
        );
    }
    Ok(())
}

fn privileged_parent_permissions_safe(uid: u32, mode: u32) -> bool {
    uid == 0 && mode & 0o022 == 0
}

pub(super) fn approval_for_owner(hash: &str, directory: &Path, expected_uid: u32) -> bool {
    fs::symlink_metadata(directory.join(hash)).is_ok_and(|meta| {
        meta.is_file() && !meta.file_type().is_symlink() && meta.uid() == expected_uid
    })
}

pub(super) fn diff_is_approved(
    diff: &[u8],
    approved_hashes: &std::collections::HashSet<String>,
) -> bool {
    approved_hashes.contains(&sha256(diff))
}

pub(super) fn read_approved_hashes() -> Result<std::collections::HashSet<String>> {
    let directory = system_approved_dir();
    let mut hashes = std::collections::HashSet::new();
    if let Ok(metadata) = fs::symlink_metadata(&directory) {
        ensure!(
            metadata.is_dir() && !metadata.file_type().is_symlink() && metadata.uid() == 0,
            "approval store must be a root-owned directory"
        );
    }
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(hashes),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.len() == 64
            && name.bytes().all(|byte| byte.is_ascii_hexdigit())
            && approval_for_owner(&name, &directory, 0)
        {
            hashes.insert(name);
        }
    }
    Ok(hashes)
}

pub(super) fn prepare_system_dir() -> Result<()> {
    let root = paths::system_dir();
    ensure!(
        !path_has_symlink_component(&root)?,
        "system directory path contains a symlink"
    );
    fs::create_dir_all(&root)?;
    let meta = fs::symlink_metadata(&root)?;
    ensure!(
        meta.is_dir() && meta.uid() == 0,
        "system directory must be a root-owned directory: {}",
        root.display()
    );
    let mut permissions = meta.permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&root, permissions)?;
    Ok(())
}

pub(super) fn prepare_system_subdir(name: &str) -> Result<PathBuf> {
    ensure!(
        name.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
        "invalid system subdirectory"
    );
    prepare_system_dir()?;
    let path = paths::system_dir().join(name);
    fs::create_dir_all(&path)?;
    let metadata = fs::symlink_metadata(&path)?;
    ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink() && metadata.uid() == 0,
        "system subdirectory must be a root-owned directory: {}",
        path.display()
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

pub(super) fn privileged_apply_bytes(
    diff: &[u8],
    allowed: &[String],
    archive: Option<&str>,
    approve: bool,
) -> Result<Vec<ApplyFileResult>> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "privileged apply requires root"
    );
    let targets = validate_diff_targets(diff, allowed)?;
    if archive.is_some() {
        ensure!(archive == Some("asar"), "unsupported archive type");
    }
    let mut metadata = std::collections::BTreeMap::new();
    prepare_system_dir()?;
    let work_root = prepare_system_subdir("work")?;
    let stage = create_private_temp_dir(&work_root, "apply")?;
    for target in &targets {
        let meta = validate_privileged_target(target)?;
        metadata.insert(target.clone(), meta);
        let mirror = stage.join(target.strip_prefix("/")?);
        if archive == Some("asar") {
            asar::extract(target, &mirror)?;
        } else {
            fs::create_dir_all(mirror.parent().context("target parent missing")?)?;
            fs::copy(target, mirror)?;
        }
    }
    let mut check = Command::new("git")
        .args(["apply", "--check", "--unidiff-zero", "-p1"])
        .current_dir(&stage)
        .stdin(std::process::Stdio::piped())
        .spawn()?;
    use std::io::Write;
    check
        .stdin
        .take()
        .context("git apply stdin unavailable")?
        .write_all(diff)?;
    ensure!(check.wait()?.success(), "patch does not apply cleanly");
    let mut apply = Command::new("git")
        .args(["apply", "--unidiff-zero", "-p1"])
        .current_dir(&stage)
        .stdin(std::process::Stdio::piped())
        .spawn()?;
    apply
        .stdin
        .take()
        .context("git apply stdin unavailable")?
        .write_all(diff)?;
    ensure!(apply.wait()?.success(), "staged patch apply failed");

    let mut results = Vec::new();
    for target in &targets {
        let target_meta = metadata.get(target).context("target metadata missing")?;
        let original = fs::read(target)?;
        let original_sha = sha256(&original);
        let backup_dir = prepare_system_subdir("backups")?;
        let backup = backup_dir.join(&original_sha);
        if !backup.exists() {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&backup)?;
            f.write_all(&original)?;
            f.sync_all()?;
            fs::set_permissions(&backup, fs::Permissions::from_mode(0o600))?;
        } else {
            ensure!(
                sha256(&fs::read(&backup)?) == original_sha,
                "existing backup hash mismatch"
            );
        }
        let mirror = stage.join(target.strip_prefix("/")?);
        let patched = if archive == Some("asar") {
            let packed = stage.join("packed.asar");
            asar::pack(&mirror, &packed, target)?;
            fs::read(packed)?
        } else {
            fs::read(mirror)?
        };
        let patched_sha = sha256(&patched);
        atomic_install_privileged(target, &patched, target_meta)?;
        results.push(ApplyFileResult {
            path: target.to_string_lossy().into_owned(),
            original_sha256: original_sha,
            patched_sha256: patched_sha,
        });
    }
    if approve {
        let dir = prepare_system_subdir("approved")?;
        let marker = dir.join(sha256(diff));
        if !marker.exists() {
            fs::write(marker, b"approved\n")?;
        }
    }
    fs::remove_dir_all(stage)?;
    Ok(results)
}

pub(super) fn atomic_install_privileged(
    path: &Path,
    data: &[u8],
    old: &fs::Metadata,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let parent = path.parent().context("target has no parent")?;
    let (temp_path, mut file) = create_temp_file(parent, ".mend-install")?;
    let c_path = std::ffi::CString::new(temp_path.as_os_str().as_bytes())?;
    if unsafe { libc::chown(c_path.as_ptr(), old.uid(), old.gid()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    file.set_permissions(fs::Permissions::from_mode(old.mode() & 0o7777))?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temp_path, path).with_context(|| format!("replace {}", path.display()))?;
    Ok(())
}

pub(crate) fn privileged_apply(
    diff_path: Option<&str>,
    targets: &[String],
    archive: Option<&str>,
    restore: Option<&str>,
    backup_path: Option<&str>,
) -> Result<()> {
    if let Some(spec) = restore {
        let (target, hash) = spec.split_once('=').context("restore must be TARGET=SHA")?;
        restore_privileged(Path::new(target), hash, backup_path.map(Path::new))?;
        println!("{{\"restored\":true}}");
        return Ok(());
    }
    ensure!(!targets.is_empty(), "at least one --target is required");
    let bytes = fs::read(diff_path.context("--diff is required")?)?;
    let results = privileged_apply_bytes(&bytes, targets, archive, true)?;
    println!("{}", serde_json::to_string(&results)?);
    Ok(())
}

pub(super) fn restore_privileged(target: &Path, hash: &str, fallback: Option<&Path>) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "privileged restore requires root"
    );
    ensure!(
        hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid backup hash"
    );
    prepare_system_dir()?;
    let metadata = validate_privileged_target(target)?;
    let backup = prepare_system_subdir("backups")?.join(hash);
    let data = if fs::symlink_metadata(&backup).is_ok() {
        ensure!(
            fs::symlink_metadata(&backup)?.is_file(),
            "root backup is not a regular file"
        );
        fs::read(backup)?
    } else {
        let fallback =
            fallback.context("root backup is missing and no user backup was provided")?;
        let metadata = fs::symlink_metadata(fallback)?;
        ensure!(
            metadata.is_file() && !metadata.file_type().is_symlink(),
            "fallback backup must be a regular file"
        );
        fs::read(fallback)?
    };
    ensure!(sha256(&data) == hash, "backup hash mismatch");
    atomic_install_privileged(target, &data, &metadata)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privileged_parent_directory_policy_rejects_user_writable_paths() {
        assert!(privileged_parent_permissions_safe(0, 0o755));
        assert!(!privileged_parent_permissions_safe(0, 0o775));
        assert!(!privileged_parent_permissions_safe(0, 0o777));
        assert!(!privileged_parent_permissions_safe(1000, 0o755));
    }

    use crate::patch::test_support::ENV_LOCK;

    #[test]
    fn unapproved_diff_is_skipped_by_approval_plan() {
        let root = tempfile::tempdir().unwrap();
        let diff = b"--- a/usr/bin/demo\n+++ b/usr/bin/demo\n@@ -1 +1 @@\n-old\n+new\n";
        let hash = sha256(diff);
        assert!(!diff_is_approved(diff, &std::collections::HashSet::new()));
        fs::write(root.path().join(&hash), b"approved\n").unwrap();
        assert!(approval_for_owner(&hash, root.path(), unsafe {
            libc::geteuid()
        }));
        assert!(diff_is_approved(
            diff,
            &std::collections::HashSet::from([hash])
        ));
    }

    #[test]
    fn diff_naming_extra_target_is_rejected() {
        let diff = b"--- a/usr/bin/allowed\n+++ b/usr/bin/allowed\n@@ -1 +1 @@\n-a\n+b\n--- a/etc/shadow\n+++ b/etc/shadow\n@@ -1 +1 @@\n-a\n+b\n";
        let allowed = vec!["/usr/bin/allowed".to_owned()];
        assert!(validate_diff_targets(diff, &allowed).is_err());
    }

    #[test]
    fn symlinked_privileged_target_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        let link = root.path().join("link");
        fs::write(&real, "contents").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(validate_privileged_target(&link).is_err());
    }

    #[test]
    fn apply_record_json_round_trips() {
        let record = ApplyRecord {
            patch_id: "demo/fix".into(),
            version: "1.2.3".into(),
            action: db::PatchAction::Applied,
            files: vec![ApplyFileResult {
                path: "/usr/bin/demo".into(),
                original_sha256: "a".repeat(64),
                patched_sha256: "b".repeat(64),
            }],
            detail: Some("approved".into()),
        };
        let encoded = serde_json::to_vec(&record).unwrap();
        let decoded: ApplyRecord = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, record);
    }

    #[test]
    fn system_dir_uses_test_override() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("MEND_SYSTEM_DIR");
        unsafe {
            std::env::set_var("MEND_SYSTEM_DIR", root.path());
        }
        assert_eq!(paths::system_dir(), root.path());
        unsafe {
            if let Some(value) = previous {
                std::env::set_var("MEND_SYSTEM_DIR", value);
            } else {
                std::env::remove_var("MEND_SYSTEM_DIR");
            }
        }
    }
}
