use super::*;
use std::os::unix::ffi::OsStrExt;

pub(super) fn fresh_work_dir() -> Result<PathBuf> {
    let root = paths::data_dir().join("work");
    fs::create_dir_all(&root)?;
    for attempt in 0..100 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = root.join(format!("{}-{nanos}-{attempt}", std::process::id()));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    bail!("could not allocate a unique work directory")
}

pub(super) fn creation_order() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .try_into()
        .unwrap_or(i64::MAX)
}

pub(super) fn save_meta(dir: &Path, meta: &Meta) -> Result<()> {
    fs::write(dir.join("meta.toml"), toml::to_string_pretty(meta)?)?;
    Ok(())
}

pub(super) fn ensure_backup(data: &[u8], expected_hash: &str) -> Result<PathBuf> {
    ensure!(
        util::sha256_bytes(data) == expected_hash,
        "refusing to save content under a mismatched backup hash"
    );
    let directory = paths::backups_dir();
    fs::create_dir_all(&directory)?;
    let path = directory.join(expected_hash);
    if path.exists() {
        ensure!(
            util::sha256_file(&path)? == expected_hash,
            "existing backup hash mismatch: {}",
            path.display()
        );
    } else {
        fs::write(&path, data)?;
        let mut permissions = fs::metadata(&path)?.permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(&path, permissions)?;
    }
    Ok(path)
}
pub(super) fn slug(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_owned()
}

pub(super) fn validate_id(id: &str) -> Result<()> {
    let mut parts = id.split('/');
    let valid_component = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    };
    ensure!(
        parts.next().is_some_and(valid_component)
            && parts.next().is_some_and(valid_component)
            && parts.next().is_none(),
        "invalid patch id: {id}"
    );
    Ok(())
}
pub(super) fn atomic_write(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().context("target has no parent")?;
    fs::create_dir_all(parent)?;
    let temp = parent.join(format!(".mend-{}-tmp", std::process::id()));
    fs::write(&temp, data)?;
    let mut permissions = fs::metadata(&temp)?.permissions();
    permissions.set_mode(mode);
    fs::set_permissions(&temp, permissions)?;
    fs::rename(temp, path).with_context(|| format!("replace {}", path.display()))?;
    Ok(())
}

pub(super) fn write_target(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    ensure!(
        can_write_file(path) || unsafe { libc::geteuid() } == 0,
        "target requires privileged patch apply: {}",
        path.display()
    );
    atomic_write(path, data, mode)
}

pub(super) fn is_package_owned(path: &Path) -> bool {
    util::owning_package(path).is_some()
}

pub(super) fn can_write_file(path: &Path) -> bool {
    let c = match std::ffi::CString::new(path.as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => return false,
    };
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

use std::os::unix::fs::PermissionsExt;
