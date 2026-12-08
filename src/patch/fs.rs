use super::*;
use std::ops::Deref;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;

#[derive(Debug)]
pub(super) struct WorkDir(PathBuf);

impl WorkDir {
    #[allow(dead_code)]
    pub(super) fn path(&self) -> &Path {
        &self.0
    }
}

impl Deref for WorkDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for WorkDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn fresh_work_dir() -> Result<WorkDir> {
    let root = paths::data_dir().join("work");
    fs::create_dir_all(&root)?;
    for attempt in 0..100 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = root.join(format!("{}-{nanos}-{attempt}", std::process::id()));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(WorkDir(path)),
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

pub(crate) fn validate_id(id: &str) -> Result<()> {
    let mut parts = id.split('/');
    let valid_package = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part != ".git"
            && part.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | ':' | '=')
            })
    };
    let valid_slug = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    ensure!(
        parts.next().is_some_and(valid_package)
            && parts.next().is_some_and(valid_slug)
            && parts.next().is_none(),
        "invalid patch id: {id}"
    );
    Ok(())
}

pub(super) fn atomic_write(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().context("target has no parent")?;
    fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("create temporary file in {}", parent.display()))?;
    temp.as_file_mut().write_all(data)?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode & 0o7777))?;
    temp.as_file().sync_all()?;
    temp.persist(path)
        .map_err(|error| error.error)
        .with_context(|| format!("replace {}", path.display()))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::test_support::{ENV_LOCK, configure_test_home};
    use std::io::Read;

    #[test]
    fn work_dir_removes_directory_on_drop() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));

        let created_path = {
            let work = fresh_work_dir().unwrap();
            let nested = work.join("nested");
            fs::create_dir_all(&nested).unwrap();
            fs::write(nested.join("file.txt"), b"temp").unwrap();
            assert!(work.path().is_dir());
            assert_eq!(work.as_ref(), work.path());
            work.path().to_path_buf()
        };

        assert!(!created_path.exists());
    }

    #[test]
    fn atomic_write_preserves_permissions_and_replaces_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");

        atomic_write(&target, b"first\n", 0o751).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first\n");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o7777,
            0o751
        );

        // Hold an open handle to the original inode to verify replacement uses rename, not truncate.
        let mut old_handle = fs::File::open(&target).unwrap();
        atomic_write(&target, b"second\n", 0o640).unwrap();

        let mut old_content = Vec::new();
        old_handle.read_to_end(&mut old_content).unwrap();
        assert_eq!(old_content, b"first\n");
        assert_eq!(fs::read(&target).unwrap(), b"second\n");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o7777,
            0o640
        );

        let entries: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn validate_id_accepts_qualified_debian_and_flatpak_packages_and_rejects_traversal() {
        for valid in [
            "local/fix",
            "firefox/null-check",
            "libc6:amd64/fix",
            "libstdc++6:amd64/fix-abi",
            "flatpak:user:org.example.App:x86_64:stable/fix",
            "flatpak:system:org.mozilla.firefox:x86_64:stable/fix",
            "flatpak:installation=extra:org.example.App:aarch64:24.08/fix_1.0",
        ] {
            assert!(validate_id(valid).is_ok(), "should accept {valid:?}");
        }

        for invalid in [
            "",
            "onlypkg",
            "pkg/",
            "/slug",
            "../etc/passwd",
            "./fix",
            "pkg/..",
            "pkg/.",
            ".git/config",
            "pkg/sub/slug",
            "pkg/bad:slug",
            "pkg/bad=slug",
            "pkg/bad+slug",
            "pkg with space/fix",
            "pkg\\bad/fix",
        ] {
            assert!(validate_id(invalid).is_err(), "should reject {invalid:?}");
        }
    }
}
