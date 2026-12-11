use super::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, OsStr, OsString};
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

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

#[allow(dead_code)]
pub(super) fn create_user_temp_file(
    parent: &Path,
    prefix: &str,
    uid: u32,
    gid: u32,
) -> Result<(PathBuf, fs::File)> {
    let (path, file) = create_temp_file(parent, prefix)?;
    // SAFETY: `file` is an open file descriptor owned by this process.
    if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
        let err = io::Error::last_os_error();
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(err).with_context(|| format!("chown {}", path.display()));
    }
    Ok((path, file))
}

pub(super) fn sha256(data: &[u8]) -> String {
    crate::util::sha256_bytes(data)
}

fn validate_diff_path(raw: &str, expected_prefix: char) -> Result<PathBuf> {
    ensure!(
        !raw.starts_with('"') && !raw.contains('"') && !raw.contains('\\'),
        "unsupported C-quoted or escaped diff path: {raw}"
    );
    let stripped = raw
        .strip_prefix(expected_prefix)
        .filter(|rest| rest.starts_with('/'))
        .with_context(|| format!("diff header must use {expected_prefix}/ prefix: {raw}"))?;
    ensure!(
        !stripped.contains("//"),
        "diff target contains empty path segment: {raw}"
    );
    let path = PathBuf::from(stripped);
    ensure!(path.is_absolute(), "diff target is not absolute: {raw}");
    ensure!(
        path.components().all(|component| !matches!(
            component,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )),
        "diff target contains traversal components: {raw}"
    );
    Ok(path)
}

fn parse_diff_git_header(line: &str) -> Result<(PathBuf, PathBuf)> {
    let rest = line
        .strip_prefix("diff --git ")
        .context("malformed diff --git header")?;
    ensure!(
        !rest.starts_with('"') && !rest.contains('"') && !rest.contains('\\'),
        "unsupported C-quoted or escaped diff --git header: {line}"
    );
    ensure!(
        rest.starts_with("a/"),
        "diff --git header must use a/ and b/ prefixes: {line}"
    );
    let split_positions: Vec<usize> = rest.match_indices(" b/").map(|(idx, _)| idx).collect();
    ensure!(
        !split_positions.is_empty(),
        "diff --git header must use a/ and b/ prefixes: {line}"
    );

    // Prefer an exact symmetric split (`a/<path> b/<path>`) so paths with spaces work unambiguously.
    let symmetric: Vec<usize> = split_positions
        .iter()
        .copied()
        .filter(|&idx| rest[1..idx] == rest[idx + 2..])
        .collect();
    let split_idx = if symmetric.len() == 1 {
        symmetric[0]
    } else if split_positions.len() == 1 {
        split_positions[0]
    } else {
        bail!("ambiguous diff --git header: {line}");
    };
    let left_raw = &rest[..split_idx];
    let right_raw = &rest[split_idx + 1..];
    Ok((
        validate_diff_path(left_raw, 'a')?,
        validate_diff_path(right_raw, 'b')?,
    ))
}

fn validate_git_file_mode(mode: &str, line: &str) -> Result<()> {
    ensure!(
        matches!(mode, "100644" | "100755"),
        "unsupported or unsafe git file mode in diff: {line}"
    );
    Ok(())
}

fn parse_hunk_header(line: &str) -> Result<(usize, usize)> {
    let rest = line.strip_prefix("@@ ").context("malformed hunk header")?;
    let (ranges, _) = rest
        .split_once(" @@")
        .context("malformed hunk header: missing closing @@")?;
    let mut parts = ranges.split_whitespace();
    let old_part = parts
        .next()
        .and_then(|s| s.strip_prefix('-'))
        .context("malformed hunk header: missing old range")?;
    let new_part = parts
        .next()
        .and_then(|s| s.strip_prefix('+'))
        .context("malformed hunk header: missing new range")?;
    ensure!(
        parts.next().is_none(),
        "malformed hunk header: extra tokens"
    );
    let parse_count = |spec: &str| -> Result<usize> {
        if let Some((start, count)) = spec.split_once(',') {
            let _: usize = start.parse().context("invalid hunk line number")?;
            count.parse().context("invalid hunk line count")
        } else {
            let _: usize = spec.parse().context("invalid hunk line number")?;
            Ok(1)
        }
    };
    Ok((parse_count(old_part)?, parse_count(new_part)?))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SectionHeaderState {
    None,
    GitOnly,
    SawOld,
    ReadyForHunks,
}

/// Structurally parse unified/git diff headers and hunks, rejecting unsafe git directives,
/// symlink/unexpected mode changes, C-quoted paths, and any target outside the exact allow-list.
pub(super) fn validate_diff_targets(diff: &[u8], allowed: &[String]) -> Result<Vec<PathBuf>> {
    let text = std::str::from_utf8(diff).context("patch diff must be UTF-8")?;
    let mut found = BTreeSet::new();
    let mut hunk_old = 0usize;
    let mut hunk_new = 0usize;
    let mut section = SectionHeaderState::None;
    let mut after_hunk = false;

    for line in text.lines() {
        if hunk_old > 0 || hunk_new > 0 {
            if line.starts_with(' ') || line.is_empty() {
                ensure!(
                    hunk_old > 0 && hunk_new > 0,
                    "malformed unified diff hunk: unexpected context line"
                );
                hunk_old -= 1;
                hunk_new -= 1;
            } else if line.starts_with('-') {
                ensure!(
                    hunk_old > 0,
                    "malformed unified diff hunk: too many removed lines"
                );
                hunk_old -= 1;
            } else if line.starts_with('+') {
                ensure!(
                    hunk_new > 0,
                    "malformed unified diff hunk: too many added lines"
                );
                hunk_new -= 1;
            } else if line.starts_with('\\') {
                // No-newline-at-EOF marker does not consume old/new hunk line counts.
            } else {
                bail!("malformed unified diff hunk line: {line}");
            }
            continue;
        }

        if line.starts_with('\\') {
            ensure!(
                after_hunk,
                "unexpected no-newline marker outside hunk: {line}"
            );
            continue;
        }

        if line.starts_with("@@ ") {
            ensure!(
                section == SectionHeaderState::ReadyForHunks,
                "unified diff hunk requires both --- and +++ file headers"
            );
            let (old_count, new_count) = parse_hunk_header(line)?;
            hunk_old = old_count;
            hunk_new = new_count;
            after_hunk = true;
            continue;
        }

        after_hunk = false;

        if line.starts_with("rename from ")
            || line.starts_with("rename to ")
            || line.starts_with("copy from ")
            || line.starts_with("copy to ")
            || line.starts_with("GIT binary patch")
            || line.starts_with("Binary files ")
            || line.starts_with("diff --cc ")
            || line.starts_with("diff --combined ")
        {
            bail!("unsupported git diff directive: {line}");
        }

        if let Some(mode) = line
            .strip_prefix("new file mode ")
            .or_else(|| line.strip_prefix("deleted file mode "))
            .or_else(|| line.strip_prefix("old mode "))
            .or_else(|| line.strip_prefix("new mode "))
        {
            ensure!(
                section != SectionHeaderState::SawOld,
                "unexpected git mode header before +++ line: {line}"
            );
            validate_git_file_mode(mode.trim(), line)?;
            continue;
        }

        if let Some(rest) = line.strip_prefix("index ") {
            ensure!(
                section != SectionHeaderState::SawOld,
                "unexpected git index header before +++ line: {line}"
            );
            let mut tokens = rest.split_whitespace();
            let _range = tokens.next();
            if let Some(mode) = tokens.next() {
                validate_git_file_mode(mode, line)?;
            }
            continue;
        }

        if line.starts_with("diff --git ") {
            ensure!(
                section != SectionHeaderState::SawOld,
                "unified diff file header missing +++ line"
            );
            let (left, right) = parse_diff_git_header(line)?;
            found.insert(left);
            found.insert(right);
            section = SectionHeaderState::GitOnly;
            continue;
        }

        if let Some(rest) = line
            .strip_prefix("--- ")
            .or_else(|| line.strip_prefix("---\t"))
        {
            ensure!(
                section != SectionHeaderState::SawOld,
                "duplicate --- header without matching +++ header"
            );
            let value = rest.split('\t').next().unwrap_or(rest);
            if value != "/dev/null" {
                found.insert(validate_diff_path(value, 'a')?);
            }
            section = SectionHeaderState::SawOld;
            continue;
        }

        if let Some(rest) = line
            .strip_prefix("+++ ")
            .or_else(|| line.strip_prefix("+++\t"))
        {
            ensure!(
                section == SectionHeaderState::SawOld,
                "unified diff +++ header requires preceding --- header"
            );
            let value = rest.split('\t').next().unwrap_or(rest);
            if value != "/dev/null" {
                found.insert(validate_diff_path(value, 'b')?);
            }
            section = SectionHeaderState::ReadyForHunks;
            continue;
        }
    }

    ensure!(
        hunk_old == 0 && hunk_new == 0,
        "unified diff contains truncated hunk"
    );
    ensure!(
        section != SectionHeaderState::SawOld,
        "unified diff file header missing +++ line"
    );
    ensure!(!found.is_empty(), "diff contains no file targets");
    let allowed = allowed.iter().map(PathBuf::from).collect::<BTreeSet<_>>();
    for path in &found {
        ensure!(
            allowed.contains(path) || archive_allowed(&allowed, path),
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
        "target is not owned by a system package: {}",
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

struct TempDirGuard(PathBuf);

impl std::ops::Deref for TempDirGuard {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for TempDirGuard {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path
            .as_deref()
            .expect("TempFileGuard accessed after disarm")
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

fn safe_git_command(stage: &Path) -> Command {
    let git_bin = if Path::new("/usr/bin/git").is_file() {
        "/usr/bin/git"
    } else {
        "git"
    };
    let mut cmd = Command::new(git_bin);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    let mut ceilings = Vec::new();
    if let Ok(canon) = fs::canonicalize(stage)
        && let Some(parent) = canon.parent()
    {
        ceilings.push(parent.to_path_buf());
    }
    if let Some(parent) = stage.parent()
        && !ceilings.iter().any(|p| p == parent)
    {
        ceilings.push(parent.to_path_buf());
    }
    if let Ok(joined) = std::env::join_paths(&ceilings) {
        cmd.env("GIT_CEILING_DIRECTORIES", joined);
    }
    cmd.args(["-c", "core.symlinks=false", "-c", "core.autocrlf=false"]);
    cmd
}

fn run_git_apply(stage: &Path, diff: &[u8], check_only: bool) -> Result<()> {
    let mut cmd = safe_git_command(stage);
    if check_only {
        cmd.args([
            "apply",
            "--check",
            "--unidiff-zero",
            "--whitespace=nowarn",
            "-p1",
        ]);
    } else {
        cmd.args(["apply", "--unidiff-zero", "--whitespace=nowarn", "-p1"]);
    }
    let mut child = cmd
        .current_dir(stage)
        .stdin(std::process::Stdio::piped())
        .spawn()?;
    let write_res = {
        let mut stdin = child.stdin.take().context("git apply stdin unavailable")?;
        stdin.write_all(diff)
    };
    let status = child.wait()?;
    if !status.success() {
        bail!(
            "{}",
            if check_only {
                "patch does not apply cleanly"
            } else {
                "staged patch apply failed"
            }
        );
    }
    write_res?;
    Ok(())
}

fn collect_staged_symlinks(root: &Path) -> Result<BTreeMap<PathBuf, PathBuf>> {
    fn visit(root: &Path, dir: &Path, links: &mut BTreeMap<PathBuf, PathBuf>) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                links.insert(
                    path.strip_prefix(root)?.to_path_buf(),
                    fs::read_link(&path)?,
                );
            } else if meta.is_dir() {
                visit(root, &path, links)?;
            }
        }
        Ok(())
    }
    let mut links = BTreeMap::new();
    visit(root, root, &mut links)?;
    Ok(links)
}

fn verify_staged_regular_file(mirror: &Path, target: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(mirror)
        .with_context(|| format!("inspect staged target {}", mirror.display()))?;
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink(),
        "staged file became a symlink or non-regular file: {}",
        target.display()
    );
    Ok(())
}

fn verify_staged_asar_tree(
    mirror: &Path,
    target: &Path,
    expected_links: &BTreeMap<PathBuf, PathBuf>,
) -> Result<()> {
    let meta = fs::symlink_metadata(mirror)
        .with_context(|| format!("inspect staged ASAR tree {}", mirror.display()))?;
    ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "staged ASAR directory became a symlink or non-directory: {}",
        target.display()
    );
    let after_links = collect_staged_symlinks(mirror)?;
    ensure!(
        after_links == *expected_links,
        "staged ASAR patch created, removed, or retargeted symlinks: {}",
        target.display()
    );
    Ok(())
}

fn open_root_dir() -> Result<OwnedFd> {
    let c_root = CString::new("/").expect("static root path has no NUL");
    // SAFETY: `c_root` is a valid NUL-terminated string.
    let fd = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("open /");
    }
    // SAFETY: `fd` was just returned as a new open file descriptor by `open`.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open_dir_component(dir: &OwnedFd, name: &OsStr, full_path: &Path) -> Result<OwnedFd> {
    let c_name = CString::new(name.as_bytes()).context("path component contains NUL")?;
    // SAFETY: `dir` is an open directory descriptor and `c_name` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
            return Err(err).with_context(|| {
                format!(
                    "path contains a symlink or non-directory component: {}",
                    full_path.display()
                )
            });
        }
        return Err(err).with_context(|| format!("open directory {}", full_path.display()));
    }
    // SAFETY: `fd` is a newly opened descriptor owned by this process.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open_dir_nofollow(path: &Path) -> Result<OwnedFd> {
    ensure!(
        path.is_absolute(),
        "directory path must be absolute: {}",
        path.display()
    );
    let mut dir = open_root_dir()?;
    for component in path.components() {
        match component {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(name) => {
                dir = open_dir_component(&dir, name, path)?;
            }
            std::path::Component::ParentDir => {
                dir = open_dir_component(&dir, OsStr::new(".."), path)?;
            }
            std::path::Component::Prefix(_) => {
                bail!("unsupported path prefix: {}", path.display());
            }
        }
    }
    Ok(dir)
}

fn open_regular_at(dir: &OwnedFd, name: &OsStr, display_path: &Path) -> Result<fs::File> {
    let c_name = CString::new(name.as_bytes()).context("path component contains NUL")?;
    // SAFETY: `dir` is an open directory descriptor and `c_name` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("open {}", display_path.display()));
    }
    // SAFETY: `fd` is a newly opened descriptor owned by this process.
    let file = unsafe { fs::File::from_raw_fd(fd) };
    let meta = file
        .metadata()
        .with_context(|| format!("stat {}", display_path.display()))?;
    ensure!(
        meta.is_file(),
        "path is not a regular file: {}",
        display_path.display()
    );
    Ok(file)
}

/// Resolve `path` component-by-component from `/` without following symlinks in any
/// component, then validate that the opened file descriptor refers to a regular file.
pub(super) fn open_regular_nofollow(path: &Path) -> Result<fs::File> {
    ensure!(
        path.is_absolute(),
        "file path must be absolute: {}",
        path.display()
    );
    let mut parts: Vec<&OsStr> = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(name) => parts.push(name),
            std::path::Component::ParentDir => parts.push(OsStr::new("..")),
            std::path::Component::Prefix(_) => {
                bail!("unsupported path prefix: {}", path.display());
            }
        }
    }
    let (leaf, parents) = parts
        .split_last()
        .with_context(|| format!("path is not a regular file: {}", path.display()))?;
    let mut dir = open_root_dir()?;
    for comp in parents {
        dir = open_dir_component(&dir, comp, path)?;
    }
    open_regular_at(&dir, leaf, path)
}

fn open_fallback_backup(fallback: &Path) -> Result<fs::File> {
    let resolved = if fallback.is_absolute() {
        fallback.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolve current directory for fallback backup")?
            .join(fallback)
    };
    open_regular_nofollow(&resolved)
}

fn renameat2_raw(
    old_dir: &OwnedFd,
    old_name: &OsStr,
    new_dir: &OwnedFd,
    new_name: &OsStr,
    flags: libc::c_uint,
) -> io::Result<()> {
    let c_old = CString::new(old_name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    let c_new = CString::new(new_name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    // SAFETY: directory descriptors are open and C strings are NUL-terminated.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            old_dir.as_raw_fd(),
            c_old.as_ptr(),
            new_dir.as_raw_fd(),
            c_new.as_ptr(),
            flags,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn unlinkat_raw(dir: &OwnedFd, name: &OsStr) -> io::Result<()> {
    let c_name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    // SAFETY: `dir` is an open directory descriptor and `c_name` is NUL-terminated.
    let rc = unsafe { libc::unlinkat(dir.as_raw_fd(), c_name.as_ptr(), 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn hash_file(file: &mut fs::File) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

fn copy_and_hash(src: &mut fs::File, dst: &mut fs::File) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Ensure a content-addressed backup for `expected_sha` exists in `backup_dir`.
/// Reuses an existing verified regular backup without creating a temporary copy;
/// otherwise streams from `src`, verifies the copied digest matches `expected_sha`,
/// and atomically publishes it.
fn ensure_root_backup_from_file(
    src: &mut fs::File,
    expected_sha: &str,
    backup_dir: &Path,
) -> Result<PathBuf> {
    let backup_dir_fd = open_dir_nofollow(backup_dir)?;
    let backup = backup_dir.join(expected_sha);
    match open_regular_at(&backup_dir_fd, OsStr::new(expected_sha), &backup) {
        Ok(mut existing) => {
            ensure!(
                hash_file(&mut existing)? == expected_sha,
                "existing backup hash mismatch"
            );
            return Ok(backup);
        }
        Err(err)
            if err
                .downcast_ref::<io::Error>()
                .is_some_and(|io_err| io_err.kind() == io::ErrorKind::NotFound) => {}
        Err(err) => {
            return Err(err).context("existing root backup is not a regular file");
        }
    }

    src.seek(SeekFrom::Start(0))?;
    let (temp_path, mut temp_file) = create_temp_file(backup_dir, ".backup")?;
    let mut guard = TempFileGuard::new(temp_path);
    let copied_sha = copy_and_hash(src, &mut temp_file)?;
    ensure!(
        copied_sha == expected_sha,
        "source content changed while creating root backup (expected {expected_sha}, got {copied_sha})"
    );
    temp_file.sync_all()?;
    temp_file.set_permissions(fs::Permissions::from_mode(0o600))?;
    drop(temp_file);

    let temp_name = guard
        .path()
        .file_name()
        .context("temporary backup filename missing")?;
    match renameat2_raw(
        &backup_dir_fd,
        temp_name,
        &backup_dir_fd,
        OsStr::new(expected_sha),
        libc::RENAME_NOREPLACE,
    ) {
        Ok(()) => {
            guard.disarm();
            Ok(backup)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let mut existing = open_regular_at(&backup_dir_fd, OsStr::new(expected_sha), &backup)
                .context("existing root backup is not a regular file")?;
            ensure!(
                hash_file(&mut existing)? == expected_sha,
                "existing backup hash mismatch"
            );
            // Existing verified backup kept; `guard` unlinks temp copy on drop.
            Ok(backup)
        }
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
            ) =>
        {
            fs::rename(guard.path(), &backup)
                .with_context(|| format!("commit root backup {}", backup.display()))?;
            guard.disarm();
            Ok(backup)
        }
        Err(err) => Err(err).with_context(|| format!("commit root backup {}", backup.display())),
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn ensure_root_backup_from_path(target: &Path, backup_dir: &Path) -> Result<(String, PathBuf)> {
    let mut src = open_regular_nofollow(target)?;
    let original_sha = hash_file(&mut src)?;
    let backup = ensure_root_backup_from_file(&mut src, &original_sha, backup_dir)?;
    Ok((original_sha, backup))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    uid: u32,
    gid: u32,
    mode: u32,
}

impl FileIdentity {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            uid: meta.uid(),
            gid: meta.gid(),
            mode: meta.mode(),
        }
    }
}

#[derive(Debug, Clone)]
struct StagedTargetSnapshot {
    metadata: fs::Metadata,
    identity: FileIdentity,
    ctime: i64,
    ctime_nsec: i64,
    original_sha256: String,
    staged_source: Option<PathBuf>,
}

impl StagedTargetSnapshot {
    fn from_parts(
        metadata: fs::Metadata,
        original_sha256: String,
        staged_source: Option<PathBuf>,
    ) -> Self {
        let identity = FileIdentity::from_metadata(&metadata);
        let ctime = metadata.ctime();
        let ctime_nsec = metadata.ctime_nsec();
        Self {
            metadata,
            identity,
            ctime,
            ctime_nsec,
            original_sha256,
            staged_source,
        }
    }

    #[cfg(test)]
    fn from_path(path: &Path) -> Result<Self> {
        let mut file = open_regular_nofollow(path)?;
        let metadata = file.metadata()?;
        let sha = hash_file(&mut file)?;
        Ok(Self::from_parts(metadata, sha, None))
    }

    fn matches_pre_replace(&self, meta: &fs::Metadata) -> bool {
        FileIdentity::from_metadata(meta) == self.identity
            && meta.ctime() == self.ctime
            && meta.ctime_nsec() == self.ctime_nsec
    }

    fn matches_displaced(&self, meta: &fs::Metadata) -> bool {
        // `renameat2(..., RENAME_EXCHANGE)` itself updates ctime on exchanged inodes,
        // so post-exchange checks compare (dev, ino, len, mtime, uid, gid, mode)
        // together with the full SHA-256 digest of the displaced inode.
        FileIdentity::from_metadata(meta) == self.identity
    }
}

#[derive(Debug, Clone)]
struct InstalledTargetSnapshot {
    identity: FileIdentity,
    ctime: Option<(i64, i64)>,
    patched_sha256: String,
}

impl InstalledTargetSnapshot {
    fn matches_pre_rollback(&self, meta: &fs::Metadata) -> bool {
        FileIdentity::from_metadata(meta) == self.identity
            && self
                .ctime
                .is_none_or(|(c, cn)| meta.ctime() == c && meta.ctime_nsec() == cn)
    }

    fn matches_displaced(&self, meta: &fs::Metadata) -> bool {
        // `renameat2(..., RENAME_EXCHANGE)` itself updates ctime on exchanged inodes,
        // so post-exchange checks compare (dev, ino, len, mtime, uid, gid, mode)
        // together with the full SHA-256 digest of the displaced inode.
        FileIdentity::from_metadata(meta) == self.identity
    }
}

#[derive(Clone, Copy)]
enum ExpectedLiveTarget<'a> {
    Staged(&'a StagedTargetSnapshot),
    Installed(&'a InstalledTargetSnapshot),
    Unconditional,
}

struct InstalledTarget {
    target: PathBuf,
    backup_path: PathBuf,
    original_sha256: String,
    installed: InstalledTargetSnapshot,
    original_meta: fs::Metadata,
}

fn rollback_installed_targets(installed: &[InstalledTarget]) -> Vec<String> {
    let mut rollback_errors = Vec::new();
    for prev in installed.iter().rev() {
        let rb = (|| -> Result<()> {
            let backup_file = open_regular_nofollow(&prev.backup_path)?;
            restore_from_file_checked(
                &prev.target,
                backup_file,
                &prev.original_sha256,
                &prev.original_meta,
                ExpectedLiveTarget::Installed(&prev.installed),
            )
        })();
        if let Err(rb_err) = rb {
            rollback_errors.push(format!("{}: {rb_err:#}", prev.target.display()));
        }
    }
    rollback_errors
}

fn record_approval_marker(dir: &Path, diff_hash: &str) -> Result<()> {
    let marker = dir.join(diff_hash);
    let expected_uid = unsafe { libc::geteuid() };
    match fs::symlink_metadata(&marker) {
        Ok(meta)
            if meta.is_file() && !meta.file_type().is_symlink() && meta.uid() == expected_uid =>
        {
            return Ok(());
        }
        Ok(_) => {
            bail!(
                "existing approval marker is not a valid regular file: {}",
                marker.display()
            );
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let (tmp_path, mut tmp_file) = create_temp_file(dir, ".approved")?;
    let mut guard = TempFileGuard::new(tmp_path);
    tmp_file.write_all(b"approved\n")?;
    tmp_file.sync_all()?;
    drop(tmp_file);
    fs::rename(guard.path(), &marker)
        .with_context(|| format!("commit approval marker {}", marker.display()))?;
    guard.disarm();
    Ok(())
}

#[cfg(test)]
fn install_staged_targets(
    targets: &[PathBuf],
    snapshots: &BTreeMap<PathBuf, StagedTargetSnapshot>,
    stage: &Path,
    backup_dir: &Path,
    archive: Option<&str>,
) -> Result<Vec<ApplyFileResult>> {
    install_staged_targets_and_finalize(targets, snapshots, stage, backup_dir, archive, |_| Ok(()))
}

fn install_staged_targets_and_finalize<F>(
    targets: &[PathBuf],
    snapshots: &BTreeMap<PathBuf, StagedTargetSnapshot>,
    stage: &Path,
    backup_dir: &Path,
    archive: Option<&str>,
    finalize: F,
) -> Result<Vec<ApplyFileResult>>
where
    F: FnOnce(&[ApplyFileResult]) -> Result<()>,
{
    let mut results = Vec::with_capacity(targets.len());
    let mut installed: Vec<InstalledTarget> = Vec::new();

    for (idx, target) in targets.iter().enumerate() {
        let step = (|| -> Result<(ApplyFileResult, InstalledTarget)> {
            let snapshot = snapshots
                .get(target)
                .context("staged target snapshot missing")?;
            let mut live_file = open_regular_nofollow(target)?;
            let live_meta = live_file.metadata()?;
            ensure!(
                snapshot.matches_pre_replace(&live_meta),
                "live target metadata changed after staging: {}",
                target.display()
            );
            let live_sha = hash_file(&mut live_file)?;
            ensure!(
                live_sha == snapshot.original_sha256,
                "live target content changed after staging: {}",
                target.display()
            );
            let backup_path = ensure_root_backup_from_file(
                &mut live_file,
                &snapshot.original_sha256,
                backup_dir,
            )?;
            drop(live_file);

            let mirror = stage.join(target.strip_prefix("/")?);
            let patched_path = if archive == Some("asar") {
                let packed = stage.join(format!("packed-{idx}.asar"));
                let template = snapshot
                    .staged_source
                    .as_deref()
                    .unwrap_or(target.as_path());
                asar::pack(&mirror, &packed, template)?;
                packed
            } else {
                mirror
            };
            let installed_snapshot = atomic_install_privileged_from_path_checked(
                target,
                &patched_path,
                &snapshot.metadata,
                ExpectedLiveTarget::Staged(snapshot),
            )?;
            Ok((
                ApplyFileResult {
                    path: target.to_string_lossy().into_owned(),
                    original_sha256: snapshot.original_sha256.clone(),
                    patched_sha256: installed_snapshot.patched_sha256.clone(),
                },
                InstalledTarget {
                    target: target.clone(),
                    backup_path,
                    original_sha256: snapshot.original_sha256.clone(),
                    installed: installed_snapshot,
                    original_meta: snapshot.metadata.clone(),
                },
            ))
        })();

        match step {
            Ok((result, record)) => {
                installed.push(record);
                results.push(result);
            }
            Err(err) => {
                let rollback_errors = rollback_installed_targets(&installed);
                if rollback_errors.is_empty() {
                    return Err(err);
                }
                bail!(
                    "{err:#} (rollback also failed for: {})",
                    rollback_errors.join("; ")
                );
            }
        }
    }

    if let Err(err) = finalize(&results) {
        let rollback_errors = rollback_installed_targets(&installed);
        if rollback_errors.is_empty() {
            return Err(err)
                .context("post-install finalization failed (installed targets rolled back)");
        }
        bail!(
            "post-install finalization failed: {err:#} (rollback also failed for: {})",
            rollback_errors.join("; ")
        );
    }

    Ok(results)
}

fn create_temp_file_at(dir: &OwnedFd, prefix: &str) -> Result<(OsString, fs::File)> {
    let pid = std::process::id();
    let base = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for attempt in 0u64..128 {
        let name = OsString::from(format!("{prefix}-{pid}-{base}-{attempt}"));
        let c_name = CString::new(name.as_bytes()).context("temp filename contains NUL")?;
        // SAFETY: `dir` is an open directory descriptor and `c_name` is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd >= 0 {
            // SAFETY: `fd` is a newly created descriptor owned by this process.
            let file = unsafe { fs::File::from_raw_fd(fd) };
            return Ok((name, file));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::AlreadyExists {
            continue;
        }
        return Err(err).context("create temp file in parent directory");
    }
    bail!("exhausted temporary filenames in target directory")
}

/// Atomically replace a user-writable target while bound to its parent directory
/// descriptor and approved `(dev, ino)` identity.
pub(super) fn write_verified_target_from_path(
    dest: &Path,
    src: &Path,
    mode: u32,
    expected_dev: u64,
    expected_ino: u64,
) -> Result<()> {
    ensure!(
        dest.is_absolute(),
        "approved target must be absolute: {}",
        dest.display()
    );
    let parent = dest.parent().context("approved target has no parent")?;
    let target_name = dest
        .file_name()
        .context("approved target has no filename")?;
    let parent_fd = open_dir_nofollow(parent)?;

    // Verify existing target identity through the pinned parent directory descriptor.
    {
        let live = open_regular_at(&parent_fd, target_name, dest)?;
        let live_meta = live.metadata()?;
        ensure!(
            live_meta.dev() == expected_dev && live_meta.ino() == expected_ino,
            "approved target changed identity before write: {}",
            dest.display()
        );
    }
    ensure!(
        can_write_file(dest) || unsafe { libc::geteuid() } == 0,
        "target requires privileged patch apply: {}",
        dest.display()
    );

    let (temp_name, mut temp_file) = create_temp_file_at(&parent_fd, ".mend-verified")?;
    let write_res: Result<()> = (|| {
        let mut reader = fs::File::open(src).with_context(|| format!("open {}", src.display()))?;
        io::copy(&mut reader, &mut temp_file)
            .with_context(|| format!("copy {} to {}", src.display(), dest.display()))?;
        temp_file.flush()?;
        temp_file.set_permissions(fs::Permissions::from_mode(mode & 0o7777))?;
        temp_file.sync_all()?;
        Ok(())
    })();
    drop(temp_file);
    if let Err(err) = write_res {
        let _ = unlinkat_raw(&parent_fd, &temp_name);
        return Err(err);
    }

    // Re-check approved identity immediately before replacing the entry via `parent_fd`.
    let pre_check = (|| -> Result<()> {
        let live = open_regular_at(&parent_fd, target_name, dest)?;
        let live_meta = live.metadata()?;
        ensure!(
            live_meta.dev() == expected_dev && live_meta.ino() == expected_ino,
            "approved target changed identity before replace: {}",
            dest.display()
        );
        Ok(())
    })();
    if let Err(err) = pre_check {
        let _ = unlinkat_raw(&parent_fd, &temp_name);
        return Err(err);
    }

    match renameat2_raw(
        &parent_fd,
        &temp_name,
        &parent_fd,
        target_name,
        libc::RENAME_EXCHANGE,
    ) {
        Ok(()) => {
            // Confirm the inode swapped out into `temp_name` is the exact approved inode.
            let swapped_matches = open_regular_at(&parent_fd, &temp_name, dest)
                .and_then(|f| Ok(f.metadata()?))
                .is_ok_and(|m| m.dev() == expected_dev && m.ino() == expected_ino);
            if !swapped_matches {
                let _ = renameat2_raw(
                    &parent_fd,
                    target_name,
                    &parent_fd,
                    &temp_name,
                    libc::RENAME_EXCHANGE,
                );
                let _ = unlinkat_raw(&parent_fd, &temp_name);
                bail!(
                    "approved target changed identity during atomic exchange: {}",
                    dest.display()
                );
            }
            let _ = unlinkat_raw(&parent_fd, &temp_name);
            Ok(())
        }
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
            ) =>
        {
            // Filesystem lacks RENAME_EXCHANGE; fall back to plain renameat on the pinned dir fd.
            let res = renameat2_raw(&parent_fd, &temp_name, &parent_fd, target_name, 0)
                .with_context(|| format!("replace {}", dest.display()));
            if res.is_err() {
                let _ = unlinkat_raw(&parent_fd, &temp_name);
            }
            res
        }
        Err(err) => {
            let _ = unlinkat_raw(&parent_fd, &temp_name);
            Err(err).with_context(|| format!("replace {}", dest.display()))
        }
    }
}

pub(super) fn privileged_apply_bytes(
    diff: &[u8],
    allowed: &[String],
    archive: Option<&str>,
    approve: bool,
) -> Result<Vec<ApplyFileResult>> {
    privileged_apply_bytes_with_identities(diff, allowed, archive, approve, &BTreeMap::new())
}

pub(super) fn privileged_apply_bytes_with_identities(
    diff: &[u8],
    allowed: &[String],
    archive: Option<&str>,
    approve: bool,
    expected_identities: &BTreeMap<PathBuf, (u64, u64)>,
) -> Result<Vec<ApplyFileResult>> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "privileged apply requires root"
    );
    let targets = validate_diff_targets(diff, allowed)?;
    for expected_path in expected_identities.keys() {
        ensure!(
            targets.iter().any(|t| t == expected_path),
            "expected identity refers to a path not in diff targets: {}",
            expected_path.display()
        );
    }
    if archive.is_some() {
        ensure!(archive == Some("asar"), "unsupported archive type");
    }
    let mut snapshots = BTreeMap::new();
    let mut pre_apply_asar_links = BTreeMap::new();
    prepare_system_dir()?;
    let work_root = prepare_system_subdir("work")?;
    let stage = TempDirGuard(create_private_temp_dir(&work_root, "apply")?);
    for (idx, target) in targets.iter().enumerate() {
        let _ = validate_privileged_target(target)?;
        let mut src_file = open_regular_nofollow(target)?;
        let src_meta = src_file.metadata()?;
        if let Some(&(expected_dev, expected_ino)) = expected_identities.get(target) {
            ensure!(
                src_meta.dev() == expected_dev && src_meta.ino() == expected_ino,
                "approved target changed identity before privileged apply: {}",
                target.display()
            );
        }
        let mirror = stage.join(target.strip_prefix("/")?);
        let (original_sha, staged_source) = if archive == Some("asar") {
            let source_copy = stage.join(format!("source-{idx}.asar"));
            let mut copy_file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&source_copy)?;
            let sha = copy_and_hash(&mut src_file, &mut copy_file)?;
            drop(copy_file);
            asar::extract(&source_copy, &mirror)?;
            pre_apply_asar_links.insert(target.clone(), collect_staged_symlinks(&mirror)?);
            (sha, Some(source_copy))
        } else {
            fs::create_dir_all(mirror.parent().context("target parent missing")?)?;
            let mut mirror_file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&mirror)?;
            let sha = copy_and_hash(&mut src_file, &mut mirror_file)?;
            (sha, None)
        };
        snapshots.insert(
            target.clone(),
            StagedTargetSnapshot::from_parts(src_meta, original_sha, staged_source),
        );
    }
    run_git_apply(&stage, diff, true)?;
    run_git_apply(&stage, diff, false)?;

    // Verify every staged target BEFORE reading, packing, or installing any target.
    for target in &targets {
        let mirror = stage.join(target.strip_prefix("/")?);
        if archive == Some("asar") {
            let expected_links = pre_apply_asar_links
                .get(target)
                .context("missing pre-apply ASAR symlink snapshot")?;
            verify_staged_asar_tree(&mirror, target, expected_links)?;
        } else {
            verify_staged_regular_file(&mirror, target)?;
        }
    }

    let backup_dir = prepare_system_subdir("backups")?;
    let approval_dir = if approve {
        Some(prepare_system_subdir("approved")?)
    } else {
        None
    };
    let diff_hash = sha256(diff);
    install_staged_targets_and_finalize(&targets, &snapshots, &stage, &backup_dir, archive, |_| {
        if let Some(dir) = approval_dir.as_deref() {
            record_approval_marker(dir, &diff_hash)?;
        }
        Ok(())
    })
}

fn finalize_atomic_install(
    guard: TempFileGuard,
    file: fs::File,
    target: &Path,
    old: &fs::Metadata,
) -> Result<()> {
    finalize_atomic_install_with_hook(
        guard,
        file,
        target,
        old,
        ExpectedLiveTarget::Unconditional,
        || {},
    )?;
    Ok(())
}

fn finalize_atomic_install_checked(
    guard: TempFileGuard,
    file: fs::File,
    target: &Path,
    old: &fs::Metadata,
    expected: ExpectedLiveTarget<'_>,
) -> Result<(FileIdentity, Option<(i64, i64)>)> {
    finalize_atomic_install_with_hook(guard, file, target, old, expected, || {})
}

fn finalize_atomic_install_with_hook<H>(
    guard: TempFileGuard,
    file: fs::File,
    target: &Path,
    old: &fs::Metadata,
    expected: ExpectedLiveTarget<'_>,
    before_exchange: H,
) -> Result<(FileIdentity, Option<(i64, i64)>)>
where
    H: FnOnce(),
{
    finalize_atomic_install_with_ops(
        guard,
        file,
        target,
        old,
        expected,
        before_exchange,
        |dir, old_name, new_name| {
            renameat2_raw(dir, old_name, dir, new_name, libc::RENAME_EXCHANGE)
        },
    )
}

fn finalize_atomic_install_with_ops<H, E>(
    mut guard: TempFileGuard,
    file: fs::File,
    target: &Path,
    old: &fs::Metadata,
    expected: ExpectedLiveTarget<'_>,
    before_exchange: H,
    mut exchange: E,
) -> Result<(FileIdentity, Option<(i64, i64)>)>
where
    H: FnOnce(),
    E: FnMut(&OwnedFd, &OsStr, &OsStr) -> io::Result<()>,
{
    file.sync_all()?;
    // SAFETY: `file` is an open file descriptor owned by this process.
    if unsafe { libc::fchown(file.as_raw_fd(), old.uid(), old.gid()) } != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("chown {}", guard.path().display()));
    }
    file.set_permissions(fs::Permissions::from_mode(old.mode() & 0o7777))?;
    let staged_meta = file.metadata()?;
    let staged_identity = FileIdentity::from_metadata(&staged_meta);
    let staged_dev = staged_meta.dev();
    let staged_ino = staged_meta.ino();
    drop(file);

    if matches!(expected, ExpectedLiveTarget::Unconditional) {
        fs::rename(guard.path(), target)
            .with_context(|| format!("replace {}", target.display()))?;
        guard.disarm();
        return Ok((staged_identity, None));
    }

    let parent = target.parent().context("target has no parent")?;
    let parent_fd = open_dir_nofollow(parent)?;
    let temp_name = guard
        .path()
        .file_name()
        .context("temp filename missing")?
        .to_os_string();
    let target_name = target
        .file_name()
        .context("target filename missing")?
        .to_os_string();

    // Verify live target before exchanging so already-changed targets are never touched.
    {
        let mut live = open_regular_at(&parent_fd, &target_name, target)?;
        let live_meta = live.metadata()?;
        match expected {
            ExpectedLiveTarget::Staged(snapshot) => {
                ensure!(
                    snapshot.matches_pre_replace(&live_meta),
                    "live target metadata changed after staging: {}",
                    target.display()
                );
                let live_sha = hash_file(&mut live)?;
                ensure!(
                    live_sha == snapshot.original_sha256,
                    "live target content changed after staging: {}",
                    target.display()
                );
            }
            ExpectedLiveTarget::Installed(installed) => {
                ensure!(
                    installed.matches_pre_rollback(&live_meta),
                    "rollback conflict: live target metadata changed since this batch installed it: {}",
                    target.display()
                );
                let live_sha = hash_file(&mut live)?;
                ensure!(
                    live_sha == installed.patched_sha256,
                    "rollback conflict: live target changed since this batch installed it (expected {}, found {live_sha})",
                    installed.patched_sha256
                );
            }
            ExpectedLiveTarget::Unconditional => unreachable!(),
        }
    }

    before_exchange();

    match exchange(&parent_fd, &temp_name, &target_name) {
        Ok(()) => {
            // `temp_name` now holds the exact inode that was at `target_name` at the instant
            // of replacement; verify it matches what we intended to replace.
            let verify_displaced = (|| -> Result<()> {
                let mut displaced = open_regular_at(&parent_fd, &temp_name, guard.path())?;
                let displaced_meta = displaced.metadata()?;
                match expected {
                    ExpectedLiveTarget::Staged(snapshot) => {
                        ensure!(
                            snapshot.matches_displaced(&displaced_meta),
                            "live target metadata changed during installation: {}",
                            target.display()
                        );
                        let displaced_sha = hash_file(&mut displaced)?;
                        ensure!(
                            displaced_sha == snapshot.original_sha256,
                            "live target content changed during installation: {}",
                            target.display()
                        );
                    }
                    ExpectedLiveTarget::Installed(installed) => {
                        ensure!(
                            installed.matches_displaced(&displaced_meta),
                            "rollback conflict: live target metadata changed during rollback: {}",
                            target.display()
                        );
                        let displaced_sha = hash_file(&mut displaced)?;
                        ensure!(
                            displaced_sha == installed.patched_sha256,
                            "rollback conflict: live target changed during rollback (expected {}, found {displaced_sha})",
                            installed.patched_sha256
                        );
                    }
                    ExpectedLiveTarget::Unconditional => unreachable!(),
                }
                Ok(())
            })();

            match verify_displaced {
                Ok(()) => {
                    let _ = unlinkat_raw(&parent_fd, &temp_name);
                    guard.disarm();
                    let post_exchange_ctime = open_regular_at(&parent_fd, &target_name, target)
                        .and_then(|f| Ok(f.metadata()?))
                        .ok()
                        .filter(|m| FileIdentity::from_metadata(m) == staged_identity)
                        .map(|m| (m.ctime(), m.ctime_nsec()));
                    Ok((staged_identity, post_exchange_ctime))
                }
                Err(mismatch_err) => {
                    // Concurrent modification detected: swap the displaced revision back if
                    // `target_name` still holds the inode we just installed. Only unlink
                    // `temp_name` after recovery succeeds (or after confirming another
                    // writer already superseded `target_name`); if recovery fails, preserve
                    // `temp_name` on disk and report its path.
                    let preserved_path = guard.path().to_path_buf();
                    match open_regular_at(&parent_fd, &target_name, target)
                        .and_then(|f| Ok(f.metadata()?))
                    {
                        Ok(m) if m.dev() == staged_dev && m.ino() == staged_ino => {
                            match exchange(&parent_fd, &temp_name, &target_name) {
                                Ok(()) => {
                                    let _ = unlinkat_raw(&parent_fd, &temp_name);
                                    guard.disarm();
                                    Err(mismatch_err)
                                }
                                Err(swap_err) => {
                                    guard.disarm();
                                    Err(mismatch_err).with_context(|| {
                                        format!(
                                            "failed to restore displaced target (preserved at {}): {swap_err}",
                                            preserved_path.display()
                                        )
                                    })
                                }
                            }
                        }
                        Ok(_) => {
                            let _ = unlinkat_raw(&parent_fd, &temp_name);
                            guard.disarm();
                            Err(mismatch_err)
                        }
                        Err(inspect_err) => {
                            guard.disarm();
                            Err(mismatch_err).with_context(|| {
                                format!(
                                    "could not inspect target to restore displaced file (preserved at {}): {inspect_err:#}",
                                    preserved_path.display()
                                )
                            })
                        }
                    }
                }
            }
        }
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
            ) =>
        {
            Err(err).with_context(|| {
                format!(
                    "checked atomic replacement via renameat2(RENAME_EXCHANGE) is unsupported for {}",
                    target.display()
                )
            })
        }
        Err(err) => Err(err).with_context(|| format!("replace {}", target.display())),
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn atomic_install_privileged(
    path: &Path,
    data: &[u8],
    old: &fs::Metadata,
) -> Result<()> {
    let parent = path.parent().context("target has no parent")?;
    let (temp_path, mut file) = create_temp_file(parent, ".mend-install")?;
    let guard = TempFileGuard::new(temp_path);
    file.write_all(data)?;
    finalize_atomic_install(guard, file, path, old)
}

#[allow(dead_code)]
pub(super) fn atomic_install_privileged_from_path(
    target: &Path,
    src: &Path,
    old: &fs::Metadata,
) -> Result<()> {
    atomic_install_privileged_from_path_checked(
        target,
        src,
        old,
        ExpectedLiveTarget::Unconditional,
    )?;
    Ok(())
}

fn atomic_install_privileged_from_path_checked(
    target: &Path,
    src: &Path,
    old: &fs::Metadata,
    expected: ExpectedLiveTarget<'_>,
) -> Result<InstalledTargetSnapshot> {
    let parent = target.parent().context("target has no parent")?;
    let mut src_file = fs::File::open(src).with_context(|| format!("open {}", src.display()))?;
    let (temp_path, mut file) = create_temp_file(parent, ".mend-install")?;
    let guard = TempFileGuard::new(temp_path);
    let patched_sha256 = copy_and_hash(&mut src_file, &mut file)?;
    let (identity, ctime) = finalize_atomic_install_checked(guard, file, target, old, expected)?;
    Ok(InstalledTargetSnapshot {
        identity,
        ctime,
        patched_sha256,
    })
}

fn restore_from_file(
    target: &Path,
    src: fs::File,
    expected_hash: &str,
    old: &fs::Metadata,
) -> Result<()> {
    restore_from_file_checked(
        target,
        src,
        expected_hash,
        old,
        ExpectedLiveTarget::Unconditional,
    )
}

fn restore_from_file_checked(
    target: &Path,
    mut src: fs::File,
    expected_hash: &str,
    old: &fs::Metadata,
    expected: ExpectedLiveTarget<'_>,
) -> Result<()> {
    let parent = target.parent().context("target has no parent")?;
    let (temp_path, mut temp_file) = create_temp_file(parent, ".mend-restore")?;
    let guard = TempFileGuard::new(temp_path);
    let actual_hash = copy_and_hash(&mut src, &mut temp_file)?;
    ensure!(actual_hash == expected_hash, "backup hash mismatch");
    finalize_atomic_install_checked(guard, temp_file, target, old, expected)?;
    Ok(())
}

fn parse_expect_identities(specs: &[String]) -> Result<BTreeMap<PathBuf, (u64, u64)>> {
    let mut map = BTreeMap::new();
    for spec in specs {
        let (dev_s, rest) = spec
            .split_once(':')
            .with_context(|| format!("--expect-identity must be DEV:INO:PATH: {spec}"))?;
        let (ino_s, path_s) = rest
            .split_once(':')
            .with_context(|| format!("--expect-identity must be DEV:INO:PATH: {spec}"))?;
        let dev: u64 = dev_s
            .parse()
            .with_context(|| format!("invalid device in --expect-identity: {spec}"))?;
        let ino: u64 = ino_s
            .parse()
            .with_context(|| format!("invalid inode in --expect-identity: {spec}"))?;
        let path = PathBuf::from(path_s);
        ensure!(
            path.is_absolute(),
            "--expect-identity path must be absolute: {spec}"
        );
        ensure!(
            map.insert(path.clone(), (dev, ino)).is_none(),
            "duplicate --expect-identity for {}",
            path.display()
        );
    }
    Ok(map)
}

pub(crate) fn privileged_apply(
    diff_path: Option<&str>,
    targets: &[String],
    expect_identities: &[String],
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
    let expected = parse_expect_identities(expect_identities)?;
    let bytes = fs::read(diff_path.context("--diff is required")?)?;
    let results =
        privileged_apply_bytes_with_identities(&bytes, targets, archive, true, &expected)?;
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
    let backup_dir = prepare_system_subdir("backups")?;
    let backup_dir_fd = open_dir_nofollow(&backup_dir)?;
    let backup = backup_dir.join(hash);
    let src_file = match open_regular_at(&backup_dir_fd, OsStr::new(hash), &backup) {
        Ok(file) => file,
        Err(err)
            if err
                .downcast_ref::<io::Error>()
                .is_some_and(|io_err| io_err.kind() == io::ErrorKind::NotFound) =>
        {
            let fallback =
                fallback.context("root backup is missing and no user backup was provided")?;
            open_fallback_backup(fallback)?
        }
        Err(err) => return Err(err),
    };
    restore_from_file(target, src_file, hash, &metadata)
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

    #[test]
    fn diff_validation_rejects_rename_copy_and_binary_directives() {
        let allowed = vec!["/usr/bin/allowed".to_owned()];

        let rename_diff = b"diff --git a/usr/bin/allowed b/usr/bin/allowed\n\
rename from usr/bin/allowed\n\
rename to etc/cron.d/pwn\n\
--- a/usr/bin/allowed\n\
+++ b/usr/bin/allowed\n";
        assert!(validate_diff_targets(rename_diff, &allowed).is_err());

        let rename_to_only =
            b"rename to /etc/shadow\n--- a/usr/bin/allowed\n+++ b/usr/bin/allowed\n";
        assert!(validate_diff_targets(rename_to_only, &allowed).is_err());

        let copy_diff = b"diff --git a/usr/bin/allowed b/usr/bin/allowed\n\
copy from usr/bin/allowed\n\
copy to etc/cron.d/pwn\n\
--- a/usr/bin/allowed\n\
+++ b/usr/bin/allowed\n";
        assert!(validate_diff_targets(copy_diff, &allowed).is_err());

        let copy_to_only = b"copy to /etc/shadow\n--- a/usr/bin/allowed\n+++ b/usr/bin/allowed\n";
        assert!(validate_diff_targets(copy_to_only, &allowed).is_err());

        let git_binary = b"diff --git a/usr/bin/allowed b/usr/bin/allowed\n\
GIT binary patch\n\
literal 4\n\
LcmZQzU|<0R00031\n\
--- a/usr/bin/allowed\n\
+++ b/usr/bin/allowed\n";
        assert!(validate_diff_targets(git_binary, &allowed).is_err());

        let binary_files = b"Binary files a/usr/bin/allowed and b/usr/bin/allowed differ\n\
--- a/usr/bin/allowed\n\
+++ b/usr/bin/allowed\n";
        assert!(validate_diff_targets(binary_files, &allowed).is_err());
    }

    #[test]
    fn diff_validation_accepts_tab_timestamped_headers() {
        let diff = b"--- a/usr/bin/allowed\t2026-01-01 00:00:00.000000000 +0000\n\
+++ b/usr/bin/allowed\t2026-01-01 00:00:01.000000000 +0000\n\
@@ -1 +1 @@\n\
-old\n\
+new\n";
        let allowed = vec!["/usr/bin/allowed".to_owned()];
        let targets = validate_diff_targets(diff, &allowed).unwrap();
        assert_eq!(targets, vec![PathBuf::from("/usr/bin/allowed")]);
    }

    #[test]
    fn temp_dir_guard_cleans_up_on_drop() {
        let root = tempfile::tempdir().unwrap();
        let guarded_path = {
            let dir = create_private_temp_dir(root.path(), "guard").unwrap();
            let guard = TempDirGuard(dir);
            fs::write(guard.join("payload"), b"data").unwrap();
            assert!(guard.is_dir());
            guard.to_path_buf()
        };
        assert!(!guarded_path.exists());
    }

    #[test]
    fn create_user_temp_file_sets_private_mode_and_owner() {
        let root = tempfile::tempdir().unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let (path, mut file) = create_user_temp_file(root.path(), "record", uid, gid).unwrap();
        file.write_all(b"secret").unwrap();
        drop(file);

        let meta = fs::symlink_metadata(&path).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert_eq!(meta.uid(), uid);
        assert_eq!(meta.gid(), gid);
    }

    #[test]
    fn diff_validation_rejects_symlink_and_unexpected_file_modes() {
        let allowed = vec!["/usr/bin/allowed".to_owned()];

        for mode_line in [
            "new file mode 120000",
            "old mode 120000",
            "new mode 120000",
            "deleted file mode 120000",
            "new file mode 120777",
            "new mode 104755",
            "index 0000000..1111111 120000",
        ] {
            let diff = format!(
                "diff --git a/usr/bin/allowed b/usr/bin/allowed\n\
                 {mode_line}\n\
                 --- a/usr/bin/allowed\n\
                 +++ b/usr/bin/allowed\n\
                 @@ -1 +1 @@\n\
                 -old\n\
                 +new\n"
            );
            assert!(
                validate_diff_targets(diff.as_bytes(), &allowed).is_err(),
                "expected mode line {mode_line:?} to be rejected"
            );
        }

        // Standard regular file modes remain accepted.
        let normal_mode_diff = b"diff --git a/usr/bin/allowed b/usr/bin/allowed\n\
old mode 100644\n\
new mode 100755\n\
index 1111111..2222222 100755\n\
--- a/usr/bin/allowed\n\
+++ b/usr/bin/allowed\n\
@@ -1 +1 @@\n\
-old\n\
+new\n";
        assert_eq!(
            validate_diff_targets(normal_mode_diff, &allowed).unwrap(),
            vec![PathBuf::from("/usr/bin/allowed")]
        );
    }

    #[test]
    fn diff_validation_rejects_non_ab_prefixes_and_unallowed_git_headers() {
        let allowed = vec!["/usr/bin/allowed".to_owned()];

        let bad_minus_prefix = b"--- x/usr/bin/allowed\n\
+++ b/usr/bin/allowed\n\
@@ -1 +1 @@\n\
-old\n\
+new\n";
        assert!(validate_diff_targets(bad_minus_prefix, &allowed).is_err());

        let bad_plus_prefix = b"--- a/usr/bin/allowed\n\
+++ y/usr/bin/allowed\n\
@@ -1 +1 @@\n\
-old\n\
+new\n";
        assert!(validate_diff_targets(bad_plus_prefix, &allowed).is_err());

        let bad_git_header_only = b"diff --git a/etc/cron.d/pwn b/etc/cron.d/pwn\n\
new file mode 100644\n\
index 0000000..e69de29\n";
        assert!(validate_diff_targets(bad_git_header_only, &allowed).is_err());

        let bad_git_right = b"diff --git a/usr/bin/allowed b/etc/shadow\n\
--- a/usr/bin/allowed\n\
+++ b/usr/bin/allowed\n\
@@ -1 +1 @@\n\
-old\n\
+new\n";
        assert!(validate_diff_targets(bad_git_right, &allowed).is_err());
    }

    #[test]
    fn diff_validation_rejects_c_quoted_and_escaped_paths() {
        let allowed = vec!["/usr/bin/allowed".to_owned()];

        for diff in [
            b"--- \"a/usr/bin/allowed\"\n+++ b/usr/bin/allowed\n@@ -1 +1 @@\n-a\n+b\n".as_slice(),
            b"--- a/usr/bin/allowed\n+++ \"b/usr/bin/allowed\"\n@@ -1 +1 @@\n-a\n+b\n".as_slice(),
            b"diff --git \"a/usr/bin/allowed\" \"b/usr/bin/allowed\"\n--- a/usr/bin/allowed\n+++ b/usr/bin/allowed\n@@ -1 +1 @@\n-a\n+b\n".as_slice(),
            b"--- a/usr/bin/allowed\\nfoo\n+++ b/usr/bin/allowed\n@@ -1 +1 @@\n-a\n+b\n".as_slice(),
        ] {
            assert!(
                validate_diff_targets(diff, &allowed).is_err(),
                "expected C-quoted/escaped diff to be rejected: {}",
                String::from_utf8_lossy(diff)
            );
        }
    }

    #[test]
    fn diff_validation_ignores_header_like_lines_inside_hunk_bodies() {
        let allowed = vec!["/usr/bin/allowed".to_owned()];
        // Deleting `-- a/etc/shadow` becomes `--- a/etc/shadow`, and adding
        // `++ b/etc/shadow` becomes `+++ b/etc/shadow` inside the hunk body.
        let diff = concat!(
            "--- a/usr/bin/allowed\n",
            "+++ b/usr/bin/allowed\n",
            "@@ -1,3 +1,3 @@\n",
            "--- a/etc/shadow\n",
            "+++ b/etc/shadow\n",
            " context\n",
            "-new file mode 120000\n",
            "+rename to /etc/cron.d/pwn\n",
            "\\ No newline at end of file\n",
        )
        .as_bytes();
        let targets = validate_diff_targets(diff, &allowed).unwrap();
        assert_eq!(targets, vec![PathBuf::from("/usr/bin/allowed")]);
    }

    #[test]
    fn safe_git_apply_and_post_apply_symlink_verification_work() {
        let root = tempfile::tempdir().unwrap();
        let stage = root.path().join("stage");
        let staged_file = stage.join("usr/bin/demo");
        fs::create_dir_all(staged_file.parent().unwrap()).unwrap();
        fs::write(&staged_file, "old\n").unwrap();

        let diff = b"--- a/usr/bin/demo\n+++ b/usr/bin/demo\n@@ -1 +1 @@\n-old\n+new\n";
        run_git_apply(&stage, diff, true).unwrap();
        run_git_apply(&stage, diff, false).unwrap();
        assert_eq!(fs::read_to_string(&staged_file).unwrap(), "new\n");
        verify_staged_regular_file(&staged_file, Path::new("/usr/bin/demo")).unwrap();

        // Replacing staged file with symlink must fail verification.
        fs::remove_file(&staged_file).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &staged_file).unwrap();
        assert!(verify_staged_regular_file(&staged_file, Path::new("/usr/bin/demo")).is_err());

        // ASAR staged tree verification rejects newly added or retargeted symlinks.
        let asar_dir = stage.join("usr/lib/app.asar");
        fs::create_dir_all(&asar_dir).unwrap();
        fs::write(asar_dir.join("main.js"), "ok\n").unwrap();
        std::os::unix::fs::symlink("main.js", asar_dir.join("link.js")).unwrap();
        let before = collect_staged_symlinks(&asar_dir).unwrap();
        verify_staged_asar_tree(&asar_dir, Path::new("/usr/lib/app.asar"), &before).unwrap();

        // Retarget existing symlink -> rejected.
        fs::remove_file(asar_dir.join("link.js")).unwrap();
        std::os::unix::fs::symlink("/etc/shadow", asar_dir.join("link.js")).unwrap();
        assert!(
            verify_staged_asar_tree(&asar_dir, Path::new("/usr/lib/app.asar"), &before).is_err()
        );

        // Restore original symlink, add a new symlink -> rejected.
        fs::remove_file(asar_dir.join("link.js")).unwrap();
        std::os::unix::fs::symlink("main.js", asar_dir.join("link.js")).unwrap();
        std::os::unix::fs::symlink("main.js", asar_dir.join("extra-link.js")).unwrap();
        assert!(
            verify_staged_asar_tree(&asar_dir, Path::new("/usr/lib/app.asar"), &before).is_err()
        );
    }

    #[test]
    fn multi_file_install_rolls_back_earlier_targets_on_failure() {
        let root = tempfile::tempdir().unwrap();
        let target_dir = root.path().join("targets");
        let backup_dir = root.path().join("backups");
        let stage = root.path().join("stage");
        fs::create_dir_all(&target_dir).unwrap();
        fs::create_dir_all(&backup_dir).unwrap();

        let target0 = target_dir.join("first.txt");
        let target1 = target_dir.join("second.txt");
        fs::write(&target0, b"original-0\n").unwrap();
        fs::set_permissions(&target0, fs::Permissions::from_mode(0o640)).unwrap();
        fs::write(&target1, b"original-1\n").unwrap();

        let mut snapshots = BTreeMap::new();
        snapshots.insert(
            target0.clone(),
            StagedTargetSnapshot::from_path(&target0).unwrap(),
        );
        snapshots.insert(
            target1.clone(),
            StagedTargetSnapshot::from_path(&target1).unwrap(),
        );

        // Stage ONLY target0; omit target1's staged mirror so target1 fails AFTER target0 installs.
        let mirror0 = stage.join(target0.strip_prefix("/").unwrap());
        let mirror1 = stage.join(target1.strip_prefix("/").unwrap());
        fs::create_dir_all(mirror0.parent().unwrap()).unwrap();
        fs::write(&mirror0, b"patched-0\n").unwrap();

        let err = install_staged_targets(
            &[target0.clone(), target1.clone()],
            &snapshots,
            &stage,
            &backup_dir,
            None,
        )
        .unwrap_err();
        let err_msg = format!("{err:#}");
        assert!(
            err_msg.contains(&mirror1.display().to_string()),
            "expected error to identify missing second staged file {}, got: {err_msg}",
            mirror1.display()
        );
        assert!(
            !err_msg.contains("rollback also failed"),
            "unexpected rollback failure: {err_msg}"
        );

        // target0 must be rolled back to its original contents and permissions.
        assert_eq!(fs::read(&target0).unwrap(), b"original-0\n");
        assert_eq!(fs::metadata(&target0).unwrap().mode() & 0o7777, 0o640);
        assert_eq!(fs::read(&target1).unwrap(), b"original-1\n");
    }

    #[test]
    fn open_regular_nofollow_rejects_symlinks_and_fifos_without_blocking() {
        let root = tempfile::tempdir().unwrap();
        let regular = root.path().join("ok.bin");
        fs::write(&regular, b"hello").unwrap();
        assert!(open_regular_nofollow(&regular).is_ok());

        let link = root.path().join("link.bin");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        assert!(open_regular_nofollow(&link).is_err());

        let fifo = root.path().join("pipe.fifo");
        let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: valid NUL-terminated path and mode.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(open_regular_nofollow(&fifo).is_err());
    }

    #[test]
    fn streaming_backup_and_atomic_install_clean_up_temp_files() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("target.bin");
        let backup_dir = root.path().join("backups");
        fs::create_dir_all(&backup_dir).unwrap();
        fs::write(&target, b"original data").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();

        let (sha, backup_path) = ensure_root_backup_from_path(&target, &backup_dir).unwrap();
        assert_eq!(sha, sha256(b"original data"));
        assert_eq!(fs::read(&backup_path).unwrap(), b"original data");
        assert_eq!(fs::metadata(&backup_path).unwrap().mode() & 0o7777, 0o600);
        // Only the committed backup exists in backup_dir (no leftover temp files).
        assert_eq!(fs::read_dir(&backup_dir).unwrap().count(), 1);

        // Corrupt backup is detected on subsequent backup checks.
        fs::write(&backup_path, b"corrupted").unwrap();
        assert!(ensure_root_backup_from_path(&target, &backup_dir).is_err());
        // Temp file created during failed check must be cleaned up.
        assert_eq!(fs::read_dir(&backup_dir).unwrap().count(), 1);

        // Atomic install preserves mode and replaces content cleanly.
        let old_meta = fs::symlink_metadata(&target).unwrap();
        atomic_install_privileged(&target, b"new data", &old_meta).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new data");
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o7777, 0o644);
    }

    #[test]
    fn ensure_root_backup_reuses_valid_backup_without_temp_copy_and_checks_digest() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("target.bin");
        let backup_dir = root.path().join("backups");
        fs::create_dir_all(&backup_dir).unwrap();
        fs::write(&target, b"original payload").unwrap();

        let (sha, backup_path) = ensure_root_backup_from_path(&target, &backup_dir).unwrap();
        let backup_ino = fs::symlink_metadata(&backup_path).unwrap().ino();

        // Set `backup_dir` mtime far in the past; if reuse creates & deletes a temp file,
        // the kernel updates `backup_dir`'s mtime to now.
        let past_ts = libc::timespec {
            tv_sec: 1_000_000_000,
            tv_nsec: 0,
        };
        let times = [past_ts, past_ts];
        let c_dir = CString::new(backup_dir.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid NUL-terminated path and two valid timespecs.
        assert_eq!(
            unsafe { libc::utimensat(libc::AT_FDCWD, c_dir.as_ptr(), times.as_ptr(), 0) },
            0
        );
        let dir_mtime_before = fs::symlink_metadata(&backup_dir).unwrap().mtime();

        let (sha2, backup_path2) = ensure_root_backup_from_path(&target, &backup_dir).unwrap();
        assert_eq!(sha2, sha);
        assert_eq!(backup_path2, backup_path);
        assert_eq!(
            fs::symlink_metadata(&backup_path2).unwrap().ino(),
            backup_ino
        );
        assert_eq!(
            fs::symlink_metadata(&backup_dir).unwrap().mtime(),
            dir_mtime_before,
            "reusing existing verified backup must not create temporary files in backup_dir"
        );

        // Digest mismatch while copying must fail before publishing a new backup.
        let wrong_sha = "f".repeat(64);
        let mut src = open_regular_nofollow(&target).unwrap();
        let err = ensure_root_backup_from_file(&mut src, &wrong_sha, &backup_dir).unwrap_err();
        assert!(
            err.to_string()
                .contains("changed while creating root backup"),
            "unexpected error: {err:#}"
        );
        assert!(!backup_dir.join(&wrong_sha).exists());
        assert_eq!(fs::read_dir(&backup_dir).unwrap().count(), 1);

        // Symlinked existing backup must be rejected without writing a temp copy.
        let link_sha = "e".repeat(64);
        std::os::unix::fs::symlink(&target, backup_dir.join(&link_sha)).unwrap();
        let mut src2 = open_regular_nofollow(&target).unwrap();
        assert!(ensure_root_backup_from_file(&mut src2, &link_sha, &backup_dir).is_err());
    }

    #[test]
    fn diff_validation_requires_both_file_headers_before_hunks_and_allows_git_metadata_only() {
        let allowed = vec!["/usr/bin/allowed".to_owned(), "/usr/bin/second".to_owned()];

        // Missing both --- and +++ after diff --git before hunk -> rejected.
        let git_then_hunk = b"diff --git a/usr/bin/allowed b/usr/bin/allowed\n\
@@ -1 +1 @@\n\
-old\n\
+new\n";
        assert!(validate_diff_targets(git_then_hunk, &allowed).is_err());

        // Missing +++ before hunk -> rejected.
        let only_minus = b"--- a/usr/bin/allowed\n\
@@ -1 +1 @@\n\
-old\n\
+new\n";
        assert!(validate_diff_targets(only_minus, &allowed).is_err());

        // Missing --- before +++ -> rejected.
        let only_plus = b"+++ b/usr/bin/allowed\n\
@@ -1 +1 @@\n\
-old\n\
+new\n";
        assert!(validate_diff_targets(only_plus, &allowed).is_err());

        // Second file section missing +++ after a valid first section -> rejected.
        let second_missing_plus = b"--- a/usr/bin/allowed\n\
+++ b/usr/bin/allowed\n\
@@ -1 +1 @@\n\
-old\n\
+new\n\
--- a/usr/bin/second\n\
@@ -1 +1 @@\n\
-a\n\
+b\n";
        assert!(validate_diff_targets(second_missing_plus, &allowed).is_err());

        // Second file section with only diff --git before hunk -> rejected.
        let second_git_only_hunk = b"--- a/usr/bin/allowed\n\
+++ b/usr/bin/allowed\n\
@@ -1 +1 @@\n\
-old\n\
+new\n\
diff --git a/usr/bin/second b/usr/bin/second\n\
@@ -1 +1 @@\n\
-a\n\
+b\n";
        assert!(validate_diff_targets(second_git_only_hunk, &allowed).is_err());

        // Trailing unpaired --- at EOF -> rejected.
        let trailing_minus = b"--- a/usr/bin/allowed\n";
        assert!(validate_diff_targets(trailing_minus, &allowed).is_err());

        // Supported Git metadata-only sections (mode-only & empty new file) remain valid.
        let mode_only = b"diff --git a/usr/bin/allowed b/usr/bin/allowed\n\
old mode 100644\n\
new mode 100755\n";
        assert_eq!(
            validate_diff_targets(mode_only, &allowed).unwrap(),
            vec![PathBuf::from("/usr/bin/allowed")]
        );
        let empty_new_file = b"diff --git a/usr/bin/allowed b/usr/bin/allowed\n\
new file mode 100644\n\
index 0000000..e69de29\n";
        assert_eq!(
            validate_diff_targets(empty_new_file, &allowed).unwrap(),
            vec![PathBuf::from("/usr/bin/allowed")]
        );

        // Multiple hunks under a single valid header pair remain valid.
        let multi_hunk = b"--- a/usr/bin/allowed\t2026-01-01 00:00:00 +0000\n\
+++ b/usr/bin/allowed\t2026-01-01 00:00:01 +0000\n\
@@ -1 +1 @@\n\
-a\n\
+b\n\
@@ -5 +5 @@\n\
-c\n\
+d\n";
        assert_eq!(
            validate_diff_targets(multi_hunk, &allowed).unwrap(),
            vec![PathBuf::from("/usr/bin/allowed")]
        );
    }

    #[test]
    fn install_rejects_live_target_changed_after_staging_and_during_exchange() {
        let root = tempfile::tempdir().unwrap();
        let target_dir = root.path().join("targets");
        let backup_dir = root.path().join("backups");
        let stage = root.path().join("stage");
        fs::create_dir_all(&target_dir).unwrap();
        fs::create_dir_all(&backup_dir).unwrap();

        let target = target_dir.join("app.js");
        fs::write(&target, b"v1\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();

        let mirror = stage.join(target.strip_prefix("/").unwrap());
        fs::create_dir_all(mirror.parent().unwrap()).unwrap();
        fs::write(&mirror, b"v1-patched\n").unwrap();

        // 1. Live target content changed after staging -> rejected; v2 preserved.
        let mut snapshots = BTreeMap::new();
        snapshots.insert(
            target.clone(),
            StagedTargetSnapshot::from_path(&target).unwrap(),
        );
        fs::write(&target, b"v2-upstream\n").unwrap();
        let err = install_staged_targets(
            std::slice::from_ref(&target),
            &snapshots,
            &stage,
            &backup_dir,
            None,
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("changed after staging"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read(&target).unwrap(), b"v2-upstream\n");

        // 2. Live target metadata (mode) changed after staging -> rejected.
        fs::write(&target, b"v1\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        snapshots.insert(
            target.clone(),
            StagedTargetSnapshot::from_path(&target).unwrap(),
        );
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let err = install_staged_targets(
            std::slice::from_ref(&target),
            &snapshots,
            &stage,
            &backup_dir,
            None,
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("changed after staging"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read(&target).unwrap(), b"v1\n");

        // 3. Concurrent replacement right before RENAME_EXCHANGE -> detected on displaced inode
        //    and the concurrent update is restored back to `target`.
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let snapshot = StagedTargetSnapshot::from_path(&target).unwrap();
        let (temp_path, mut temp_file) = create_temp_file(&target_dir, ".mend-install").unwrap();
        temp_file.write_all(b"v1-patched\n").unwrap();
        let guard = TempFileGuard::new(temp_path);
        let concurrent_target = target.clone();
        let err = finalize_atomic_install_with_hook(
            guard,
            temp_file,
            &target,
            &snapshot.metadata,
            ExpectedLiveTarget::Staged(&snapshot),
            move || {
                // Atomically replace target with v3 right before exchange.
                let tmp = concurrent_target.with_extension("v3");
                fs::write(&tmp, b"v3-concurrent\n").unwrap();
                fs::rename(&tmp, &concurrent_target).unwrap();
            },
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("changed during installation"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read(&target).unwrap(), b"v3-concurrent\n");
        assert_eq!(fs::read_dir(&target_dir).unwrap().count(), 1);

        // 4. Unchanged target installs cleanly without restaging.
        fs::write(&target, b"v1\n").unwrap();
        snapshots.insert(
            target.clone(),
            StagedTargetSnapshot::from_path(&target).unwrap(),
        );
        let results = install_staged_targets(
            std::slice::from_ref(&target),
            &snapshots,
            &stage,
            &backup_dir,
            None,
        )
        .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].original_sha256, sha256(b"v1\n"));
        assert_eq!(results[0].patched_sha256, sha256(b"v1-patched\n"));
        assert_eq!(fs::read(&target).unwrap(), b"v1-patched\n");
    }

    #[test]
    fn approval_failure_rolls_back_installed_targets_while_success_preserves_results() {
        let root = tempfile::tempdir().unwrap();
        let target_dir = root.path().join("targets");
        let backup_dir = root.path().join("backups");
        let approved_dir = root.path().join("approved");
        let stage = root.path().join("stage");
        fs::create_dir_all(&target_dir).unwrap();
        fs::create_dir_all(&backup_dir).unwrap();
        fs::create_dir_all(&approved_dir).unwrap();

        let target = target_dir.join("app.js");
        fs::write(&target, b"orig\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();

        let mirror = stage.join(target.strip_prefix("/").unwrap());
        fs::create_dir_all(mirror.parent().unwrap()).unwrap();
        fs::write(&mirror, b"patched\n").unwrap();

        let diff_hash = sha256(b"demo diff");
        let mut snapshots = BTreeMap::new();
        snapshots.insert(
            target.clone(),
            StagedTargetSnapshot::from_path(&target).unwrap(),
        );

        // 1. Approval failure (non-file collision at marker path) rolls back target cleanly.
        fs::create_dir_all(approved_dir.join(&diff_hash)).unwrap();
        let err = install_staged_targets_and_finalize(
            std::slice::from_ref(&target),
            &snapshots,
            &stage,
            &backup_dir,
            None,
            |_| record_approval_marker(&approved_dir, &diff_hash),
        )
        .unwrap_err();
        let err_msg = format!("{err:#}");
        assert!(
            err_msg.contains("installed targets rolled back"),
            "unexpected error: {err_msg}"
        );
        assert_eq!(fs::read(&target).unwrap(), b"orig\n");
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o7777, 0o640);

        // 2. Clearing the blocker lets approval succeed and returns the normal apply results.
        fs::remove_dir_all(approved_dir.join(&diff_hash)).unwrap();
        snapshots.insert(
            target.clone(),
            StagedTargetSnapshot::from_path(&target).unwrap(),
        );
        let results = install_staged_targets_and_finalize(
            std::slice::from_ref(&target),
            &snapshots,
            &stage,
            &backup_dir,
            None,
            |_| record_approval_marker(&approved_dir, &diff_hash),
        )
        .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].original_sha256, sha256(b"orig\n"));
        assert_eq!(results[0].patched_sha256, sha256(b"patched\n"));
        assert_eq!(fs::read(&target).unwrap(), b"patched\n");
        assert_eq!(
            fs::read(approved_dir.join(&diff_hash)).unwrap(),
            b"approved\n"
        );
    }

    #[test]
    fn rollback_reports_conflict_and_preserves_package_update_on_earlier_target() {
        let root = tempfile::tempdir().unwrap();
        let target_dir = root.path().join("targets");
        let backup_dir = root.path().join("backups");
        let stage = root.path().join("stage");
        fs::create_dir_all(&target_dir).unwrap();
        fs::create_dir_all(&backup_dir).unwrap();

        let target0 = target_dir.join("first.txt");
        let target1 = target_dir.join("second.txt");
        fs::write(&target0, b"orig-0\n").unwrap();
        fs::write(&target1, b"orig-1\n").unwrap();

        let mirror0 = stage.join(target0.strip_prefix("/").unwrap());
        let mirror1 = stage.join(target1.strip_prefix("/").unwrap());
        fs::create_dir_all(mirror0.parent().unwrap()).unwrap();
        fs::write(&mirror0, b"patched-0\n").unwrap();
        fs::write(&mirror1, b"patched-1\n").unwrap();

        let mut snapshots = BTreeMap::new();
        snapshots.insert(
            target0.clone(),
            StagedTargetSnapshot::from_path(&target0).unwrap(),
        );
        snapshots.insert(
            target1.clone(),
            StagedTargetSnapshot::from_path(&target1).unwrap(),
        );

        // Simulate a package update replacing `target1` after both targets installed, then
        // finalization fails and triggers rollback over both earlier targets.
        let target1_for_update = target1.clone();
        let err = install_staged_targets_and_finalize(
            &[target0.clone(), target1.clone()],
            &snapshots,
            &stage,
            &backup_dir,
            None,
            move |_| {
                fs::write(&target1_for_update, b"pkg-update-1\n").unwrap();
                bail!("simulated later failure");
            },
        )
        .unwrap_err();
        let err_msg = format!("{err:#}");
        assert!(
            err_msg.contains("rollback also failed"),
            "expected rollback failure summary: {err_msg}"
        );
        assert!(
            err_msg.contains("rollback conflict"),
            "expected rollback conflict error: {err_msg}"
        );
        assert!(
            err_msg.contains(&target1.display().to_string()),
            "expected conflicting target path in error: {err_msg}"
        );

        // target1's package update must NOT be overwritten; target0 (still matching patched-0)
        // must still be rolled back cleanly.
        assert_eq!(fs::read(&target1).unwrap(), b"pkg-update-1\n");
        assert_eq!(fs::read(&target0).unwrap(), b"orig-0\n");
    }

    #[test]
    fn fallback_resolution_supports_relative_paths_and_rejects_intermediate_symlinks() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let real_dir = root.path().join("real");
        fs::create_dir_all(&real_dir).unwrap();
        let backup = real_dir.join("backup.bin");
        fs::write(&backup, b"trusted backup bytes").unwrap();
        let expected_sha = sha256(b"trusted backup bytes");

        // Symlink in an intermediate directory component must be rejected.
        let link_dir = root.path().join("link_dir");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
        assert!(open_regular_nofollow(&link_dir.join("backup.bin")).is_err());

        // Relative fallback path resolves against CWD, enforces no-symlink on all components,
        // and verifies digest using the same opened descriptor.
        let prev_cwd = std::env::current_dir().unwrap();
        std::env::set_current_dir(root.path()).unwrap();
        let rel_ok = open_fallback_backup(Path::new("real/backup.bin"));
        let rel_dot_ok = open_fallback_backup(Path::new("./real/backup.bin"));
        let rel_symlink_dir = open_fallback_backup(Path::new("link_dir/backup.bin"));
        std::env::set_current_dir(&prev_cwd).unwrap();

        assert!(rel_symlink_dir.is_err());
        let mut f1 = rel_ok.unwrap();
        assert_eq!(hash_file(&mut f1).unwrap(), expected_sha);

        // Restore using the opened descriptor from relative fallback verifies digest cleanly
        // and rejects a digest mismatch without modifying the target.
        let target = root.path().join("target.bin");
        fs::write(&target, b"modified").unwrap();
        let target_meta = fs::symlink_metadata(&target).unwrap();
        let wrong_sha = "0".repeat(64);
        let prev_cwd = std::env::current_dir().unwrap();
        std::env::set_current_dir(root.path()).unwrap();
        let rel_for_bad_digest = open_fallback_backup(Path::new("real/backup.bin")).unwrap();
        std::env::set_current_dir(&prev_cwd).unwrap();
        assert!(restore_from_file(&target, rel_for_bad_digest, &wrong_sha, &target_meta).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"modified");

        restore_from_file(&target, rel_dot_ok.unwrap(), &expected_sha, &target_meta).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"trusted backup bytes");
    }

    #[test]
    fn safe_git_apply_ignores_parent_repo_and_host_config_and_preserves_whitespace() {
        let root = tempfile::tempdir().unwrap();
        // Initialize a hostile parent git repository above `stage`.
        let init = Command::new("git")
            .args(["init", "-q"])
            .arg(root.path())
            .status()
            .unwrap();
        assert!(init.success());
        for (key, val) in [("apply.whitespace", "error-all"), ("core.autocrlf", "true")] {
            let cfg = Command::new("git")
                .args(["-C"])
                .arg(root.path())
                .args(["config", key, val])
                .status()
                .unwrap();
            assert!(cfg.success());
        }

        let stage = root.path().join("stage");
        let staged_file = stage.join("usr/bin/demo");
        fs::create_dir_all(staged_file.parent().unwrap()).unwrap();
        fs::write(&staged_file, b"old\n").unwrap();

        // safe_git_command must NOT discover the parent repository above `stage`.
        let probe = safe_git_command(&stage)
            .args(["rev-parse", "--git-dir"])
            .current_dir(&stage)
            .output()
            .unwrap();
        assert!(
            !probe.status.success(),
            "safe_git_command must not discover parent git repo: {}",
            String::from_utf8_lossy(&probe.stdout)
        );

        // Diff with intentional trailing whitespace must apply cleanly and preserve exact bytes.
        let diff = b"--- a/usr/bin/demo\n+++ b/usr/bin/demo\n@@ -1 +1 @@\n-old\n+new   \n";
        run_git_apply(&stage, diff, true).unwrap();
        run_git_apply(&stage, diff, false).unwrap();
        assert_eq!(fs::read(&staged_file).unwrap(), b"new   \n");
    }

    #[test]
    fn checked_install_preserves_displaced_file_when_exchange_back_fails() {
        let root = tempfile::tempdir().unwrap();
        let target_dir = root.path().join("targets");
        fs::create_dir_all(&target_dir).unwrap();
        let target = target_dir.join("app.js");
        fs::write(&target, b"v1\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();

        let snapshot = StagedTargetSnapshot::from_path(&target).unwrap();
        let (temp_path, mut temp_file) = create_temp_file(&target_dir, ".mend-install").unwrap();
        temp_file.write_all(b"v1-patched\n").unwrap();
        let guard = TempFileGuard::new(temp_path.clone());
        let concurrent_target = target.clone();
        let mut exchange_calls = 0usize;

        let err = finalize_atomic_install_with_ops(
            guard,
            temp_file,
            &target,
            &snapshot.metadata,
            ExpectedLiveTarget::Staged(&snapshot),
            move || {
                let tmp = concurrent_target.with_extension("v3");
                fs::write(&tmp, b"v3-concurrent\n").unwrap();
                fs::rename(&tmp, &concurrent_target).unwrap();
            },
            |dir, old_name, new_name| {
                exchange_calls += 1;
                if exchange_calls == 1 {
                    renameat2_raw(dir, old_name, dir, new_name, libc::RENAME_EXCHANGE)
                } else {
                    Err(io::Error::from_raw_os_error(libc::EIO))
                }
            },
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("preserved at") && msg.contains(&temp_path.display().to_string()),
            "expected preserved temp path in error, got: {msg}"
        );
        assert!(
            temp_path.is_file(),
            "displaced file at {} must not be unlinked when exchange-back fails",
            temp_path.display()
        );
        assert_eq!(fs::read(&temp_path).unwrap(), b"v3-concurrent\n");
    }

    #[test]
    fn checked_install_fails_closed_when_rename_exchange_is_unsupported() {
        let root = tempfile::tempdir().unwrap();
        let target_dir = root.path().join("targets");
        fs::create_dir_all(&target_dir).unwrap();
        let target = target_dir.join("app.js");
        fs::write(&target, b"v1\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();

        for errno in [libc::ENOSYS, libc::EINVAL, libc::EOPNOTSUPP] {
            let snapshot = StagedTargetSnapshot::from_path(&target).unwrap();
            let (temp_path, mut temp_file) =
                create_temp_file(&target_dir, ".mend-install").unwrap();
            temp_file.write_all(b"v1-patched\n").unwrap();
            let guard = TempFileGuard::new(temp_path.clone());

            let err = finalize_atomic_install_with_ops(
                guard,
                temp_file,
                &target,
                &snapshot.metadata,
                ExpectedLiveTarget::Staged(&snapshot),
                || {},
                |_, _, _| Err(io::Error::from_raw_os_error(errno)),
            )
            .unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains("RENAME_EXCHANGE") && msg.contains("unsupported"),
                "expected clear unsupported error for errno {errno}, got: {msg}"
            );
            assert_eq!(fs::read(&target).unwrap(), b"v1\n");
            assert!(
                !temp_path.exists(),
                "staged temp file must be cleaned up when RENAME_EXCHANGE is unsupported"
            );
        }
    }

    #[test]
    fn rollback_validates_installed_identity_before_and_after_exchange() {
        let root = tempfile::tempdir().unwrap();
        let target_dir = root.path().join("targets");
        let backup_dir = root.path().join("backups");
        let stage = root.path().join("stage");
        fs::create_dir_all(&target_dir).unwrap();
        fs::create_dir_all(&backup_dir).unwrap();

        let target0 = target_dir.join("first.txt");
        let target1 = target_dir.join("second.txt");
        fs::write(&target0, b"orig-0\n").unwrap();
        fs::set_permissions(&target0, fs::Permissions::from_mode(0o640)).unwrap();
        fs::write(&target1, b"orig-1\n").unwrap();
        fs::set_permissions(&target1, fs::Permissions::from_mode(0o644)).unwrap();

        let mirror0 = stage.join(target0.strip_prefix("/").unwrap());
        let mirror1 = stage.join(target1.strip_prefix("/").unwrap());
        fs::create_dir_all(mirror0.parent().unwrap()).unwrap();
        fs::write(&mirror0, b"patched-0\n").unwrap();
        fs::write(&mirror1, b"patched-1\n").unwrap();

        // 1. Pre-exchange rollback check: replacing `target1` with a new inode carrying identical
        //    bytes and a different mode (0o600) must be detected as a rollback conflict.
        let mut snapshots = BTreeMap::new();
        snapshots.insert(
            target0.clone(),
            StagedTargetSnapshot::from_path(&target0).unwrap(),
        );
        snapshots.insert(
            target1.clone(),
            StagedTargetSnapshot::from_path(&target1).unwrap(),
        );
        let target1_replace = target1.clone();
        let mut expected_new_ino = 0u64;
        let err = install_staged_targets_and_finalize(
            &[target0.clone(), target1.clone()],
            &snapshots,
            &stage,
            &backup_dir,
            None,
            |_| {
                let replacement = target1_replace.with_extension("pkgrev");
                fs::write(&replacement, b"patched-1\n").unwrap();
                fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600)).unwrap();
                expected_new_ino = fs::symlink_metadata(&replacement).unwrap().ino();
                fs::rename(&replacement, &target1_replace).unwrap();
                bail!("trigger rollback");
            },
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("rollback conflict") && msg.contains("metadata changed"),
            "expected identity rollback conflict, got: {msg}"
        );
        assert_eq!(fs::read(&target0).unwrap(), b"orig-0\n");
        assert_eq!(fs::metadata(&target0).unwrap().mode() & 0o7777, 0o640);
        assert_eq!(fs::read(&target1).unwrap(), b"patched-1\n");
        assert_eq!(
            fs::symlink_metadata(&target1).unwrap().ino(),
            expected_new_ino
        );
        assert_eq!(fs::metadata(&target1).unwrap().mode() & 0o7777, 0o600);

        // 2. Post-exchange rollback check: concurrent inode replacement with identical bytes right
        //    before rollback's RENAME_EXCHANGE must be detected and swapped back.
        let target2 = target_dir.join("third.txt");
        fs::write(&target2, b"patched-2\n").unwrap();
        fs::set_permissions(&target2, fs::Permissions::from_mode(0o644)).unwrap();
        let t2_meta = fs::symlink_metadata(&target2).unwrap();
        let installed = InstalledTargetSnapshot {
            identity: FileIdentity::from_metadata(&t2_meta),
            ctime: Some((t2_meta.ctime(), t2_meta.ctime_nsec())),
            patched_sha256: sha256(b"patched-2\n"),
        };
        let (temp_path, mut temp_file) = create_temp_file(&target_dir, ".mend-restore").unwrap();
        temp_file.write_all(b"orig-2\n").unwrap();
        let guard = TempFileGuard::new(temp_path);
        let target2_concurrent = target2.clone();
        let mut concurrent_ino = 0u64;
        let err = finalize_atomic_install_with_hook(
            guard,
            temp_file,
            &target2,
            &t2_meta,
            ExpectedLiveTarget::Installed(&installed),
            || {
                let replacement = target2_concurrent.with_extension("concurrent");
                fs::write(&replacement, b"patched-2\n").unwrap();
                fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600)).unwrap();
                concurrent_ino = fs::symlink_metadata(&replacement).unwrap().ino();
                fs::rename(&replacement, &target2_concurrent).unwrap();
            },
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("rollback conflict") && msg.contains("metadata changed during rollback"),
            "expected post-exchange identity conflict, got: {msg}"
        );
        assert_eq!(
            fs::symlink_metadata(&target2).unwrap().ino(),
            concurrent_ino
        );
        assert_eq!(fs::metadata(&target2).unwrap().mode() & 0o7777, 0o600);
        assert_eq!(fs::read(&target2).unwrap(), b"patched-2\n");
    }

    #[test]
    fn parse_expect_identities_validates_format_and_rejects_duplicates() {
        let parsed = parse_expect_identities(&[
            "42:1001:/usr/lib/app/main.js".into(),
            "42:1002:/opt/dir:with:colon/app.js".into(),
        ])
        .unwrap();
        assert_eq!(
            parsed.get(Path::new("/usr/lib/app/main.js")),
            Some(&(42, 1001))
        );
        assert_eq!(
            parsed.get(Path::new("/opt/dir:with:colon/app.js")),
            Some(&(42, 1002))
        );
        assert!(parse_expect_identities(&["bad".into()]).is_err());
        assert!(parse_expect_identities(&["42:1001:relative/path".into()]).is_err());
        assert!(
            parse_expect_identities(&[
                "42:1001:/usr/lib/app/main.js".into(),
                "42:1002:/usr/lib/app/main.js".into(),
            ])
            .is_err()
        );
    }

    #[test]
    fn write_verified_target_from_path_enforces_identity_and_handles_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let target = root.join("app.js");
        let staged = root.join("staged.js");
        fs::write(&target, b"before\n").unwrap();
        fs::write(&staged, b"after\n").unwrap();

        // Pin the original inode open so filesystems like ext4 cannot recycle
        // `meta.ino()` immediately after atomic replacement unlinks it.
        let _pin_original = fs::File::open(&target).unwrap();
        let meta = fs::symlink_metadata(&target).unwrap();
        write_verified_target_from_path(&target, &staged, 0o644, meta.dev(), meta.ino()).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"after\n");

        // After the atomic replace, the target has a new inode; reusing the old
        // approved identity (with the old inode pinned so it cannot be reused)
        // must be rejected.
        let kept = root.join("kept-after.js");
        fs::rename(&target, &kept).unwrap();
        fs::write(&target, b"different-inode\n").unwrap();
        assert_ne!(fs::symlink_metadata(&target).unwrap().ino(), meta.ino());
        let err = write_verified_target_from_path(&target, &staged, 0o644, meta.dev(), meta.ino())
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("changed identity"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read(&target).unwrap(), b"different-inode\n");
    }
}
