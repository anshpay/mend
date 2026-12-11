use super::apply::{install_staged, validate_apply_target_grouping};
use super::fs_util::ensure_backup;
use super::overrides::{sync_all_captured_desktops, sync_desktop_override, would_change_override};
use super::privileged::{
    create_private_temp_dir, create_temp_file, create_user_temp_file, diff_is_approved,
    prepare_system_subdir, sha256, validate_diff_targets, validate_privileged_target,
};
use super::*;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::time::{Duration, Instant};

const MAX_USER_PLAN_BYTES: usize = 64 * 1024 * 1024;
const PLANNER_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PlannedFile {
    pub(crate) path: String,
    pub(crate) original_sha256: String,
    pub(crate) patched_sha256: String,
    #[serde(default)]
    pub(crate) archive: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PlannedPatch {
    pub(crate) patch_id: String,
    pub(crate) package: String,
    pub(crate) version: String,
    pub(crate) kind: db::PatchKind,
    pub(crate) status: db::PatchStatus,
    #[serde(default)]
    pub(crate) files: Vec<PlannedFile>,
    #[serde(default)]
    pub(crate) diff_utf8: Option<String>,
    #[serde(default)]
    pub(crate) previously_applied: bool,
    #[serde(default)]
    pub(crate) already_applied: bool,
    #[serde(default)]
    pub(crate) target_missing: bool,
    #[serde(default)]
    pub(crate) override_only: bool,
    #[serde(default)]
    pub(crate) error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReapplyOutcome {
    Applied,
    WouldApply,
    AlreadyApplied,
    NeedsRebase,
    SkippedDisabled,
    TargetMissing,
}

impl std::fmt::Display for ReapplyOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Applied => "applied",
            Self::WouldApply => "would-apply",
            Self::AlreadyApplied => "already-applied",
            Self::NeedsRebase => "needs-rebase",
            Self::SkippedDisabled => "skipped-disabled",
            Self::TargetMissing => "target-missing",
        })
    }
}

struct FileCleanupGuard {
    path: Option<PathBuf>,
}

impl FileCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path
            .as_deref()
            .expect("FileCleanupGuard accessed after disarm")
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for FileCleanupGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

struct DirCleanupGuard(PathBuf);

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct StartedApplyFile {
    path: String,
    pre_apply_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct StartedApplyOp {
    patch_id: String,
    package: String,
    planned_version: String,
    version: String,
    diff_utf8: String,
    diff_digest: String,
    #[serde(default)]
    archive: Option<String>,
    #[serde(default)]
    previously_applied: bool,
    #[serde(default)]
    all_original: bool,
    files: Vec<StartedApplyFile>,
}

struct PendingJournal<'a> {
    pending_dir: &'a Path,
    pending_path: &'a Path,
    inflight_path: &'a Path,
    saved_count: usize,
}

fn combine_detail(base: Option<&str>, note: Option<String>) -> Option<String> {
    match (base, note) {
        (Some(b), Some(n)) => Some(format!("{b}; {n}")),
        (Some(b), None) => Some(b.to_owned()),
        (None, Some(n)) => Some(n),
        (None, None) => None,
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn reapply_one(id: &str) -> Result<ReapplyOutcome> {
    reapply_one_with_options(id, false)
}

pub(super) fn reapply_one_with_options(id: &str, dry_run: bool) -> Result<ReapplyOutcome> {
    reapply_one_with_options_and_classifier(id, dry_run, |target| {
        is_package_owned(target) && !can_write_file(target)
    })
}

fn reapply_one_with_options_and_classifier<P>(
    id: &str,
    dry_run: bool,
    is_privileged: P,
) -> Result<ReapplyOutcome>
where
    P: Fn(&Path) -> bool,
{
    let mut meta = store::load_meta(id)?;
    let conn = db::open()?;
    let Some(row) = db::get_patch(&conn, id)? else {
        return Ok(ReapplyOutcome::TargetMissing);
    };
    let rows = db::list_patches(&conn)?;
    if row.status == db::PatchStatus::Disabled {
        if !dry_run {
            db::add_patch_event(
                &conn,
                id,
                Some(&meta.version),
                db::PatchAction::SkippedDisabled,
                None,
            )?;
        }
        return Ok(ReapplyOutcome::SkippedDisabled);
    }
    if meta.kind == db::PatchKind::Override {
        if dry_run {
            return Ok(if would_change_override(&meta)? {
                ReapplyOutcome::WouldApply
            } else {
                ReapplyOutcome::AlreadyApplied
            });
        }
        let changed = sync_desktop_override(&meta)?;
        let verify_note = if changed {
            check_post_apply_verify(id, &meta)
        } else {
            None
        };
        let result = if changed {
            ReapplyOutcome::Applied
        } else {
            ReapplyOutcome::AlreadyApplied
        };
        db::add_patch_event(
            &conn,
            id,
            Some(&meta.version),
            if changed {
                db::PatchAction::Applied
            } else {
                db::PatchAction::AlreadyApplied
            },
            verify_note.as_deref(),
        )?;
        return Ok(result);
    }
    if meta
        .files
        .iter()
        .any(|file| !Path::new(&file.path).is_file())
    {
        if !dry_run {
            db::add_patch_event(
                &conn,
                id,
                Some(&meta.version),
                db::PatchAction::TargetMissing,
                None,
            )?;
        }
        return Ok(ReapplyOutcome::TargetMissing);
    }
    let mut all_patched = true;
    for file in &meta.files {
        let Some(current) = util::sha256_file(Path::new(&file.path)).ok() else {
            all_patched = false;
            break;
        };
        if current != file.patched_sha256
            && !is_covered_by_later(&rows, &row, &file.path, &current, |other| {
                store::load_meta(other).ok()
            })
        {
            all_patched = false;
            break;
        }
    }
    if all_patched {
        if !dry_run {
            db::add_patch_event(
                &conn,
                id,
                Some(&meta.version),
                db::PatchAction::AlreadyApplied,
                None,
            )?;
        }
        return Ok(ReapplyOutcome::AlreadyApplied);
    }
    let mut all_original = true;
    for f in &meta.files {
        if util::sha256_file(Path::new(&f.path)).ok().as_deref() != Some(&f.original_sha256) {
            all_original = false;
            break;
        }
    }
    if all_original {
        if dry_run {
            validate_apply_target_grouping(&meta, &is_privileged)?;
            let temp = fresh_work_dir()?;
            for f in &meta.files {
                let path = Path::new(&f.path);
                let mirror = temp.join(path.strip_prefix("/")?);
                if f.archive.as_deref() == Some("asar") {
                    asar::extract(path, &mirror)?;
                } else {
                    fs::create_dir_all(mirror.parent().unwrap())?;
                    fs::copy(path, &mirror)?;
                }
            }
            let diff = store::patch_dir(id).join("diff");
            let check = git_apply_command(&temp)
                .args([
                    "apply",
                    "--check",
                    "--unidiff-zero",
                    "--whitespace=nowarn",
                    "-p1",
                    "--",
                ])
                .arg(&diff)
                .stderr(std::process::Stdio::null())
                .status()?;
            return Ok(if check.success() {
                ReapplyOutcome::WouldApply
            } else {
                ReapplyOutcome::NeedsRebase
            });
        }
        let was_previously_applied = db::patch_events(&conn, id)?
            .iter()
            .any(|event| matches!(event.action, db::PatchAction::Applied));
        apply_diff(id, &meta)?;
        let verify_note = check_post_apply_verify(id, &meta);
        if was_previously_applied {
            db::add_patch_event(
                &conn,
                id,
                Some(&meta.version),
                db::PatchAction::UpdateRemoved,
                Some("target returned to the recorded upstream original"),
            )?;
        }
        db::add_patch_event(
            &conn,
            id,
            Some(&meta.version),
            db::PatchAction::Applied,
            verify_note.as_deref(),
        )?;
        return Ok(ReapplyOutcome::Applied);
    }
    let temp = fresh_work_dir()?;
    let backup_lock = (!dry_run)
        .then(|| crate::gc::lock_backups(&paths::data_dir()))
        .transpose()?;
    for f in &meta.files {
        let path = Path::new(&f.path);
        if !dry_run {
            let current_hash = util::sha256_file(path)?;
            ensure_backup(&fs::read(path)?, &current_hash)?;
        }
        let mirror = temp.join(path.strip_prefix("/")?);
        if f.archive.as_deref() == Some("asar") {
            asar::extract(path, &mirror)?;
        } else {
            fs::create_dir_all(mirror.parent().unwrap())?;
            fs::copy(path, &mirror)?;
        }
    }
    let diff = store::patch_dir(id).join("diff");
    // The per-patch summary reports the outcome; git's own errors are noise.
    let check = git_apply_command(&temp)
        .args([
            "apply",
            "--check",
            "--unidiff-zero",
            "--whitespace=nowarn",
            "-p1",
            "--",
        ])
        .arg(&diff)
        .stderr(std::process::Stdio::null())
        .status()?;
    // Only exact (offset-tolerant) applies are automatic. A diff that needs
    // fuzz may land in the wrong place, which in minified bundles is likely,
    // so it waits for `mend rebase` and the user's approval instead.
    if !check.success() {
        if dry_run {
            return Ok(ReapplyOutcome::NeedsRebase);
        }
        let fuzz_hint = Command::new("patch")
            .args(["--dry-run", "--batch", "--fuzz=3", "-p1", "-i"])
            .arg(&diff)
            .current_dir(&temp)
            .output()
            .is_ok_and(|probe| probe.status.success());
        db::set_patch_status(&conn, id, db::PatchStatus::NeedsRebase)?;
        db::add_patch_event(
            &conn,
            id,
            Some(&meta.version),
            db::PatchAction::UpdateConflict,
            Some(if fuzz_hint {
                "patch applies only with fuzz; review with mend rebase"
            } else {
                "patch does not apply to updated files"
            }),
        )?;
        if std::env::var_os("MEND_HOOK_ROOT").is_none() {
            util::notify(
                &format!("{} update broke a patch", meta.package),
                &format!("Run: mend rebase {id}"),
                None,
            );
        }
        return Ok(ReapplyOutcome::NeedsRebase);
    }
    if dry_run {
        validate_apply_target_grouping(&meta, &is_privileged)?;
        return Ok(ReapplyOutcome::WouldApply);
    }
    let status = git_apply_command(&temp)
        .args([
            "apply",
            "--unidiff-zero",
            "--whitespace=nowarn",
            "-p1",
            "--",
        ])
        .arg(&diff)
        .status()?;
    ensure!(status.success(), "staged patch apply failed");
    for f in &mut meta.files {
        let current_hash = util::sha256_file(Path::new(&f.path))?;
        f.original_sha256 = current_hash;
        let mirror = temp.join(Path::new(&f.path).strip_prefix("/")?);
        if f.archive.as_deref() == Some("asar") {
            let packed = temp.join("reapplied.asar");
            asar::pack(&mirror, &packed, Path::new(&f.path))?;
            f.patched_sha256 = util::sha256_file(&packed)?;
        } else {
            f.patched_sha256 = util::sha256_file(&mirror)?;
        }
    }
    meta.version = util::package_version(&meta.package).unwrap_or_else(|| "unknown".into());
    install_staged(id, &meta, &temp)?;
    save_meta(&store::patch_dir(id), &meta)?;
    drop(backup_lock);
    store::commit(&format!("reapply {id} for {}", meta.version))?;
    let verify_note = check_post_apply_verify(id, &meta);
    let detail = combine_detail(Some("reapplied on updated files"), verify_note);
    db::add_patch_event(
        &conn,
        id,
        Some(&meta.version),
        db::PatchAction::Applied,
        detail.as_deref(),
    )?;
    db::set_patch_status(&conn, id, db::PatchStatus::Active)?;
    Ok(ReapplyOutcome::Applied)
}

pub(crate) fn reapply_cmd(
    pkgs: Vec<String>,
    stdin: bool,
    record: Option<String>,
    dry_run: bool,
) -> Result<i32> {
    if let Some(path) = record {
        ensure!(!dry_run, "--dry-run cannot be combined with --record");
        record_hook_results(Path::new(&path))?;
        return Ok(0);
    }
    let mut packages = pkgs;
    if stdin {
        packages.extend(
            io::stdin()
                .lines()
                .map_while(Result::ok)
                .map(|line| line.trim().to_owned())
                .filter(|line| !line.is_empty()),
        );
    }
    let package_filter = packages
        .into_iter()
        .collect::<std::collections::HashSet<_>>();
    if unsafe { libc::geteuid() } == 0 && std::env::var_os("MEND_HOME").is_none() {
        ensure!(
            !dry_run,
            "--dry-run is only supported for non-root user reapply"
        );
        reapply_for_home_users(&package_filter)?;
        return Ok(0);
    }
    if dry_run && !paths::db_path().is_file() {
        return Ok(0);
    }
    let conn = db::open()?;
    let mut rows = db::list_patches(&conn)?;
    rows.sort_by(reapply_order);
    let mut failed = 0usize;
    for row in rows {
        if !package_filter.is_empty() && !package_filter.contains(&row.package) {
            continue;
        }
        match reapply_one_with_options(&row.id, dry_run) {
            Ok(outcome) => println!("{}: {}", row.id, outcome),
            Err(error) => {
                failed += 1;
                eprintln!("{}: {error:#}", row.id);
                if !dry_run
                    && let Ok(meta) = store::load_meta(&row.id)
                    && let Ok(conn) = db::open()
                {
                    let _ = db::add_patch_event(
                        &conn,
                        &row.id,
                        Some(&meta.version),
                        db::PatchAction::Failed,
                        Some(&format!("{error:#}")),
                    );
                }
                println!("{}: failed", row.id);
            }
        }
    }
    if !dry_run {
        sync_all_captured_desktops()?;
    }
    if dry_run && failed > 0 {
        return Ok(1);
    }
    Ok(0)
}

fn reapply_order(a: &db::PatchRow, b: &db::PatchRow) -> std::cmp::Ordering {
    let key = |row: &db::PatchRow| {
        (
            row.package.clone(),
            row.kind != db::PatchKind::Override,
            if row.order == 0 {
                row.created
            } else {
                row.order
            },
            row.created,
            row.id.clone(),
        )
    };
    key(a).cmp(&key(b))
}

pub(super) fn is_ordered_after(candidate: &db::PatchRow, current: &db::PatchRow) -> bool {
    if candidate.package != current.package {
        return false;
    }
    let key = |row: &db::PatchRow| {
        (
            row.kind != db::PatchKind::Override,
            if row.order == 0 {
                row.created
            } else {
                row.order
            },
            row.created,
            row.id.clone(),
        )
    };
    key(candidate) > key(current)
}

#[cfg(test)]
fn read_bounded<R: Read>(reader: R, limit: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut limited = reader.take((limit as u64).saturating_add(1));
    limited.read_to_end(&mut buf)?;
    ensure!(
        buf.len() <= limit,
        "user reapply plan exceeded {limit} byte limit"
    );
    Ok(buf)
}

fn terminate_and_reap(child: &mut std::process::Child) {
    let pgid = child.id() as libc::pid_t;
    if pgid > 0 {
        // SAFETY: `child` was spawned into its own process group (`process_group(0)`).
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn set_nonblocking(fd: libc::c_int) -> Result<()> {
    // SAFETY: `fd` is an open pipe descriptor owned by the caller.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    ensure!(
        flags >= 0,
        "fcntl(F_GETFL) failed: {}",
        io::Error::last_os_error()
    );
    // SAFETY: `fd` is valid and `flags | O_NONBLOCK` is a valid flag mask.
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    ensure!(
        rc == 0,
        "fcntl(F_SETFL) failed: {}",
        io::Error::last_os_error()
    );
    Ok(())
}

/// Spawn a command in its own process group, collect stdout up to `limit` bytes,
/// and wait for process exit under a single shared runtime `timeout`.
/// On timeout or error, terminates and reaps the child process group.
fn run_bounded_command(
    cmd: &mut Command,
    limit: usize,
    timeout: Duration,
) -> Result<(Vec<u8>, std::process::ExitStatus)> {
    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .process_group(0)
        .spawn()?;
    let deadline = Instant::now() + timeout;
    let Some(mut stdout) = child.stdout.take() else {
        terminate_and_reap(&mut child);
        bail!("plan stdout unavailable");
    };
    if let Err(err) = set_nonblocking(stdout.as_raw_fd()) {
        drop(stdout);
        terminate_and_reap(&mut child);
        return Err(err);
    }

    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    'read_loop: loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            drop(stdout);
            terminate_and_reap(&mut child);
            bail!(
                "user reapply planner timed out after {:.1}s",
                timeout.as_secs_f64()
            );
        }
        let wait_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: stdout.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single valid `pollfd` struct with an open descriptor.
        let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            drop(stdout);
            terminate_and_reap(&mut child);
            return Err(err.into());
        }
        if rc == 0 {
            drop(stdout);
            terminate_and_reap(&mut child);
            bail!(
                "user reapply planner timed out after {:.1}s",
                timeout.as_secs_f64()
            );
        }
        loop {
            if Instant::now() >= deadline {
                drop(stdout);
                terminate_and_reap(&mut child);
                bail!(
                    "user reapply planner timed out after {:.1}s",
                    timeout.as_secs_f64()
                );
            }
            let max_read = chunk
                .len()
                .min(limit.saturating_add(1).saturating_sub(buf.len()));
            match stdout.read(&mut chunk[..max_read.max(1)]) {
                Ok(0) => break 'read_loop,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > limit {
                        drop(stdout);
                        terminate_and_reap(&mut child);
                        bail!("user reapply plan exceeded {limit} byte limit");
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    drop(stdout);
                    terminate_and_reap(&mut child);
                    return Err(err.into());
                }
            }
        }
    }
    drop(stdout);

    loop {
        if Instant::now() >= deadline {
            terminate_and_reap(&mut child);
            bail!(
                "user reapply planner timed out after {:.1}s",
                timeout.as_secs_f64()
            );
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                if Instant::now() >= deadline {
                    bail!(
                        "user reapply planner timed out after {:.1}s",
                        timeout.as_secs_f64()
                    );
                }
                return Ok((buf, status));
            }
            Ok(None) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    terminate_and_reap(&mut child);
                    bail!(
                        "user reapply planner timed out after {:.1}s",
                        timeout.as_secs_f64()
                    );
                }
                std::thread::sleep(remaining.min(Duration::from_millis(20)));
            }
            Err(err) => {
                terminate_and_reap(&mut child);
                return Err(err.into());
            }
        }
    }
}

fn strip_deleted_suffix(path: &Path) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    let stripped = bytes.strip_suffix(b" (deleted)")?;
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(stripped)))
}

fn is_safe_system_binary(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| {
        meta.is_file()
            && !meta.file_type().is_symlink()
            && meta.uid() == 0
            && (meta.mode() & 0o022) == 0
    })
}

fn resolve_reapply_binary_with(
    preferred: &Path,
    current_exe: io::Result<PathBuf>,
) -> Result<PathBuf> {
    if is_safe_system_binary(preferred) {
        return Ok(preferred.to_path_buf());
    }
    let exe = current_exe.context("locate mend executable")?;
    if let Some(stripped) = strip_deleted_suffix(&exe)
        && stripped.exists()
    {
        return Ok(stripped);
    }
    Ok(exe)
}

pub(super) fn resolve_reapply_binary() -> Result<PathBuf> {
    resolve_reapply_binary_with(Path::new("/usr/bin/mend"), std::env::current_exe())
}

pub(super) fn build_user_plan(pkgs: &[String]) -> Result<Vec<PlannedPatch>> {
    let db_path = paths::db_path();
    if !db_path.is_file() {
        return Ok(Vec::new());
    }
    let conn = db::open()?;
    let mut rows = db::list_patches(&conn)?;
    rows.sort_by(reapply_order);
    let all_rows = rows.clone();
    let package_filter: std::collections::HashSet<&str> = pkgs.iter().map(String::as_str).collect();
    let mut plan = Vec::new();

    for row in rows {
        if !package_filter.is_empty() && !package_filter.contains(row.package.as_str()) {
            continue;
        }
        if validate_id(&row.id).is_err() {
            continue;
        }
        if row.status == db::PatchStatus::Disabled {
            let version = store::load_meta(&row.id)
                .ok()
                .map(|m| m.version)
                .unwrap_or_else(|| "unknown".into());
            plan.push(PlannedPatch {
                patch_id: row.id,
                package: row.package,
                version,
                kind: row.kind,
                status: row.status,
                files: vec![],
                diff_utf8: None,
                previously_applied: false,
                already_applied: false,
                target_missing: false,
                override_only: row.kind == db::PatchKind::Override,
                error: None,
            });
            continue;
        }
        let meta = match store::load_meta(&row.id) {
            Ok(meta) => meta,
            Err(_) => {
                plan.push(PlannedPatch {
                    patch_id: row.id,
                    package: row.package,
                    version: "unknown".into(),
                    kind: row.kind,
                    status: row.status,
                    files: vec![],
                    diff_utf8: None,
                    previously_applied: false,
                    already_applied: false,
                    target_missing: false,
                    override_only: false,
                    error: Some("invalid or unreadable patch metadata".into()),
                });
                continue;
            }
        };
        if meta.kind == db::PatchKind::Override {
            let (already_applied, error) = match would_change_override(&meta) {
                Ok(would_change) => (!would_change, None),
                Err(_) => (false, Some("cannot evaluate desktop override".into())),
            };
            plan.push(PlannedPatch {
                patch_id: row.id,
                package: meta.package,
                version: meta.version,
                kind: meta.kind,
                status: row.status,
                files: vec![],
                diff_utf8: None,
                previously_applied: false,
                already_applied,
                target_missing: false,
                override_only: true,
                error,
            });
            continue;
        }
        if meta.kind != db::PatchKind::File {
            plan.push(PlannedPatch {
                patch_id: row.id,
                package: meta.package,
                version: meta.version,
                kind: meta.kind,
                status: row.status,
                files: vec![],
                diff_utf8: None,
                previously_applied: false,
                already_applied: false,
                target_missing: false,
                override_only: false,
                error: Some("unsupported patch kind".into()),
            });
            continue;
        }
        if meta.files.is_empty() {
            plan.push(PlannedPatch {
                patch_id: row.id,
                package: meta.package,
                version: meta.version,
                kind: meta.kind,
                status: row.status,
                files: vec![],
                diff_utf8: None,
                previously_applied: false,
                already_applied: false,
                target_missing: false,
                override_only: false,
                error: Some("patch has no target files".into()),
            });
            continue;
        }
        let target_missing = meta
            .files
            .iter()
            .any(|file| !Path::new(&file.path).is_file());
        let already_applied = !target_missing
            && meta.files.iter().all(|file| {
                let Some(current) = util::sha256_file(Path::new(&file.path)).ok() else {
                    return false;
                };
                current == file.patched_sha256
                    || is_covered_by_later(&all_rows, &row, &file.path, &current, |other| {
                        store::load_meta(other).ok()
                    })
            });
        let previously_applied = db::patch_events(&conn, &row.id)?
            .iter()
            .any(|event| matches!(event.action, db::PatchAction::Applied));
        // Always carry readable diffs even when `already_applied` or `target_missing`
        // is true at plan time, so root can re-validate live targets after a package
        // transaction modifies or recreates them.
        let diff_path = store::patch_dir(&row.id).join("diff");
        let (diff_utf8, error) = match fs::read(&diff_path).and_then(|bytes| {
            String::from_utf8(bytes)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 diff"))
        }) {
            Ok(text) => (Some(text), None),
            Err(_) if already_applied || target_missing => (None, None),
            Err(_) => (None, Some("cannot read patch diff".into())),
        };
        let files = meta
            .files
            .into_iter()
            .map(|f| PlannedFile {
                path: f.path,
                original_sha256: f.original_sha256,
                patched_sha256: f.patched_sha256,
                archive: f.archive,
            })
            .collect();
        plan.push(PlannedPatch {
            patch_id: row.id,
            package: meta.package,
            version: meta.version,
            kind: meta.kind,
            status: row.status,
            files,
            diff_utf8,
            previously_applied,
            already_applied,
            target_missing,
            override_only: false,
            error,
        });
    }

    Ok(plan)
}

pub(crate) fn emit_user_plan(pkgs: &[String]) -> Result<()> {
    let plan = build_user_plan(pkgs)?;
    serde_json::to_writer(io::stdout().lock(), &plan)?;
    println!();
    Ok(())
}

enum TargetCheckError {
    Missing,
    Unsafe,
}

fn sanitize_plan_error(raw: &str) -> &'static str {
    match raw {
        "invalid or unreadable patch metadata" => "invalid or unreadable patch metadata",
        "cannot evaluate desktop override" => "cannot evaluate desktop override",
        "unsupported patch kind" => "unsupported patch kind",
        "patch has no target files" => "patch has no target files",
        "cannot read patch diff" => "cannot read patch diff",
        _ => "patch plan reported an error",
    }
}

fn is_planned_covered_by_later(
    plan: &[PlannedPatch],
    current_idx: usize,
    current: &PlannedPatch,
    target: &str,
    start_hash: &str,
    current_hash: &str,
) -> bool {
    let mut reachable = std::collections::HashSet::new();
    reachable.insert(start_hash);
    for later in &plan[current_idx + 1..] {
        if later.patch_id == current.patch_id
            || later.package != current.package
            || later.status != db::PatchStatus::Active
            || later.kind != db::PatchKind::File
        {
            continue;
        }
        if let Some(file) = later.files.iter().find(|file| file.path == target)
            && reachable.contains(file.original_sha256.as_str())
        {
            if file.patched_sha256 == current_hash {
                return true;
            }
            reachable.insert(file.patched_sha256.as_str());
        }
    }
    false
}

#[cfg(test)]
fn process_planned_patches<V, A>(
    username: &str,
    plan: Vec<PlannedPatch>,
    packages: &std::collections::HashSet<String>,
    approved_hashes: &std::collections::HashSet<String>,
    validate_target: V,
    apply_file_patch: A,
) -> Vec<ApplyRecord>
where
    V: FnMut(&Path) -> std::result::Result<(), TargetCheckError>,
    A: FnMut(&[u8], &[String], Option<&str>) -> Result<Vec<ApplyFileResult>>,
{
    process_planned_patches_with_journal(
        username,
        plan,
        packages,
        approved_hashes,
        validate_target,
        apply_file_patch,
        None,
        || Ok(()),
    )
    .expect("plan processing without persistence journal is infallible")
}

#[allow(clippy::too_many_arguments)]
fn process_planned_patches_with_journal<V, A, H>(
    username: &str,
    plan: Vec<PlannedPatch>,
    packages: &std::collections::HashSet<String>,
    approved_hashes: &std::collections::HashSet<String>,
    mut validate_target: V,
    mut apply_file_patch: A,
    mut journal: Option<&mut PendingJournal<'_>>,
    mut after_apply: H,
) -> Result<Vec<ApplyRecord>>
where
    V: FnMut(&Path) -> std::result::Result<(), TargetCheckError>,
    A: FnMut(&[u8], &[String], Option<&str>) -> Result<Vec<ApplyFileResult>>,
    H: FnMut() -> Result<()>,
{
    let mut records = Vec::new();
    for (idx, planned) in plan.iter().enumerate() {
        if validate_id(&planned.patch_id).is_err() {
            eprintln!("mend: skipped invalid patch id from {username}'s plan");
            continue;
        }
        if !packages.is_empty() && !packages.contains(&planned.package) {
            continue;
        }
        if planned.status == db::PatchStatus::Disabled {
            if !packages.is_empty() {
                records.push(ApplyRecord {
                    patch_id: planned.patch_id.clone(),
                    version: planned.version.clone(),
                    action: db::PatchAction::SkippedDisabled,
                    files: vec![],
                    detail: None,
                });
            }
            continue;
        }
        if let Some(err) = planned.error.as_deref() {
            records.push(ApplyRecord {
                patch_id: planned.patch_id.clone(),
                version: planned.version.clone(),
                action: db::PatchAction::Failed,
                files: vec![],
                detail: Some(sanitize_plan_error(err).to_owned()),
            });
            continue;
        }
        if planned.kind == db::PatchKind::Override || planned.override_only {
            if planned.already_applied {
                if !packages.is_empty() {
                    records.push(ApplyRecord {
                        patch_id: planned.patch_id.clone(),
                        version: planned.version.clone(),
                        action: db::PatchAction::AlreadyApplied,
                        files: vec![],
                        detail: None,
                    });
                }
            } else {
                records.push(ApplyRecord {
                    patch_id: planned.patch_id.clone(),
                    version: planned.version.clone(),
                    action: db::PatchAction::Applied,
                    files: vec![],
                    detail: None,
                });
            }
            continue;
        }
        if planned.kind != db::PatchKind::File {
            records.push(ApplyRecord {
                patch_id: planned.patch_id.clone(),
                version: planned.version.clone(),
                action: db::PatchAction::Failed,
                files: vec![],
                detail: Some("unsupported patch kind".into()),
            });
            continue;
        }
        if planned.files.is_empty() {
            records.push(ApplyRecord {
                patch_id: planned.patch_id.clone(),
                version: planned.version.clone(),
                action: db::PatchAction::Failed,
                files: vec![],
                detail: Some("patch has no target files".into()),
            });
            continue;
        }
        // Always validate live target paths as root rather than trusting the planner's
        // `target_missing` snapshot: a package transaction may have recreated the target
        // after planning, while truly absent targets still report `TargetMissing`.
        let target_error = planned.files.iter().find_map(|file| {
            let target = Path::new(&file.path);
            validate_target(target).err()
        });
        if let Some(err) = target_error {
            let (action, detail) = match err {
                TargetCheckError::Missing => (db::PatchAction::TargetMissing, "target is missing"),
                TargetCheckError::Unsafe => (db::PatchAction::Failed, "unsafe privileged target"),
            };
            records.push(ApplyRecord {
                patch_id: planned.patch_id.clone(),
                version: planned.version.clone(),
                action,
                files: vec![],
                detail: Some(detail.into()),
            });
            continue;
        }
        // Always verify live target hashes as root rather than trusting the planner's
        // `already_applied` snapshot; if a target changed after planning, fall through
        // and apply the carried diff.
        let all_patched_as_root = planned.files.iter().all(|file| {
            let Some(current) = util::sha256_file(Path::new(&file.path)).ok() else {
                return false;
            };
            current == file.patched_sha256
                || is_planned_covered_by_later(
                    &plan,
                    idx,
                    planned,
                    &file.path,
                    &file.patched_sha256,
                    &current,
                )
        });
        if all_patched_as_root {
            if !packages.is_empty() {
                records.push(ApplyRecord {
                    patch_id: planned.patch_id.clone(),
                    version: planned.version.clone(),
                    action: db::PatchAction::AlreadyApplied,
                    files: vec![],
                    detail: None,
                });
            }
            continue;
        }
        let Some(diff_text) = planned.diff_utf8.as_deref() else {
            records.push(ApplyRecord {
                patch_id: planned.patch_id.clone(),
                version: planned.version.clone(),
                action: db::PatchAction::Failed,
                files: vec![],
                detail: Some("patch diff missing from plan".into()),
            });
            continue;
        };
        let diff = diff_text.as_bytes();
        let digest = sha256(diff);
        if !diff_is_approved(diff, approved_hashes) {
            eprintln!("{}: unapproved", planned.patch_id);
            records.push(ApplyRecord {
                patch_id: planned.patch_id.clone(),
                version: planned.version.clone(),
                action: db::PatchAction::Failed,
                files: vec![],
                detail: Some("diff is not approved by root".into()),
            });
            continue;
        }
        let allowed = planned
            .files
            .iter()
            .map(|f| f.path.clone())
            .collect::<Vec<_>>();
        let archive_kinds = planned
            .files
            .iter()
            .map(|file| file.archive.as_deref())
            .collect::<std::collections::HashSet<_>>();
        if archive_kinds.len() > 1 {
            records.push(ApplyRecord {
                patch_id: planned.patch_id.clone(),
                version: planned.version.clone(),
                action: db::PatchAction::UpdateConflict,
                files: vec![],
                detail: Some("patch mixes ASAR and regular file targets".into()),
            });
            continue;
        }
        let archive = archive_kinds.iter().next().copied().flatten();
        let mut pre_apply_files = Vec::with_capacity(planned.files.len());
        let mut pre_read_error = None;
        for file in &planned.files {
            match util::sha256_file(Path::new(&file.path)) {
                Ok(pre_sha) => pre_apply_files.push(StartedApplyFile {
                    path: file.path.clone(),
                    pre_apply_sha256: pre_sha,
                }),
                Err(err) => {
                    let is_not_found = err.chain().any(|cause| {
                        cause
                            .downcast_ref::<io::Error>()
                            .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
                    });
                    pre_read_error = Some(if is_not_found {
                        (db::PatchAction::TargetMissing, "target is missing")
                    } else {
                        (
                            db::PatchAction::UpdateConflict,
                            "could not hash target before privileged apply",
                        )
                    });
                    break;
                }
            }
        }
        if let Some((action, detail)) = pre_read_error {
            records.push(ApplyRecord {
                patch_id: planned.patch_id.clone(),
                version: planned.version.clone(),
                action,
                files: vec![],
                detail: Some(detail.into()),
            });
            continue;
        }
        let all_original = pre_apply_files
            .iter()
            .zip(&planned.files)
            .all(|(pre, file)| pre.pre_apply_sha256 == file.original_sha256);
        let version =
            util::package_version(&planned.package).unwrap_or_else(|| planned.version.clone());

        if let Some(j) = journal.as_deref_mut() {
            let op = StartedApplyOp {
                patch_id: planned.patch_id.clone(),
                package: planned.package.clone(),
                planned_version: planned.version.clone(),
                version: version.clone(),
                diff_utf8: diff_text.to_owned(),
                diff_digest: digest.clone(),
                archive: archive.map(str::to_owned),
                previously_applied: planned.previously_applied,
                all_original,
                files: pre_apply_files,
            };
            save_inflight_op(j.pending_dir, j.inflight_path, &op)?;
        }

        if all_original && planned.previously_applied {
            records.push(ApplyRecord {
                patch_id: planned.patch_id.clone(),
                version: planned.version.clone(),
                action: db::PatchAction::UpdateRemoved,
                files: vec![],
                detail: Some("target returned to the recorded upstream original".into()),
            });
        }
        match apply_file_patch(diff, &allowed, archive) {
            Ok(files) => {
                records.push(ApplyRecord {
                    patch_id: planned.patch_id.clone(),
                    version,
                    action: db::PatchAction::Applied,
                    files,
                    detail: Some(format!("approved diff {digest}")),
                });
            }
            Err(error) => {
                eprintln!("{}: {error:#}", planned.patch_id);
                records.push(ApplyRecord {
                    patch_id: planned.patch_id.clone(),
                    version: planned.version.clone(),
                    action: db::PatchAction::UpdateConflict,
                    files: vec![],
                    detail: Some("privileged patch apply failed; review with mend rebase".into()),
                });
            }
        }
        after_apply()?;
        if let Some(j) = journal.as_deref_mut() {
            save_pending_records(j.pending_dir, j.pending_path, &records)?;
            j.saved_count = records.len();
            remove_file_if_exists(j.inflight_path, "inflight apply operation");
        }
    }
    Ok(records)
}

fn collect_user_plan(
    username: &str,
    cmd: &mut Command,
    limit: usize,
    timeout: Duration,
) -> Option<Vec<PlannedPatch>> {
    let plan_bytes = match run_bounded_command(cmd, limit, timeout) {
        Ok((bytes, status)) => {
            if !status.success() {
                eprintln!("mend: user-side reapply plan failed for {username}");
                return None;
            }
            bytes
        }
        Err(error) => {
            eprintln!("mend: rejected reapply plan for {username}: {error:#}");
            return None;
        }
    };
    match serde_json::from_slice(&plan_bytes) {
        Ok(plan) => Some(plan),
        Err(_) => {
            eprintln!("mend: invalid JSON reapply plan from {username}");
            None
        }
    }
}

fn pending_records_path(pending_dir: &Path, username: &str) -> PathBuf {
    pending_dir.join(format!("{username}.json"))
}

fn inflight_op_path(pending_dir: &Path, username: &str) -> PathBuf {
    pending_dir.join(format!("{username}.inflight.json"))
}

fn remove_file_if_exists(path: &Path, label: &str) {
    if let Err(err) = fs::remove_file(path)
        && err.kind() != io::ErrorKind::NotFound
    {
        eprintln!(
            "mend: warning: could not remove {label} {}: {err}",
            path.display()
        );
    }
}

fn load_pending_records(path: &Path) -> Result<Option<Vec<ApplyRecord>>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                meta.is_file() && !meta.file_type().is_symlink(),
                "pending hook record must be a regular file: {}",
                path.display()
            );
            let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
            let records: Vec<ApplyRecord> = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse {}", path.display()))?;
            Ok(Some(records))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn load_inflight_op(path: &Path) -> Result<Option<StartedApplyOp>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                meta.is_file() && !meta.file_type().is_symlink(),
                "inflight hook operation must be a regular file: {}",
                path.display()
            );
            let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
            let op: StartedApplyOp = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse {}", path.display()))?;
            Ok(Some(op))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn save_pending_records(pending_dir: &Path, path: &Path, records: &[ApplyRecord]) -> Result<()> {
    let (temp_path, mut temp_file) = create_temp_file(pending_dir, ".pending")?;
    let mut guard = FileCleanupGuard::new(temp_path);
    serde_json::to_writer(&mut temp_file, records)?;
    temp_file.sync_all()?;
    drop(temp_file);
    fs::rename(guard.path(), path)
        .with_context(|| format!("persist pending hook records to {}", path.display()))?;
    guard.disarm();
    Ok(())
}

fn save_inflight_op(pending_dir: &Path, path: &Path, op: &StartedApplyOp) -> Result<()> {
    let (temp_path, mut temp_file) = create_temp_file(pending_dir, ".inflight")?;
    let mut guard = FileCleanupGuard::new(temp_path);
    serde_json::to_writer(&mut temp_file, op)?;
    temp_file.sync_all()?;
    drop(temp_file);
    fs::rename(guard.path(), path)
        .with_context(|| format!("persist inflight hook operation to {}", path.display()))?;
    guard.disarm();
    Ok(())
}

fn run_safe_git_apply(stage: &Path, diff: &[u8], reverse: bool) -> Result<bool> {
    let git_bin = if Path::new("/usr/bin/git").is_file() {
        "/usr/bin/git"
    } else {
        "git"
    };
    let mut cmd = Command::new(git_bin);
    cmd.env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    if git_bin == "/usr/bin/git" {
        cmd.env("PATH", "/usr/bin:/bin");
    } else if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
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
    cmd.args([
        "-c",
        "core.symlinks=false",
        "-c",
        "core.autocrlf=false",
        "apply",
    ]);
    if reverse {
        cmd.arg("-R");
    }
    cmd.args(["--unidiff-zero", "--whitespace=nowarn", "-p1"])
        .current_dir(stage)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut child = cmd.spawn()?;
    let write_res = {
        let mut stdin = child.stdin.take().context("git apply stdin unavailable")?;
        stdin.write_all(diff)
    };
    let status = child.wait()?;
    if !status.success() {
        return Ok(false);
    }
    write_res?;
    Ok(true)
}

fn verify_inflight_installed(
    pending_dir: &Path,
    op: &StartedApplyOp,
    live_hashes: &[String],
) -> Result<bool> {
    let allowed: Vec<String> = op.files.iter().map(|f| f.path.clone()).collect();
    let diff = op.diff_utf8.as_bytes();
    validate_diff_targets(diff, &allowed)?;
    let stage = DirCleanupGuard(create_private_temp_dir(pending_dir, ".reconcile")?);
    if op.archive.as_deref() == Some("asar") {
        // When root-owned pre-apply backups exist, verify bit-for-bit forward application
        // so non-canonical upstream ASAR headers still match deterministically.
        let backup_dir = paths::system_dir().join("backups");
        let backups: Option<Vec<PathBuf>> = op
            .files
            .iter()
            .map(|f| {
                let b = backup_dir.join(&f.pre_apply_sha256);
                let ok = fs::symlink_metadata(&b).is_ok_and(|m| {
                    m.is_file()
                        && !m.file_type().is_symlink()
                        && util::sha256_file(&b).ok().as_deref()
                            == Some(f.pre_apply_sha256.as_str())
                });
                ok.then_some(b)
            })
            .collect();
        if let Some(backups) = backups {
            let fwd = stage.0.join("fwd");
            fs::create_dir_all(&fwd)?;
            for (file, backup) in op.files.iter().zip(&backups) {
                let rel = Path::new(&file.path).strip_prefix("/")?;
                asar::extract(backup, &fwd.join(rel))?;
            }
            if run_safe_git_apply(&fwd, diff, false)? {
                let mut all_match = true;
                for (idx, ((file, backup), live_sha)) in
                    op.files.iter().zip(&backups).zip(live_hashes).enumerate()
                {
                    let rel = Path::new(&file.path).strip_prefix("/")?;
                    let packed = stage.0.join(format!("fwd-{idx}.asar"));
                    asar::pack(&fwd.join(rel), &packed, backup)?;
                    if util::sha256_file(&packed)? != *live_sha {
                        all_match = false;
                        break;
                    }
                }
                if all_match {
                    return Ok(true);
                }
            }
        }
        let rev = stage.0.join("rev");
        fs::create_dir_all(&rev)?;
        for file in &op.files {
            let target = Path::new(&file.path);
            let meta = fs::symlink_metadata(target)?;
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Ok(false);
            }
            let rel = target.strip_prefix("/")?;
            asar::extract(target, &rev.join(rel))?;
        }
        if !run_safe_git_apply(&rev, diff, true)? {
            return Ok(false);
        }
        for (idx, file) in op.files.iter().enumerate() {
            let target = Path::new(&file.path);
            let rel = target.strip_prefix("/")?;
            let packed = stage.0.join(format!("rev-{idx}.asar"));
            asar::pack(&rev.join(rel), &packed, target)?;
            if util::sha256_file(&packed)? != file.pre_apply_sha256 {
                return Ok(false);
            }
        }
        return Ok(true);
    }

    for file in &op.files {
        let target = Path::new(&file.path);
        let meta = fs::symlink_metadata(target)?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Ok(false);
        }
        let rel = target.strip_prefix("/")?;
        let mirror = stage.0.join(rel);
        if let Some(parent) = mirror.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(target, &mirror)?;
    }
    if !run_safe_git_apply(&stage.0, diff, true)? {
        return Ok(false);
    }
    for file in &op.files {
        let rel = Path::new(&file.path).strip_prefix("/")?;
        if util::sha256_file(&stage.0.join(rel))? != file.pre_apply_sha256 {
            return Ok(false);
        }
    }
    Ok(true)
}

fn reconcile_inflight_op<V>(
    username: &str,
    pending_dir: &Path,
    pending_path: &Path,
    inflight_path: &Path,
    validate_target: &mut V,
) -> Result<()>
where
    V: FnMut(&Path) -> std::result::Result<(), TargetCheckError>,
{
    let Some(op) = load_inflight_op(inflight_path)? else {
        return Ok(());
    };
    if op.files.is_empty() || validate_id(&op.patch_id).is_err() {
        eprintln!(
            "mend: clearing invalid inflight apply record for {username}: {}",
            inflight_path.display()
        );
        remove_file_if_exists(inflight_path, "inflight apply record");
        return Ok(());
    }

    let mut pending = load_pending_records(pending_path)?.unwrap_or_default();
    let already_in_pending = pending.iter().any(|rec| {
        rec.patch_id == op.patch_id
            && rec.action == db::PatchAction::Applied
            && rec.files.len() == op.files.len()
            && rec
                .files
                .iter()
                .zip(&op.files)
                .all(|(rf, of)| rf.path == of.path && rf.original_sha256 == of.pre_apply_sha256)
    });
    if already_in_pending {
        remove_file_if_exists(inflight_path, "inflight apply record");
        return Ok(());
    }

    let mut live_hashes = Vec::with_capacity(op.files.len());
    for file in &op.files {
        let target = Path::new(&file.path);
        if validate_target(target).is_err() {
            eprintln!(
                "mend: interrupted apply for {} ({username}) targets unavailable path {}; clearing inflight record",
                op.patch_id, file.path
            );
            remove_file_if_exists(inflight_path, "inflight apply record");
            return Ok(());
        }
        let Ok(live_sha) = util::sha256_file(target) else {
            eprintln!(
                "mend: interrupted apply for {} ({username}) could not read {}; clearing inflight record",
                op.patch_id, file.path
            );
            remove_file_if_exists(inflight_path, "inflight apply record");
            return Ok(());
        };
        live_hashes.push(live_sha);
    }

    if live_hashes
        .iter()
        .zip(&op.files)
        .all(|(live, file)| live == &file.pre_apply_sha256)
    {
        remove_file_if_exists(inflight_path, "inflight apply record");
        return Ok(());
    }

    if verify_inflight_installed(pending_dir, &op, &live_hashes).unwrap_or(false) {
        if op.all_original && op.previously_applied {
            pending.push(ApplyRecord {
                patch_id: op.patch_id.clone(),
                version: op.planned_version.clone(),
                action: db::PatchAction::UpdateRemoved,
                files: vec![],
                detail: Some("target returned to the recorded upstream original".into()),
            });
        }
        let files = op
            .files
            .iter()
            .zip(live_hashes)
            .map(|(f, live_sha)| ApplyFileResult {
                path: f.path.clone(),
                original_sha256: f.pre_apply_sha256.clone(),
                patched_sha256: live_sha,
            })
            .collect();
        pending.push(ApplyRecord {
            patch_id: op.patch_id,
            version: op.version,
            action: db::PatchAction::Applied,
            files,
            detail: Some(format!("approved diff {}", op.diff_digest)),
        });
        save_pending_records(pending_dir, pending_path, &pending)?;
        remove_file_if_exists(inflight_path, "inflight apply record");
        return Ok(());
    }

    eprintln!(
        "mend: interrupted apply for {} ({username}) no longer matches live targets; clearing inflight record",
        op.patch_id
    );
    remove_file_if_exists(inflight_path, "inflight apply record");
    Ok(())
}

fn deliver_user_records<R>(
    records: &[ApplyRecord],
    record_dir: &Path,
    uid: u32,
    gid: u32,
    run_record: &mut R,
) -> Result<bool>
where
    R: FnMut(&Path) -> Result<bool>,
{
    let (record_path, mut record_file) = create_user_temp_file(record_dir, "record", uid, gid)?;
    let record_guard = FileCleanupGuard::new(record_path);
    serde_json::to_writer(&mut record_file, records)?;
    record_file.sync_all()?;
    drop(record_file);
    run_record(record_guard.path())
}

#[allow(clippy::too_many_arguments)]
fn run_user_hook_session<P, V, A, R>(
    username: &str,
    has_db: bool,
    has_capture: bool,
    pending_dir: &Path,
    record_dir: &Path,
    uid: u32,
    gid: u32,
    packages: &std::collections::HashSet<String>,
    approved_hashes: &std::collections::HashSet<String>,
    fetch_plan: P,
    validate_target: V,
    apply_file_patch: A,
    run_record: R,
) -> Result<()>
where
    P: FnMut() -> Option<Vec<PlannedPatch>>,
    V: FnMut(&Path) -> std::result::Result<(), TargetCheckError>,
    A: FnMut(&[u8], &[String], Option<&str>) -> Result<Vec<ApplyFileResult>>,
    R: FnMut(&Path) -> Result<bool>,
{
    run_user_hook_session_with_after_apply(
        username,
        has_db,
        has_capture,
        pending_dir,
        record_dir,
        uid,
        gid,
        packages,
        approved_hashes,
        fetch_plan,
        validate_target,
        apply_file_patch,
        run_record,
        || Ok(()),
    )
}

#[allow(clippy::too_many_arguments)]
fn run_user_hook_session_with_after_apply<P, V, A, R, H>(
    username: &str,
    has_db: bool,
    has_capture: bool,
    pending_dir: &Path,
    record_dir: &Path,
    uid: u32,
    gid: u32,
    packages: &std::collections::HashSet<String>,
    approved_hashes: &std::collections::HashSet<String>,
    mut fetch_plan: P,
    mut validate_target: V,
    apply_file_patch: A,
    mut run_record: R,
    after_apply: H,
) -> Result<()>
where
    P: FnMut() -> Option<Vec<PlannedPatch>>,
    V: FnMut(&Path) -> std::result::Result<(), TargetCheckError>,
    A: FnMut(&[u8], &[String], Option<&str>) -> Result<Vec<ApplyFileResult>>,
    R: FnMut(&Path) -> Result<bool>,
    H: FnMut() -> Result<()>,
{
    let pending_path = pending_records_path(pending_dir, username);
    let inflight_path = inflight_op_path(pending_dir, username);
    reconcile_inflight_op(
        username,
        pending_dir,
        &pending_path,
        &inflight_path,
        &mut validate_target,
    )?;

    if let Some(pending) = load_pending_records(&pending_path)? {
        if !pending.is_empty() {
            let recorded = deliver_user_records(&pending, record_dir, uid, gid, &mut run_record)?;
            if !recorded {
                eprintln!(
                    "mend: retrying pending user-side recording failed for {username}; keeping {}",
                    pending_path.display()
                );
                return Ok(());
            }
        }
        remove_file_if_exists(&pending_path, "recorded pending file");
    }

    let mut journal = PendingJournal {
        pending_dir,
        pending_path: &pending_path,
        inflight_path: &inflight_path,
        saved_count: 0,
    };
    let records = if has_db {
        if let Some(plan) = fetch_plan() {
            process_planned_patches_with_journal(
                username,
                plan,
                packages,
                approved_hashes,
                validate_target,
                apply_file_patch,
                Some(&mut journal),
                after_apply,
            )?
        } else {
            // Planner failed or timed out: route users with captured launchers through
            // the empty-record path so desktop captures still synchronize independently.
            Vec::new()
        }
    } else {
        Vec::new()
    };

    if records.is_empty() && !has_capture {
        return Ok(());
    }

    let persisted_pending = if !records.is_empty() {
        if journal.saved_count != records.len() {
            save_pending_records(pending_dir, &pending_path, &records)?;
        }
        true
    } else {
        false
    };

    let recorded = deliver_user_records(&records, record_dir, uid, gid, &mut run_record)?;
    if recorded {
        if persisted_pending {
            remove_file_if_exists(&pending_path, "recorded pending file");
        }
    } else if persisted_pending {
        eprintln!(
            "mend: user-side recording failed for {username}; pending results kept at {}",
            pending_path.display()
        );
    } else {
        eprintln!("mend: user-side recording failed for {username}");
    }
    Ok(())
}

pub(super) fn reapply_for_home_users(packages: &std::collections::HashSet<String>) -> Result<()> {
    prepare_system_dir()?;
    let pending_dir = prepare_system_subdir("pending")?;
    let approved_hashes = read_approved_hashes()?;
    let users_file = Path::new("/etc/mend/users");
    let homes = if users_file.is_file() {
        fs::read_to_string(users_file)?
            .lines()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .filter_map(|name| safe_username(name).then(|| user_record(name)).flatten())
            .collect::<Vec<_>>()
    } else {
        fs::read_dir("/home")?
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                safe_username(&name).then(|| user_record(&name)).flatten()
            })
            .collect::<Vec<_>>()
    };
    let executable = resolve_reapply_binary()?;
    let mut sorted_pkgs: Vec<&String> = packages
        .iter()
        .filter(|pkg| !pkg.is_empty() && !pkg.starts_with('-'))
        .collect();
    sorted_pkgs.sort();

    for (username, home, uid, gid) in homes {
        let data = home.join(".local/share/mend");
        if fs::symlink_metadata(&data)
            .ok()
            .is_none_or(|m| m.uid() != uid || !m.is_dir())
        {
            continue;
        }
        let db_path = data.join("mend.db");
        let capture_dir = data.join("capture");
        let has_db = fs::symlink_metadata(&db_path)
            .ok()
            .is_some_and(|m| m.uid() == uid && m.is_file());
        let has_capture = fs::symlink_metadata(&capture_dir)
            .ok()
            .is_some_and(|m| m.uid() == uid && m.is_dir());
        if !has_db && !has_capture {
            continue;
        }

        run_user_hook_session(
            &username,
            has_db,
            has_capture,
            &pending_dir,
            Path::new("/run"),
            uid,
            gid,
            packages,
            &approved_hashes,
            || {
                // Never open user WAL SQLite DB or read user home files as UID 0.
                // Delegate planning to the unprivileged user and capture bounded JSON
                // under a single runtime deadline across stdout read and process exit.
                let mut plan_cmd = Command::new("runuser");
                plan_cmd
                    .args(["-u", &username, "--"])
                    .arg(&executable)
                    .args(["reapply", "--plan"]);
                if !sorted_pkgs.is_empty() {
                    plan_cmd.arg("--pkgs").args(&sorted_pkgs);
                }
                plan_cmd
                    .env("HOME", &home)
                    .env("XDG_DATA_HOME", home.join(".local/share"))
                    .env("XDG_CONFIG_HOME", home.join(".config"));
                collect_user_plan(
                    &username,
                    &mut plan_cmd,
                    MAX_USER_PLAN_BYTES,
                    PLANNER_TIMEOUT,
                )
            },
            |target| {
                if !target.exists() {
                    return Err(TargetCheckError::Missing);
                }
                validate_privileged_target(target)
                    .map(|_| ())
                    .map_err(|_| TargetCheckError::Unsafe)
            },
            |diff, allowed, archive| privileged_apply_bytes(diff, allowed, archive, false),
            |record_path| {
                let status = Command::new("runuser")
                    .args(["-u", &username, "--"])
                    .arg(&executable)
                    .args(["reapply", "--record"])
                    .arg(record_path)
                    .env("HOME", &home)
                    .env("XDG_DATA_HOME", home.join(".local/share"))
                    .env("XDG_CONFIG_HOME", home.join(".config"))
                    .env(
                        "DBUS_SESSION_BUS_ADDRESS",
                        format!("unix:path=/run/user/{uid}/bus"),
                    )
                    .status()
                    .with_context(|| format!("record reapply results for {username}"))?;
                Ok(status.success())
            },
        )?;
    }
    Ok(())
}

pub(super) fn user_record(name: &str) -> Option<(String, PathBuf, u32, u32)> {
    let cname = std::ffi::CString::new(name).ok()?;
    let pw = unsafe { libc::getpwnam(cname.as_ptr()) };
    if pw.is_null() {
        return None;
    }
    let pw = unsafe { &*pw };
    let home = PathBuf::from(
        unsafe { std::ffi::CStr::from_ptr(pw.pw_dir) }
            .to_string_lossy()
            .into_owned(),
    );
    let uid = pw.pw_uid;
    let gid = pw.pw_gid;
    if !home.is_dir() || fs::metadata(&home).ok()?.uid() != uid {
        return None;
    }
    Some((name.to_owned(), home, uid, gid))
}

struct PendingDbUpdate {
    patch_id: String,
    version: String,
    result_action: db::PatchAction,
    status: Option<db::PatchStatus>,
    detail: Option<String>,
    notify_package: Option<String>,
}

fn is_unrecoverable_meta_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<toml::de::Error>().is_some()
            || cause.downcast_ref::<io::Error>().is_some_and(|io_err| {
                matches!(
                    io_err.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::InvalidData
                        | io::ErrorKind::NotADirectory
                        | io::ErrorKind::IsADirectory
                        | io::ErrorKind::PermissionDenied
                )
            })
    })
}

pub(super) fn record_hook_results(record_path: &Path) -> Result<()> {
    let records: Vec<ApplyRecord> = serde_json::from_slice(&fs::read(record_path)?)?;
    if records.is_empty() {
        sync_all_captured_desktops()?;
        return Ok(());
    }

    let mut conn = db::open()?;
    let mut db_updates = Vec::with_capacity(records.len());
    for record in records {
        validate_id(&record.patch_id)?;
        let Some(row) = db::get_patch(&conn, &record.patch_id)? else {
            eprintln!(
                "mend: acknowledging obsolete pending hook result for {}: patch is no longer in database",
                record.patch_id
            );
            continue;
        };
        let is_disabled = row.status == db::PatchStatus::Disabled;
        let mut result_action = record.action;
        let needs_meta = matches!(
            record.action,
            db::PatchAction::Applied
                | db::PatchAction::NeedsRebase
                | db::PatchAction::UpdateConflict
        );
        let mut meta = if needs_meta {
            match store::load_meta(&record.patch_id) {
                Ok(meta) => Some(meta),
                Err(err) if is_unrecoverable_meta_error(&err) => {
                    eprintln!(
                        "mend: acknowledging obsolete pending hook result for {}: patch metadata could not be loaded ({err:#})",
                        record.patch_id
                    );
                    continue;
                }
                Err(err) => return Err(err),
            }
        } else {
            None
        };
        match record.action {
            db::PatchAction::Applied => {
                let meta = meta.as_mut().expect("apply records load patch metadata");
                let status = if meta.kind == db::PatchKind::Override {
                    if is_disabled {
                        result_action = db::PatchAction::SkippedDisabled;
                    } else if !sync_desktop_override(meta)? {
                        result_action = db::PatchAction::AlreadyApplied;
                    }
                    None
                } else {
                    if record
                        .files
                        .iter()
                        .any(|result| !meta.files.iter().any(|f| f.path == result.path))
                    {
                        eprintln!(
                            "mend: acknowledging obsolete pending hook result for {}: recorded target is no longer in patch metadata",
                            record.patch_id
                        );
                        continue;
                    }
                    for result in record.files {
                        let file = meta
                            .files
                            .iter_mut()
                            .find(|f| f.path == result.path)
                            .expect("validated record target exists in patch metadata");
                        file.original_sha256 = result.original_sha256;
                        file.patched_sha256 = result.patched_sha256;
                    }
                    meta.version = record.version;
                    save_meta(&store::patch_dir(&record.patch_id), meta)?;
                    store::commit(&format!("hook reapply {}", record.patch_id))?;
                    if is_disabled {
                        None
                    } else {
                        Some(db::PatchStatus::Active)
                    }
                };
                let verify_note = if !is_disabled && result_action == db::PatchAction::Applied {
                    check_post_apply_verify(&record.patch_id, meta)
                } else {
                    None
                };
                let detail = combine_detail(record.detail.as_deref(), verify_note);
                db_updates.push(PendingDbUpdate {
                    patch_id: record.patch_id,
                    version: meta.version.clone(),
                    result_action,
                    status,
                    detail,
                    notify_package: None,
                });
            }
            db::PatchAction::NeedsRebase | db::PatchAction::UpdateConflict => {
                let meta = meta.as_ref().expect("conflict records load patch metadata");
                db_updates.push(PendingDbUpdate {
                    patch_id: record.patch_id,
                    version: meta.version.clone(),
                    result_action: record.action,
                    status: (!is_disabled).then_some(db::PatchStatus::NeedsRebase),
                    detail: record.detail,
                    notify_package: (!is_disabled).then(|| meta.package.clone()),
                });
            }
            action => {
                db_updates.push(PendingDbUpdate {
                    patch_id: record.patch_id,
                    version: record.version,
                    result_action: action,
                    status: None,
                    detail: record.detail,
                    notify_package: None,
                });
            }
        }
    }

    sync_all_captured_desktops()?;

    // Commit all status and event updates in one atomic transaction so retries
    // after any earlier failure never leave partial DB state or duplicate events.
    let tx = conn.transaction()?;
    for update in &db_updates {
        let Some(row) = db::get_patch(&tx, &update.patch_id)? else {
            continue;
        };
        if let Some(status) = update.status
            && row.status != db::PatchStatus::Disabled
        {
            db::set_patch_status(&tx, &update.patch_id, status)?;
        }
        db::add_patch_event(
            &tx,
            &update.patch_id,
            Some(&update.version),
            update.result_action,
            update.detail.as_deref(),
        )?;
    }
    tx.commit()?;

    for update in &db_updates {
        if let Some(package) = update.notify_package.as_deref() {
            util::notify(
                &format!("{package} update broke a patch"),
                &format!("Run: mend rebase {}", update.patch_id),
                None,
            );
        }
        println!("{}: {}", update.patch_id, update.result_action);
    }
    Ok(())
}

pub(super) fn safe_username(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::test_support::{ENV_LOCK, configure_test_home};

    #[test]
    fn stable_order_puts_overrides_first_then_respects_explicit_order() {
        let row = |id: &str, kind: db::PatchKind, order: i64| db::PatchRow {
            id: id.into(),
            package: "demo".into(),
            kind,
            status: db::PatchStatus::Active,
            created: 1,
            order,
            crash_id: None,
        };
        let mut rows = [
            row("demo/second", db::PatchKind::File, 20),
            row("demo/first", db::PatchKind::File, 10),
            row("demo/override", db::PatchKind::Override, 99),
        ];
        rows.sort_by(reapply_order);
        assert_eq!(
            rows.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(),
            ["demo/override", "demo/first", "demo/second"]
        );
    }

    #[test]
    fn file_cleanup_guard_deletes_temp_file_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record.json");
        fs::write(&path, b"[]").unwrap();
        {
            let guard = FileCleanupGuard::new(path.clone());
            assert!(guard.path().is_file());
        }
        assert!(!path.exists());

        let kept = dir.path().join("kept.json");
        fs::write(&kept, b"[]").unwrap();
        {
            let mut guard = FileCleanupGuard::new(kept.clone());
            guard.disarm();
        }
        assert!(kept.is_file());
    }

    #[test]
    fn dry_run_reports_outcomes_without_mutating_files_meta_or_db() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("dry"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/dry";
        let conn = db::open().unwrap();
        let initial_events = db::patch_events(&conn, id).unwrap().len();
        let initial_meta = fs::read_to_string(store::patch_dir(id).join("meta.toml")).unwrap();

        // Already applied.
        assert_eq!(
            reapply_one_with_options(id, true).unwrap(),
            ReapplyOutcome::AlreadyApplied
        );
        assert_eq!(db::patch_events(&conn, id).unwrap().len(), initial_events);

        // Updated upstream file -> would-apply without touching file/meta/DB.
        fs::write(&target, "before\nkeep\nupstream line\n").unwrap();
        assert_eq!(
            reapply_one_with_options(id, true).unwrap(),
            ReapplyOutcome::WouldApply
        );
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "before\nkeep\nupstream line\n"
        );
        assert_eq!(
            fs::read_to_string(store::patch_dir(id).join("meta.toml")).unwrap(),
            initial_meta
        );
        assert_eq!(db::patch_events(&conn, id).unwrap().len(), initial_events);

        // Conflicting upstream file -> needs-rebase without changing DB status.
        fs::write(&target, "conflict\n").unwrap();
        assert_eq!(
            reapply_one_with_options(id, true).unwrap(),
            ReapplyOutcome::NeedsRebase
        );
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Active
        );
        assert_eq!(db::patch_events(&conn, id).unwrap().len(), initial_events);

        // Missing target -> target-missing without recording DB event.
        fs::remove_file(&target).unwrap();
        assert_eq!(
            reapply_one_with_options(id, true).unwrap(),
            ReapplyOutcome::TargetMissing
        );
        assert_eq!(db::patch_events(&conn, id).unwrap().len(), initial_events);

        // Disabled -> skipped-disabled without recording DB event.
        db::set_patch_status(&conn, id, db::PatchStatus::Disabled).unwrap();
        assert_eq!(
            reapply_one_with_options(id, true).unwrap(),
            ReapplyOutcome::SkippedDisabled
        );
        assert_eq!(db::patch_events(&conn, id).unwrap().len(), initial_events);
    }

    #[test]
    fn reapply_records_verify_cmd_warning_when_check_fails() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture_cmd(
            std::slice::from_ref(&target_s),
            Some("checked"),
            None,
            None,
            false,
            None,
            Some("exit 1"),
            &[],
            None,
        )
        .unwrap();
        let id = "local/checked";

        // Simulate upstream update that reapplies cleanly, then verify_cmd fails.
        fs::write(&target, "before\nkeep\nnew line\n").unwrap();
        assert_eq!(reapply_one(id).unwrap(), ReapplyOutcome::Applied);
        let conn = db::open().unwrap();
        let last = db::patch_events(&conn, id).unwrap().pop().unwrap();
        assert_eq!(last.action, db::PatchAction::Applied);
        if unsafe { libc::geteuid() } == 0 {
            // Under EUID 0, reapply skips verify_cmd for safety.
            assert_eq!(last.detail.as_deref(), Some("reapplied on updated files"));
        } else {
            assert!(
                last.detail
                    .as_deref()
                    .is_some_and(|d| d.contains("verify_cmd failed")),
                "expected verify_cmd warning in detail, got {:?}",
                last.detail
            );
        }
    }

    #[test]
    fn check_post_apply_verify_formats_warnings_and_skips_for_root() {
        // Root EUID skips running verify_cmd entirely.
        let mut invoked = false;
        let root_note = check_post_apply_verify_with("demo/p", Some("exit 1"), 0, |_| {
            invoked = true;
            Ok(false)
        });
        assert!(!invoked, "verify_cmd must not be invoked when EUID is 0");
        assert!(root_note.is_none());

        // Non-root pass -> no warning.
        assert_eq!(
            check_post_apply_verify_with("demo/p", Some("true"), 1000, |_| Ok(true)),
            None
        );

        // Non-root fail -> "verify_cmd failed" combined cleanly with base detail.
        let fail_note = check_post_apply_verify_with("demo/p", Some("false"), 1000, |_| Ok(false));
        assert_eq!(fail_note.as_deref(), Some("verify_cmd failed"));
        assert_eq!(
            combine_detail(Some("reapplied on updated files"), fail_note).as_deref(),
            Some("reapplied on updated files; verify_cmd failed")
        );

        // Non-root error -> "verify_cmd error: ..."
        let err_note =
            check_post_apply_verify_with("demo/p", Some("sleep 99"), 1000, |_| bail!("timed out"));
        assert_eq!(err_note.as_deref(), Some("verify_cmd error: timed out"));
    }

    #[test]
    fn build_user_plan_reflects_patch_states_without_creating_missing_db() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));

        // Before any DB exists, build_user_plan returns empty and does NOT create mend.db.
        assert!(!paths::db_path().exists());
        assert!(build_user_plan(&[]).unwrap().is_empty());
        assert!(!paths::db_path().exists());

        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("planned"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/planned";

        // Already applied right after capture -> already_applied = true, diff_utf8 still
        // carried so root can re-apply if the live target changes after planning.
        let plan = build_user_plan(&[]).unwrap();
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].patch_id, id);
        assert!(plan[0].already_applied);
        assert!(plan[0].previously_applied);
        assert!(!plan[0].target_missing);
        assert!(
            plan[0]
                .diff_utf8
                .as_deref()
                .is_some_and(|d| d.contains("-before") && d.contains("+after"))
        );

        // Package filter excludes non-matching packages.
        assert!(build_user_plan(&["other-pkg".into()]).unwrap().is_empty());
        assert_eq!(build_user_plan(&["local".into()]).unwrap().len(), 1);

        // Upstream restores original -> already_applied = false, diff_utf8 populated.
        fs::write(&target, "before\nkeep\n").unwrap();
        let plan = build_user_plan(&[]).unwrap();
        assert_eq!(plan.len(), 1);
        assert!(!plan[0].already_applied);
        assert!(plan[0].previously_applied);
        assert!(
            plan[0]
                .diff_utf8
                .as_deref()
                .is_some_and(|d| d.contains("-before") && d.contains("+after"))
        );

        // JSON round-trip of PlannedPatch.
        let encoded = serde_json::to_vec(&plan).unwrap();
        let decoded: Vec<PlannedPatch> = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, plan);

        // Missing target sets target_missing = true while still carrying readable diff_utf8
        // so root can validate live paths if a package transaction recreates the target.
        fs::remove_file(&target).unwrap();
        let plan = build_user_plan(&[]).unwrap();
        assert!(plan[0].target_missing);
        assert!(
            plan[0]
                .diff_utf8
                .as_deref()
                .is_some_and(|d| d.contains("-before") && d.contains("+after"))
        );

        // Corrupt meta.toml reports generic error without leaking raw TOML contents.
        fs::write(
            store::patch_dir(id).join("meta.toml"),
            "root_secret_token = [unclosed",
        )
        .unwrap();
        let plan = build_user_plan(&[]).unwrap();
        let err_msg = plan[0].error.as_deref().unwrap();
        assert!(!err_msg.contains("root_secret_token"));
        assert_eq!(err_msg, "invalid or unreadable patch metadata");
    }

    #[test]
    fn read_bounded_enforces_byte_cap() {
        let ok = read_bounded(io::Cursor::new(vec![b'a'; 16]), 16).unwrap();
        assert_eq!(ok.len(), 16);
        assert!(read_bounded(io::Cursor::new(vec![b'a'; 17]), 16).is_err());
    }

    #[test]
    fn run_bounded_command_enforces_single_deadline_across_read_and_wait() {
        // 1. Normal fast command succeeds.
        let mut ok_cmd = Command::new("sh");
        ok_cmd.args(["-c", "printf '[]'"]);
        let (bytes, status) =
            run_bounded_command(&mut ok_cmd, 1024, Duration::from_secs(2)).unwrap();
        assert!(status.success());
        assert_eq!(bytes, b"[]");

        // 2. Output exceeding byte limit terminates child and fails.
        let mut big_cmd = Command::new("sh");
        big_cmd.args(["-c", "printf '0123456789abcdefX'; sleep 5"]);
        let err = run_bounded_command(&mut big_cmd, 16, Duration::from_secs(2)).unwrap_err();
        assert!(
            err.to_string().contains("exceeded 16 byte limit"),
            "unexpected error: {err:#}"
        );

        // 3. Stalling while holding stdout open hits the timeout quickly.
        let mut read_stall = Command::new("sh");
        read_stall.args(["-c", "sleep 10"]);
        let started = Instant::now();
        let err =
            run_bounded_command(&mut read_stall, 1024, Duration::from_millis(120)).unwrap_err();
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err:#}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "read stall took too long: {:?}",
            started.elapsed()
        );

        // 4. Closing stdout early and then stalling before exit hits the SAME deadline.
        let mut wait_stall = Command::new("sh");
        wait_stall.args(["-c", "printf '[]'; exec >&-; sleep 10"]);
        let started = Instant::now();
        let err =
            run_bounded_command(&mut wait_stall, 1024, Duration::from_millis(120)).unwrap_err();
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err:#}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "wait stall took too long: {:?}",
            started.elapsed()
        );

        // 5. Slow trickle across read phase hits the single total deadline.
        let mut trickle = Command::new("sh");
        trickle.args(["-c", "while true; do printf a; sleep 0.03; done"]);
        let started = Instant::now();
        let err = run_bounded_command(&mut trickle, 1024, Duration::from_millis(150)).unwrap_err();
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err:#}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "trickle stall took too long: {:?}",
            started.elapsed()
        );

        // 6. When one user's planner stalls and times out, later users still get processed.
        let users = [
            ("stalled-user", "sleep 10"),
            ("healthy-user", "printf '[]'"),
        ];
        let mut succeeded = Vec::new();
        for (user, script) in users {
            let mut cmd = Command::new("sh");
            cmd.args(["-c", script]);
            if let Some(plan) = collect_user_plan(user, &mut cmd, 1024, Duration::from_millis(120))
            {
                assert!(plan.is_empty());
                succeeded.push(user);
            }
        }
        assert_eq!(succeeded, vec!["healthy-user"]);
    }

    #[test]
    fn resolve_reapply_binary_strips_deleted_suffix_and_rejects_unsafe_preferred() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let real_bin = dir.path().join("mend");
        fs::write(&real_bin, b"elf").unwrap();
        fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o755)).unwrap();

        // Symlinked preferred binary is never selected.
        let link_pref = dir.path().join("mend-link");
        std::os::unix::fs::symlink(&real_bin, &link_pref).unwrap();
        let deleted_exe = PathBuf::from(format!("{} (deleted)", real_bin.display()));
        let resolved = resolve_reapply_binary_with(&link_pref, Ok(deleted_exe)).unwrap();
        assert_eq!(resolved, real_bin);

        // Group/world-writable preferred binary is rejected even if file exists.
        let writable_pref = dir.path().join("mend-writable");
        fs::write(&writable_pref, b"elf").unwrap();
        fs::set_permissions(&writable_pref, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(!is_safe_system_binary(&writable_pref));

        // Missing target behind " (deleted)" falls back to original path.
        let missing_deleted = dir.path().join("gone (deleted)");
        let resolved =
            resolve_reapply_binary_with(&link_pref, Ok(missing_deleted.clone())).unwrap();
        assert_eq!(resolved, missing_deleted);
    }

    #[test]
    fn process_planned_patches_skips_noops_when_unfiltered_and_enforces_approval_and_sanitization()
    {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("demo.js");
        let original_bytes = b"old\n";
        fs::write(&target, original_bytes).unwrap();
        let original_sha = sha256(original_bytes);
        let patched_sha = sha256(b"new\n");
        let target_str = target.to_string_lossy().into_owned();
        let already_target = dir.path().join("already.js");
        fs::write(&already_target, b"new\n").unwrap();
        let already_target_str = already_target.to_string_lossy().into_owned();
        let diff = format!("--- a{target_str}\n+++ b{target_str}\n@@ -1 +1 @@\n-old\n+new\n");
        let diff_hash = sha256(diff.as_bytes());
        let approved = std::collections::HashSet::from([diff_hash.clone()]);

        let make_plan = || {
            vec![
                // Invalid patch_id must be skipped.
                PlannedPatch {
                    patch_id: "../etc/passwd".into(),
                    package: "demo".into(),
                    version: "1.0".into(),
                    kind: db::PatchKind::File,
                    status: db::PatchStatus::Active,
                    files: vec![],
                    diff_utf8: None,
                    previously_applied: false,
                    already_applied: false,
                    target_missing: false,
                    override_only: false,
                    error: None,
                },
                // Already applied (verified live) -> skipped when packages is empty, recorded when filtered.
                PlannedPatch {
                    patch_id: "demo/already".into(),
                    package: "demo".into(),
                    version: "1.0".into(),
                    kind: db::PatchKind::File,
                    status: db::PatchStatus::Active,
                    files: vec![PlannedFile {
                        path: already_target_str.clone(),
                        original_sha256: original_sha.clone(),
                        patched_sha256: patched_sha.clone(),
                        archive: None,
                    }],
                    diff_utf8: None,
                    previously_applied: true,
                    already_applied: true,
                    target_missing: false,
                    override_only: false,
                    error: None,
                },
                // Disabled -> skipped when packages is empty, recorded when filtered.
                PlannedPatch {
                    patch_id: "demo/disabled".into(),
                    package: "demo".into(),
                    version: "1.0".into(),
                    kind: db::PatchKind::File,
                    status: db::PatchStatus::Disabled,
                    files: vec![],
                    diff_utf8: None,
                    previously_applied: false,
                    already_applied: false,
                    target_missing: false,
                    override_only: false,
                    error: None,
                },
                // Arbitrary raw error text must be sanitized.
                PlannedPatch {
                    patch_id: "demo/badmeta".into(),
                    package: "demo".into(),
                    version: "1.0".into(),
                    kind: db::PatchKind::File,
                    status: db::PatchStatus::Active,
                    files: vec![],
                    diff_utf8: None,
                    previously_applied: false,
                    already_applied: false,
                    target_missing: false,
                    override_only: false,
                    error: Some("root:$6$secret_shadow_hash:19000".into()),
                },
                // Unapproved diff must fail without invoking privileged apply.
                PlannedPatch {
                    patch_id: "demo/unapproved".into(),
                    package: "demo".into(),
                    version: "1.0".into(),
                    kind: db::PatchKind::File,
                    status: db::PatchStatus::Active,
                    files: vec![PlannedFile {
                        path: target_str.clone(),
                        original_sha256: original_sha.clone(),
                        patched_sha256: patched_sha.clone(),
                        archive: None,
                    }],
                    diff_utf8: Some("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n".into()),
                    previously_applied: false,
                    already_applied: false,
                    target_missing: false,
                    override_only: false,
                    error: None,
                },
                // Approved diff with original content on disk -> UpdateRemoved + Applied.
                PlannedPatch {
                    patch_id: "demo/approved".into(),
                    package: "demo".into(),
                    version: "1.0".into(),
                    kind: db::PatchKind::File,
                    status: db::PatchStatus::Active,
                    files: vec![PlannedFile {
                        path: target_str.clone(),
                        original_sha256: original_sha.clone(),
                        patched_sha256: patched_sha.clone(),
                        archive: None,
                    }],
                    diff_utf8: Some(diff.clone()),
                    previously_applied: true,
                    already_applied: false,
                    target_missing: false,
                    override_only: false,
                    error: None,
                },
            ]
        };

        // 1. Empty package filter (e.g. APT hook): skips AlreadyApplied & SkippedDisabled!
        let empty_pkgs = std::collections::HashSet::new();
        let mut applied_count = 0usize;
        let records = process_planned_patches(
            "alice",
            make_plan(),
            &empty_pkgs,
            &approved,
            |_| Ok(()),
            |_, allowed, _| {
                applied_count += 1;
                Ok(vec![ApplyFileResult {
                    path: allowed[0].clone(),
                    original_sha256: original_sha.clone(),
                    patched_sha256: patched_sha.clone(),
                }])
            },
        );
        assert_eq!(applied_count, 1);
        assert!(!records.iter().any(|r| r.patch_id == "../etc/passwd"));
        assert!(!records.iter().any(|r| r.patch_id == "demo/already"));
        assert!(!records.iter().any(|r| r.patch_id == "demo/disabled"));

        let badmeta = records
            .iter()
            .find(|r| r.patch_id == "demo/badmeta")
            .unwrap();
        assert_eq!(badmeta.action, db::PatchAction::Failed);
        assert!(
            !badmeta
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("secret_shadow_hash")
        );

        let unapproved = records
            .iter()
            .find(|r| r.patch_id == "demo/unapproved")
            .unwrap();
        assert_eq!(unapproved.action, db::PatchAction::Failed);
        assert_eq!(
            unapproved.detail.as_deref(),
            Some("diff is not approved by root")
        );

        let approved_actions: Vec<_> = records
            .iter()
            .filter(|r| r.patch_id == "demo/approved")
            .map(|r| r.action)
            .collect();
        assert_eq!(
            approved_actions,
            vec![db::PatchAction::UpdateRemoved, db::PatchAction::Applied]
        );

        // 2. Non-empty package filter: includes AlreadyApplied & SkippedDisabled for matched package.
        let filtered_pkgs = std::collections::HashSet::from(["demo".to_owned()]);
        let filtered_records = process_planned_patches(
            "alice",
            make_plan(),
            &filtered_pkgs,
            &approved,
            |_| Ok(()),
            |_, allowed, _| {
                Ok(vec![ApplyFileResult {
                    path: allowed[0].clone(),
                    original_sha256: original_sha.clone(),
                    patched_sha256: patched_sha.clone(),
                }])
            },
        );
        assert!(filtered_records.iter().any(|r| {
            r.patch_id == "demo/already" && r.action == db::PatchAction::AlreadyApplied
        }));
        assert!(filtered_records.iter().any(|r| {
            r.patch_id == "demo/disabled" && r.action == db::PatchAction::SkippedDisabled
        }));
    }

    #[test]
    fn process_planned_patches_applies_when_target_changed_after_already_applied_plan() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("demo.js");
        let original_bytes = b"old\n";
        let patched_bytes = b"new\n";
        let original_sha = sha256(original_bytes);
        let patched_sha = sha256(patched_bytes);
        let target_str = target.to_string_lossy().into_owned();
        let diff = format!("--- a{target_str}\n+++ b{target_str}\n@@ -1 +1 @@\n-old\n+new\n");
        let approved = std::collections::HashSet::from([sha256(diff.as_bytes())]);

        // Planner snapshotted `already_applied = true`, carrying `diff_utf8`.
        // Before root runs, the target reverts to `original_bytes`.
        fs::write(&target, original_bytes).unwrap();
        let plan = vec![PlannedPatch {
            patch_id: "demo/stale-already".into(),
            package: "demo".into(),
            version: "1.0".into(),
            kind: db::PatchKind::File,
            status: db::PatchStatus::Active,
            files: vec![PlannedFile {
                path: target_str.clone(),
                original_sha256: original_sha.clone(),
                patched_sha256: patched_sha.clone(),
                archive: None,
            }],
            diff_utf8: Some(diff),
            previously_applied: true,
            already_applied: true,
            target_missing: false,
            override_only: false,
            error: None,
        }];

        let mut applied_calls = 0usize;
        let pkgs = std::collections::HashSet::from(["demo".to_owned()]);
        let records = process_planned_patches(
            "alice",
            plan,
            &pkgs,
            &approved,
            |_| Ok(()),
            |_, allowed, _| {
                applied_calls += 1;
                Ok(vec![ApplyFileResult {
                    path: allowed[0].clone(),
                    original_sha256: original_sha.clone(),
                    patched_sha256: patched_sha.clone(),
                }])
            },
        );
        assert_eq!(applied_calls, 1, "root must apply instead of skipping");
        assert!(
            !records
                .iter()
                .any(|r| r.action == db::PatchAction::AlreadyApplied),
            "must not report AlreadyApplied when live target changed: {records:?}"
        );
        assert_eq!(
            records.iter().map(|r| r.action).collect::<Vec<_>>(),
            vec![db::PatchAction::UpdateRemoved, db::PatchAction::Applied]
        );

        // Stacked active later patch covering an earlier patch's output still counts as applied.
        let stacked_bytes = b"newer\n";
        let stacked_sha = sha256(stacked_bytes);
        fs::write(&target, stacked_bytes).unwrap();
        let stacked_plan = vec![
            PlannedPatch {
                patch_id: "demo/first".into(),
                package: "demo".into(),
                version: "1.0".into(),
                kind: db::PatchKind::File,
                status: db::PatchStatus::Active,
                files: vec![PlannedFile {
                    path: target_str.clone(),
                    original_sha256: original_sha.clone(),
                    patched_sha256: patched_sha.clone(),
                    archive: None,
                }],
                diff_utf8: None,
                previously_applied: true,
                already_applied: true,
                target_missing: false,
                override_only: false,
                error: None,
            },
            PlannedPatch {
                patch_id: "demo/second".into(),
                package: "demo".into(),
                version: "1.0".into(),
                kind: db::PatchKind::File,
                status: db::PatchStatus::Active,
                files: vec![PlannedFile {
                    path: target_str,
                    original_sha256: patched_sha,
                    patched_sha256: stacked_sha,
                    archive: None,
                }],
                diff_utf8: None,
                previously_applied: true,
                already_applied: true,
                target_missing: false,
                override_only: false,
                error: None,
            },
        ];
        let mut stacked_calls = 0usize;
        let stacked_records = process_planned_patches(
            "alice",
            stacked_plan,
            &pkgs,
            &approved,
            |_| Ok(()),
            |_, _, _| {
                stacked_calls += 1;
                Ok(vec![])
            },
        );
        assert_eq!(stacked_calls, 0);
        assert_eq!(
            stacked_records.iter().map(|r| r.action).collect::<Vec<_>>(),
            vec![
                db::PatchAction::AlreadyApplied,
                db::PatchAction::AlreadyApplied
            ]
        );
    }

    #[test]
    fn reapply_cmd_dry_run_reports_errors_and_stays_readonly_on_fresh_home() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));

        // Fresh home with no DB: dry-run returns 0 and does not create mend.db.
        assert!(!paths::db_path().exists());
        assert_eq!(reapply_cmd(vec![], false, None, true).unwrap(), 0);
        assert!(!paths::db_path().exists());

        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();
        capture(
            std::slice::from_ref(&target_s),
            Some("broken-dry"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/broken-dry";

        // Healthy patch -> exit status 0.
        assert_eq!(reapply_cmd(vec![], false, None, true).unwrap(), 0);

        // Corrupt meta.toml -> dry-run returns exit status 1.
        fs::write(store::patch_dir(id).join("meta.toml"), "broken = [").unwrap();
        assert_eq!(reapply_cmd(vec![], false, None, true).unwrap(), 1);
    }

    #[test]
    fn process_planned_patches_revalidates_target_missing_when_recreated_and_preserves_when_absent()
    {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("demo.js");
        let original_bytes = b"old\n";
        let patched_bytes = b"new\n";
        let original_sha = sha256(original_bytes);
        let patched_sha = sha256(patched_bytes);
        let target_str = target.to_string_lossy().into_owned();
        let diff = format!("--- a{target_str}\n+++ b{target_str}\n@@ -1 +1 @@\n-old\n+new\n");
        let approved = std::collections::HashSet::from([sha256(diff.as_bytes())]);
        let pkgs = std::collections::HashSet::from(["demo".to_owned()]);

        let make_missing_plan = || {
            vec![PlannedPatch {
                patch_id: "demo/recreated".into(),
                package: "demo".into(),
                version: "1.0".into(),
                kind: db::PatchKind::File,
                status: db::PatchStatus::Active,
                files: vec![PlannedFile {
                    path: target_str.clone(),
                    original_sha256: original_sha.clone(),
                    patched_sha256: patched_sha.clone(),
                    archive: None,
                }],
                diff_utf8: Some(diff.clone()),
                previously_applied: true,
                already_applied: false,
                target_missing: true,
                override_only: false,
                error: None,
            }]
        };

        // 1. Target still absent -> preserves TargetMissing without calling apply.
        let mut applied_absent = 0usize;
        let absent_records = process_planned_patches(
            "alice",
            make_missing_plan(),
            &pkgs,
            &approved,
            |p| {
                if !p.exists() {
                    Err(TargetCheckError::Missing)
                } else {
                    Ok(())
                }
            },
            |_, _, _| {
                applied_absent += 1;
                Ok(vec![])
            },
        );
        assert_eq!(applied_absent, 0);
        assert_eq!(absent_records.len(), 1);
        assert_eq!(absent_records[0].action, db::PatchAction::TargetMissing);

        // 2. Target recreated before root runs -> root validates live target and applies carried diff.
        fs::write(&target, original_bytes).unwrap();
        let mut applied_recreated = 0usize;
        let recreated_records = process_planned_patches(
            "alice",
            make_missing_plan(),
            &pkgs,
            &approved,
            |p| {
                if !p.exists() {
                    Err(TargetCheckError::Missing)
                } else {
                    Ok(())
                }
            },
            |_, allowed, _| {
                applied_recreated += 1;
                Ok(vec![ApplyFileResult {
                    path: allowed[0].clone(),
                    original_sha256: original_sha.clone(),
                    patched_sha256: patched_sha.clone(),
                }])
            },
        );
        assert_eq!(applied_recreated, 1);
        assert_eq!(
            recreated_records
                .iter()
                .map(|r| r.action)
                .collect::<Vec<_>>(),
            vec![db::PatchAction::UpdateRemoved, db::PatchAction::Applied]
        );
    }

    #[test]
    fn dry_run_rejects_mixed_privileged_and_archive_target_sets_read_only() {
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
             printf '# Multi\\n\\nPatched both.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        let targets = vec![
            file_a.to_string_lossy().into_owned(),
            file_b.to_string_lossy().into_owned(),
        ];
        capture(&targets, Some("mixed-dry"), None, None, false, None).unwrap();
        let id = "local/mixed-dry";
        let conn = db::open().unwrap();
        let initial_events = db::patch_events(&conn, id).unwrap().len();
        let initial_meta = fs::read_to_string(store::patch_dir(id).join("meta.toml")).unwrap();

        // 1. All-original path: mixed privileged + user-writable target set rejected with exact error.
        fs::write(&file_a, "before\nkeep\n").unwrap();
        fs::write(&file_b, "before\nkeep\n").unwrap();
        let err = reapply_one_with_options_and_classifier(id, true, |p| p == file_a).unwrap_err();
        assert_eq!(
            err.to_string(),
            "patch mixes privileged and user-writable targets; split the patch before applying"
        );
        assert_eq!(fs::read_to_string(&file_a).unwrap(), "before\nkeep\n");
        assert_eq!(db::patch_events(&conn, id).unwrap().len(), initial_events);

        // 2. Updated-files path: mixed privileged + user-writable target set rejected before WouldApply.
        fs::write(&file_a, "before\nkeep\nupstream\n").unwrap();
        fs::write(&file_b, "before\nkeep\nupstream\n").unwrap();
        let err = reapply_one_with_options_and_classifier(id, true, |p| p == file_a).unwrap_err();
        assert_eq!(
            err.to_string(),
            "patch mixes privileged and user-writable targets; split the patch before applying"
        );
        assert_eq!(
            fs::read_to_string(&file_a).unwrap(),
            "before\nkeep\nupstream\n"
        );
        assert_eq!(
            fs::read_to_string(store::patch_dir(id).join("meta.toml")).unwrap(),
            initial_meta
        );
        assert_eq!(db::patch_events(&conn, id).unwrap().len(), initial_events);

        // 3. All-privileged homogeneous targets succeed with WouldApply.
        assert_eq!(
            reapply_one_with_options_and_classifier(id, true, |_| true).unwrap(),
            ReapplyOutcome::WouldApply
        );

        // 4. All-privileged mixed ASAR + regular file targets rejected with exact error.
        let mut mixed_meta = store::load_meta(id).unwrap();
        mixed_meta.files[0].archive = Some("asar".into());
        save_meta(&store::patch_dir(id), &mixed_meta).unwrap();
        fs::write(&file_a, "before\nkeep\n").unwrap();
        fs::write(&file_b, "before\nkeep\n").unwrap();
        let err = reapply_one_with_options_and_classifier(id, true, |_| true).unwrap_err();
        assert_eq!(
            err.to_string(),
            "privileged patch mixes ASAR and regular file targets"
        );
    }

    #[test]
    fn run_bounded_command_enforces_deadline_during_drain_and_before_accept() {
        // 1. Zero deadline rejects immediately even for a fast command.
        let mut fast = Command::new("sh");
        fast.args(["-c", "printf '[]'"]);
        let err = run_bounded_command(&mut fast, 1024, Duration::ZERO).unwrap_err();
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err:#}"
        );

        // 2. Command that closes stdout early and exits after the deadline must time out
        //    instead of accepting the completed output.
        let mut late_exit = Command::new("sh");
        late_exit.args(["-c", "printf '[]'; exec >&-; sleep 0.12"]);
        let err = run_bounded_command(&mut late_exit, 1024, Duration::from_millis(40)).unwrap_err();
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err:#}"
        );

        // 3. Command completing within both limits still succeeds.
        let mut ok_cmd = Command::new("sh");
        ok_cmd.args(["-c", "printf '[]'"]);
        let (bytes, status) =
            run_bounded_command(&mut ok_cmd, 1024, Duration::from_secs(2)).unwrap();
        assert!(status.success());
        assert_eq!(bytes, b"[]");
    }

    #[test]
    fn hook_session_retries_pending_records_without_reapplying_and_syncs_captures_on_plan_timeout()
    {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("pending-retry"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/pending-retry";
        let diff_bytes = fs::read(store::patch_dir(id).join("diff")).unwrap();
        let approved = std::collections::HashSet::from([sha256(&diff_bytes)]);
        let pkgs = std::collections::HashSet::from(["local".to_owned()]);

        let pending_dir = root.path().join("pending");
        let record_dir = root.path().join("run");
        fs::create_dir_all(&pending_dir).unwrap();
        fs::create_dir_all(&record_dir).unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let pending_path = pending_records_path(&pending_dir, "alice");

        // Upstream updates demo.js so hook #1 applies the patch onto new content.
        let upstream_v2 = b"before\nkeep\nupstream-v2\n";
        let patched_v2 = b"after\nkeep\nupstream-v2\n";
        fs::write(&target, upstream_v2).unwrap();
        let conn = db::open().unwrap();
        db::set_patch_status(&conn, id, db::PatchStatus::NeedsRebase).unwrap();
        let events_before = db::patch_events(&conn, id).unwrap().len();
        let old_patched_sha = store::load_meta(id).unwrap().files[0]
            .patched_sha256
            .clone();

        // Hook #1: apply succeeds on disk, but user-side recording fails BEFORE metadata is saved.
        let mut apply_calls = 0usize;
        let target_apply = target.clone();
        run_user_hook_session(
            "alice",
            true,
            false,
            &pending_dir,
            &record_dir,
            uid,
            gid,
            &pkgs,
            &approved,
            || build_user_plan(&["local".into()]).ok(),
            |_| Ok(()),
            |_, allowed, _| {
                apply_calls += 1;
                fs::write(&target_apply, patched_v2).unwrap();
                Ok(vec![ApplyFileResult {
                    path: allowed[0].clone(),
                    original_sha256: sha256(upstream_v2),
                    patched_sha256: sha256(patched_v2),
                }])
            },
            |_record_path| Ok(false),
        )
        .unwrap();
        assert_eq!(apply_calls, 1);
        assert!(
            pending_path.is_file(),
            "pending record must persist when user-side recording fails before saving metadata"
        );
        assert_eq!(
            store::load_meta(id).unwrap().files[0].patched_sha256,
            old_patched_sha
        );
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::NeedsRebase
        );

        // Hook #2: `.git/index.lock` causes recording to fail AFTER saving metadata but BEFORE
        // git commit and DB status/event update. Pending record must remain and patch must not reapply.
        let lock_file = paths::patches_dir().join(".git/index.lock");
        fs::write(&lock_file, b"locked").unwrap();
        run_user_hook_session(
            "alice",
            true,
            false,
            &pending_dir,
            &record_dir,
            uid,
            gid,
            &pkgs,
            &approved,
            || build_user_plan(&["local".into()]).ok(),
            |_| Ok(()),
            |_, _, _| {
                apply_calls += 1;
                bail!("must not reapply while pending results are unrecorded")
            },
            |record_path| Ok(record_hook_results(record_path).is_ok()),
        )
        .unwrap();
        assert_eq!(apply_calls, 1, "must not reapply when pending retry fails");
        assert!(
            pending_path.is_file(),
            "pending record must persist when commit/DB recording fails"
        );
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::NeedsRebase
        );
        assert_eq!(db::patch_events(&conn, id).unwrap().len(), events_before);

        // Hook #3: Clear `.git/index.lock` -> pending retry succeeds, removes pending record,
        // records Active status + Applied event once, and subsequent planning sees AlreadyApplied
        // without reapplying the patch.
        fs::remove_file(&lock_file).unwrap();
        run_user_hook_session(
            "alice",
            true,
            false,
            &pending_dir,
            &record_dir,
            uid,
            gid,
            &pkgs,
            &approved,
            || build_user_plan(&["local".into()]).ok(),
            |_| Ok(()),
            |_, _, _| {
                apply_calls += 1;
                bail!("must not reapply after pending results recorded")
            },
            |record_path| Ok(record_hook_results(record_path).is_ok()),
        )
        .unwrap();
        assert_eq!(
            apply_calls, 1,
            "patch must not be reapplied once pending results are recorded"
        );
        assert!(
            !pending_path.exists(),
            "pending record must be removed once recording succeeds"
        );
        let updated_meta = store::load_meta(id).unwrap();
        assert_eq!(updated_meta.files[0].original_sha256, sha256(upstream_v2));
        assert_eq!(updated_meta.files[0].patched_sha256, sha256(patched_v2));
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Active
        );
        let events_after = db::patch_events(&conn, id).unwrap();
        assert_eq!(
            events_after[events_before..]
                .iter()
                .filter(|e| e.action == db::PatchAction::Applied)
                .count(),
            1,
            "Applied event must be recorded exactly once across retries: {events_after:?}"
        );

        // Planner failure/timeout with `has_capture == true` must still invoke recording with an
        // empty record list to sync captured desktops, while `has_capture == false` skips.
        let mut capture_sync_invocations = Vec::new();
        run_user_hook_session(
            "alice",
            true,
            true,
            &pending_dir,
            &record_dir,
            uid,
            gid,
            &pkgs,
            &approved,
            || None,
            |_| Ok(()),
            |_, _, _| bail!("must not apply when planner fails"),
            |record_path| {
                let recs: Vec<ApplyRecord> =
                    serde_json::from_slice(&fs::read(record_path).unwrap()).unwrap();
                capture_sync_invocations.push(recs.len());
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(
            capture_sync_invocations,
            vec![0],
            "user with captured launchers must still run empty-record sync on planner failure"
        );

        let mut no_capture_calls = 0usize;
        run_user_hook_session(
            "alice",
            true,
            false,
            &pending_dir,
            &record_dir,
            uid,
            gid,
            &pkgs,
            &approved,
            || None,
            |_| Ok(()),
            |_, _, _| bail!("must not apply when planner fails"),
            |_| {
                no_capture_calls += 1;
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(
            no_capture_calls, 0,
            "user without captured launchers must still be skipped on planner failure"
        );
    }

    #[test]
    fn hook_session_acknowledges_obsolete_pending_records_and_continues_planning_while_retaining_temp_failures()
     {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, agent_temp) = configure_test_home(&root.path().join("mend"));
        fs::write(
            agent_temp.path().join("agent.sh"),
            "#!/bin/sh\nfind \"$1/edited\" -type f -name '*.js' -exec sed -i 's/before/after/' {} +\n\
             printf '# Fix\\n\\nPatched.\\n' > \"$1/solve.md\"\n",
        )
        .unwrap();
        let fixtures = tempfile::tempdir().unwrap();

        let file_a = fixtures.path().join("a.js");
        let file_b = fixtures.path().join("b.js");
        let file_c = fixtures.path().join("c.js");
        fs::write(&file_a, "before\nkeep\n").unwrap();
        fs::write(&file_b, "before\nkeep\n").unwrap();
        fs::write(&file_c, "before\nkeep\n").unwrap();
        let a_s = file_a.to_string_lossy().into_owned();
        let b_s = file_b.to_string_lossy().into_owned();
        let c_s = file_c.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&a_s),
            Some("obsolete"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        capture(
            std::slice::from_ref(&b_s),
            Some("healthy"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        capture(
            std::slice::from_ref(&c_s),
            Some("corrupt"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let obsolete_id = "local/obsolete";
        let healthy_id = "local/healthy";
        let corrupt_id = "local/corrupt";

        let healthy_diff = fs::read(store::patch_dir(healthy_id).join("diff")).unwrap();
        let approved = std::collections::HashSet::from([sha256(&healthy_diff)]);
        let pkgs = std::collections::HashSet::from(["local".to_owned()]);
        let pending_dir = root.path().join("pending");
        let record_dir = root.path().join("run");
        fs::create_dir_all(&pending_dir).unwrap();
        fs::create_dir_all(&record_dir).unwrap();
        let pending_path = pending_records_path(&pending_dir, "alice");
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };

        // 1. Removed patch in pending queue is acknowledged so unrelated healthy patch still plans & applies.
        save_pending_records(
            &pending_dir,
            &pending_path,
            &[ApplyRecord {
                patch_id: obsolete_id.into(),
                version: "1.0".into(),
                action: db::PatchAction::Applied,
                files: vec![ApplyFileResult {
                    path: a_s.clone(),
                    original_sha256: sha256(b"before\nkeep\n"),
                    patched_sha256: sha256(b"after\nkeep\n"),
                }],
                detail: None,
            }],
        )
        .unwrap();
        remove_patch(obsolete_id).unwrap();

        let v2_orig = b"before\nkeep\nv2\n";
        let v2_patched = b"after\nkeep\nv2\n";
        fs::write(&file_b, v2_orig).unwrap();
        let mut applied = 0usize;
        let file_b_apply = file_b.clone();
        run_user_hook_session(
            "alice",
            true,
            false,
            &pending_dir,
            &record_dir,
            uid,
            gid,
            &pkgs,
            &approved,
            || build_user_plan(&["local".into()]).ok(),
            |_| Ok(()),
            |_, allowed, _| {
                applied += 1;
                fs::write(&file_b_apply, v2_patched).unwrap();
                Ok(vec![ApplyFileResult {
                    path: allowed[0].clone(),
                    original_sha256: sha256(v2_orig),
                    patched_sha256: sha256(v2_patched),
                }])
            },
            |record_path| Ok(record_hook_results(record_path).is_ok()),
        )
        .unwrap();
        assert_eq!(
            applied, 1,
            "healthy patch must still be planned and applied"
        );
        assert!(!pending_path.exists());
        assert_eq!(fs::read(&file_b).unwrap(), v2_patched);

        // 2. Patch whose meta.toml can no longer be loaded is also acknowledged so planning continues.
        save_pending_records(
            &pending_dir,
            &pending_path,
            &[ApplyRecord {
                patch_id: corrupt_id.into(),
                version: "1.0".into(),
                action: db::PatchAction::Applied,
                files: vec![ApplyFileResult {
                    path: c_s,
                    original_sha256: sha256(b"before\nkeep\n"),
                    patched_sha256: sha256(b"after\nkeep\n"),
                }],
                detail: None,
            }],
        )
        .unwrap();
        fs::write(store::patch_dir(corrupt_id).join("meta.toml"), "broken = [").unwrap();

        let v3_orig = b"before\nkeep\nv3\n";
        let v3_patched = b"after\nkeep\nv3\n";
        fs::write(&file_b, v3_orig).unwrap();
        let file_b_apply2 = file_b.clone();
        run_user_hook_session(
            "alice",
            true,
            false,
            &pending_dir,
            &record_dir,
            uid,
            gid,
            &pkgs,
            &approved,
            || build_user_plan(&["local".into()]).ok(),
            |_| Ok(()),
            |_, allowed, _| {
                applied += 1;
                fs::write(&file_b_apply2, v3_patched).unwrap();
                Ok(vec![ApplyFileResult {
                    path: allowed[0].clone(),
                    original_sha256: sha256(v3_orig),
                    patched_sha256: sha256(v3_patched),
                }])
            },
            |record_path| Ok(record_hook_results(record_path).is_ok()),
        )
        .unwrap();
        assert_eq!(
            applied, 2,
            "corrupt pending metadata must not block healthy patches"
        );
        assert!(!pending_path.exists());
        assert_eq!(fs::read(&file_b).unwrap(), v3_patched);

        // 3. Temporary recording failure (`.git/index.lock`) still retains pending file for retry.
        save_pending_records(
            &pending_dir,
            &pending_path,
            &[ApplyRecord {
                patch_id: healthy_id.into(),
                version: "1.0".into(),
                action: db::PatchAction::Applied,
                files: vec![ApplyFileResult {
                    path: b_s,
                    original_sha256: sha256(v3_orig),
                    patched_sha256: sha256(v3_patched),
                }],
                detail: None,
            }],
        )
        .unwrap();
        let lock_file = paths::patches_dir().join(".git/index.lock");
        fs::write(&lock_file, b"locked").unwrap();
        let mut plan_called = false;
        run_user_hook_session(
            "alice",
            true,
            false,
            &pending_dir,
            &record_dir,
            uid,
            gid,
            &pkgs,
            &approved,
            || {
                plan_called = true;
                build_user_plan(&["local".into()]).ok()
            },
            |_| Ok(()),
            |_, _, _| bail!("must not apply during temporary recording retry failure"),
            |record_path| Ok(record_hook_results(record_path).is_ok()),
        )
        .unwrap();
        assert!(
            !plan_called,
            "temporary recording failure must stop before planning"
        );
        assert!(
            pending_path.is_file(),
            "temporary failure must retain pending file"
        );
        fs::remove_file(&lock_file).unwrap();
    }

    #[test]
    fn hook_session_persists_inflight_op_before_apply_and_reconciles_crash_without_conflict() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("crash-recovery"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/crash-recovery";
        let diff_bytes = fs::read(store::patch_dir(id).join("diff")).unwrap();
        let approved = std::collections::HashSet::from([sha256(&diff_bytes)]);
        let pkgs = std::collections::HashSet::from(["local".to_owned()]);

        let pending_dir = root.path().join("pending");
        let record_dir = root.path().join("run");
        fs::create_dir_all(&pending_dir).unwrap();
        fs::create_dir_all(&record_dir).unwrap();
        let pending_path = pending_records_path(&pending_dir, "alice");
        let inflight_path = inflight_op_path(&pending_dir, "alice");
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };

        let conn = db::open().unwrap();
        db::set_patch_status(&conn, id, db::PatchStatus::NeedsRebase).unwrap();
        let upstream_v2 = b"before\nkeep\nupstream-v2\n";
        let patched_v2 = b"after\nkeep\nupstream-v2\n";
        fs::write(&target, upstream_v2).unwrap();

        // 1. Crash right after target write, before `save_pending_records`.
        //    Inflight operation MUST already be persisted before apply writes target bytes.
        let mut saw_inflight_before_write = false;
        let inflight_check = inflight_path.clone();
        let target_apply = target.clone();
        let err = run_user_hook_session_with_after_apply(
            "alice",
            true,
            false,
            &pending_dir,
            &record_dir,
            uid,
            gid,
            &pkgs,
            &approved,
            || build_user_plan(&["local".into()]).ok(),
            |_| Ok(()),
            |_, allowed, _| {
                saw_inflight_before_write = inflight_check.is_file();
                fs::write(&target_apply, patched_v2).unwrap();
                Ok(vec![ApplyFileResult {
                    path: allowed[0].clone(),
                    original_sha256: sha256(upstream_v2),
                    patched_sha256: sha256(patched_v2),
                }])
            },
            |_| Ok(true),
            || bail!("simulated crash before save_pending_records"),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("simulated crash"));
        assert!(
            saw_inflight_before_write,
            "inflight operation must be persisted before writing target files"
        );
        assert!(inflight_path.is_file());
        assert!(!pending_path.exists());

        // 2. Retry reconciles the started operation without treating installed bytes as conflict.
        let mut retry_apply_calls = 0usize;
        run_user_hook_session(
            "alice",
            true,
            false,
            &pending_dir,
            &record_dir,
            uid,
            gid,
            &pkgs,
            &approved,
            || build_user_plan(&["local".into()]).ok(),
            |_| Ok(()),
            |_, _, _| {
                retry_apply_calls += 1;
                bail!("must not reapply or conflict on bytes installed by interrupted op")
            },
            |record_path| Ok(record_hook_results(record_path).is_ok()),
        )
        .unwrap();
        assert_eq!(retry_apply_calls, 0);
        assert!(!inflight_path.exists());
        assert!(!pending_path.exists());
        let meta = store::load_meta(id).unwrap();
        assert_eq!(meta.files[0].original_sha256, sha256(upstream_v2));
        assert_eq!(meta.files[0].patched_sha256, sha256(patched_v2));
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Active
        );
        assert!(
            !db::patch_events(&conn, id)
                .unwrap()
                .iter()
                .any(|e| e.action == db::PatchAction::UpdateConflict),
            "reconciled operation must not produce UpdateConflict"
        );

        // 3. Crash BEFORE target write (target still at pre_apply_sha256): retry clears inflight
        //    and applies cleanly on the next run.
        let upstream_v3 = b"before\nkeep\nupstream-v3\n";
        let patched_v3 = b"after\nkeep\nupstream-v3\n";
        fs::write(&target, upstream_v3).unwrap();
        save_inflight_op(
            &pending_dir,
            &inflight_path,
            &StartedApplyOp {
                patch_id: id.into(),
                package: "local".into(),
                planned_version: meta.version.clone(),
                version: meta.version,
                diff_utf8: String::from_utf8(diff_bytes).unwrap(),
                diff_digest: sha256(
                    fs::read(store::patch_dir(id).join("diff"))
                        .unwrap()
                        .as_slice(),
                ),
                archive: None,
                previously_applied: true,
                all_original: false,
                files: vec![StartedApplyFile {
                    path: target_s,
                    pre_apply_sha256: sha256(upstream_v3),
                }],
            },
        )
        .unwrap();

        let target_apply3 = target.clone();
        run_user_hook_session(
            "alice",
            true,
            false,
            &pending_dir,
            &record_dir,
            uid,
            gid,
            &pkgs,
            &approved,
            || build_user_plan(&["local".into()]).ok(),
            |_| Ok(()),
            |_, allowed, _| {
                retry_apply_calls += 1;
                fs::write(&target_apply3, patched_v3).unwrap();
                Ok(vec![ApplyFileResult {
                    path: allowed[0].clone(),
                    original_sha256: sha256(upstream_v3),
                    patched_sha256: sha256(patched_v3),
                }])
            },
            |record_path| Ok(record_hook_results(record_path).is_ok()),
        )
        .unwrap();
        assert_eq!(retry_apply_calls, 1);
        assert!(!inflight_path.exists());
        assert_eq!(fs::read(&target).unwrap(), patched_v3);
        assert_eq!(
            store::load_meta(id).unwrap().files[0].patched_sha256,
            sha256(patched_v3)
        );
    }

    #[test]
    fn pending_applied_replay_does_not_overwrite_later_disable() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let fixtures = tempfile::tempdir().unwrap();
        let target = fixtures.path().join("demo.js");
        fs::write(&target, "before\nkeep\n").unwrap();
        let target_s = target.to_string_lossy().into_owned();

        capture(
            std::slice::from_ref(&target_s),
            Some("disable-race"),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let id = "local/disable-race";
        let diff_bytes = fs::read(store::patch_dir(id).join("diff")).unwrap();
        let approved = std::collections::HashSet::from([sha256(&diff_bytes)]);
        let pkgs = std::collections::HashSet::from(["local".to_owned()]);

        let pending_dir = root.path().join("pending");
        let record_dir = root.path().join("run");
        fs::create_dir_all(&pending_dir).unwrap();
        fs::create_dir_all(&record_dir).unwrap();
        let pending_path = pending_records_path(&pending_dir, "alice");
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };

        let conn = db::open().unwrap();
        db::set_patch_status(&conn, id, db::PatchStatus::NeedsRebase).unwrap();
        let upstream_v2 = b"before\nkeep\nupstream-v2\n";
        let patched_v2 = b"after\nkeep\nupstream-v2\n";
        fs::write(&target, upstream_v2).unwrap();

        // Hook #1 applies the patch, persists pending Applied record, and user-side recording fails.
        let target_apply = target.clone();
        run_user_hook_session(
            "alice",
            true,
            false,
            &pending_dir,
            &record_dir,
            uid,
            gid,
            &pkgs,
            &approved,
            || build_user_plan(&["local".into()]).ok(),
            |_| Ok(()),
            |_, allowed, _| {
                fs::write(&target_apply, patched_v2).unwrap();
                Ok(vec![ApplyFileResult {
                    path: allowed[0].clone(),
                    original_sha256: sha256(upstream_v2),
                    patched_sha256: sha256(patched_v2),
                }])
            },
            |_| Ok(false),
        )
        .unwrap();
        assert!(pending_path.is_file());

        // User explicitly disables the patch BEFORE the pending Applied record is replayed.
        set_enabled(id, false).unwrap();
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Disabled
        );

        // Hook #2 replays the pending Applied record: DB status MUST stay Disabled.
        run_user_hook_session(
            "alice",
            true,
            false,
            &pending_dir,
            &record_dir,
            uid,
            gid,
            &pkgs,
            &approved,
            || build_user_plan(&["local".into()]).ok(),
            |_| Ok(()),
            |_, _, _| bail!("disabled patch must not be reapplied"),
            |record_path| Ok(record_hook_results(record_path).is_ok()),
        )
        .unwrap();
        assert!(!pending_path.exists());
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Disabled,
            "replaying a pending Applied record must not overwrite Disabled back to Active"
        );
    }
}
