//! Patch capture, storage, application, and update persistence.

mod asar;
mod store;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{fs, io};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::cli::PatchCommand;
use crate::{db, paths, util};

const MAX_FILE_SIZE: u64 = 200 * 1024 * 1024;
const VERIFY_CMD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Meta {
    package: String,
    version: String,
    kind: db::PatchKind,
    created: i64,
    #[serde(default)]
    order: i64,
    crash_id: Option<i64>,
    files: Vec<FileMeta>,
    #[serde(default)]
    env: Vec<String>,
    #[serde(default)]
    flags: Vec<String>,
    #[serde(default)]
    desktop_id: Option<String>,
    #[serde(default)]
    override_path: Option<String>,
    #[serde(default)]
    desktop_source: Option<String>,
    #[serde(default)]
    desktop_template: Option<String>,
    #[serde(default)]
    pub(crate) verify_cmd: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct FileMeta {
    path: String,
    original_sha256: String,
    patched_sha256: String,
    mode: u32,
    #[serde(default)]
    archive: Option<String>,
}

pub fn dispatch(cmd: PatchCommand) -> Result<i32> {
    match cmd {
        PatchCommand::New {
            targets,
            name,
            agent,
            crash,
            manual,
            order,
            verify,
            files,
        } => capture_cmd(
            &targets,
            name.as_deref(),
            agent.as_deref(),
            crash,
            manual,
            order,
            verify.as_deref(),
            &files,
            None,
        )
        .map(|_| 0),
        PatchCommand::Override {
            target,
            name,
            env,
            flags,
        } => create_override(&target, &name, env, flags).map(|_| 0),
        PatchCommand::List { json } => list_patches_cmd(json).map(|_| 0),
        PatchCommand::Show { id } => show(&id).map(|_| 0),
        PatchCommand::Diff { id } => diff_patch(&id).map(|_| 0),
        PatchCommand::Edit { id, agent, manual } => {
            edit_patch(&id, agent.as_deref(), manual).map(|_| 0)
        }
        PatchCommand::Disable { id } => set_enabled(&id, false).map(|_| 0),
        PatchCommand::Enable { id } => set_enabled(&id, true).map(|_| 0),
        PatchCommand::Rollback { id } => rollback(&id).map(|_| 0),
        PatchCommand::Remove { id } => remove_patch(&id).map(|_| 0),
        PatchCommand::Verify {
            id,
            run_checks,
            json,
        } => verify_patches_cmd(id.as_deref(), run_checks, json).map(|ok| if ok { 0 } else { 1 }),
        PatchCommand::Export { id, out } => export_patch(&id, &out).map(|_| 0),
        PatchCommand::Import { path } => import_patch(&path).map(|_| 0),
    }
}

/// Build a `git` command isolated from any enclosing Git repository (such as a
/// user's `~/.git` dotfiles repo or a `MEND_HOME` located inside a checkout),
/// so `git apply` always operates relative to `stage` rather than silently
/// skipping hunks outside an ancestor worktree prefix.
pub(super) fn git_apply_command(stage: &Path) -> Command {
    let mut cmd = if unsafe { libc::geteuid() } == 0 {
        let git_bin = if Path::new("/usr/bin/git").is_file() {
            "/usr/bin/git"
        } else {
            "git"
        };
        let mut c = Command::new(git_bin);
        c.env_clear().env("PATH", "/usr/bin:/bin");
        c
    } else {
        let mut c = Command::new("git");
        c.env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .env_remove("GIT_CONFIG_PARAMETERS")
            .env_remove("GIT_CONFIG_COUNT")
            .env_remove("GIT_CONFIG");
        c
    };
    // Pointing GIT_DIR at /dev/null unconditionally disables enclosing-repo
    // discovery for `git apply`, including when `stage` contains `:` (which
    // Unix `GIT_CEILING_DIRECTORIES` cannot represent).
    cmd.env("GIT_DIR", "/dev/null")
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
    cmd.args(["-c", "core.symlinks=false", "-c", "core.autocrlf=false"])
        .current_dir(stage);
    cmd
}

/// Shared ordering and hash-chain verification used by both user-space and
/// root-safe validation to decide if a file is covered by active later patches
/// whose chain of `original_sha256 -> patched_sha256` transitions leads from
/// `current`'s `patched_sha256` to `current_hash`.
pub(super) fn is_covered_by_later(
    rows: &[db::PatchRow],
    current: &db::PatchRow,
    target: &str,
    current_hash: &str,
    load_meta: impl Fn(&str) -> Option<Meta>,
) -> bool {
    let Some(current_meta) = load_meta(&current.id) else {
        return false;
    };
    let Some(start_hash) = current_meta
        .files
        .iter()
        .find(|file| file.path == target)
        .map(|file| file.patched_sha256.clone())
    else {
        return false;
    };

    let mut later_links: Vec<(&db::PatchRow, String, String)> = rows
        .iter()
        .filter(|later| {
            later.id != current.id
                && later.status == db::PatchStatus::Active
                && reapply::is_ordered_after(later, current)
        })
        .filter_map(|later| {
            let meta = load_meta(&later.id)?;
            let file = meta.files.into_iter().find(|file| file.path == target)?;
            Some((later, file.original_sha256, file.patched_sha256))
        })
        .collect();

    later_links.sort_by(|(a, _, _), (b, _, _)| {
        if reapply::is_ordered_after(b, a) {
            std::cmp::Ordering::Less
        } else if reapply::is_ordered_after(a, b) {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    });

    let mut reachable = std::collections::HashSet::new();
    reachable.insert(start_hash);
    for (_, original_sha256, patched_sha256) in later_links {
        if reachable.contains(&original_sha256) {
            if patched_sha256 == current_hash {
                return true;
            }
            reachable.insert(patched_sha256);
        }
    }
    false
}

pub(super) fn check_post_apply_verify_with<F>(
    id: &str,
    cmd: Option<&str>,
    euid: u32,
    run: F,
) -> Option<String>
where
    F: FnOnce(&str) -> Result<bool>,
{
    if euid == 0 {
        return None;
    }
    let cmd = cmd?;
    match run(cmd) {
        Ok(true) => None,
        Ok(false) => {
            eprintln!("mend: warning: verify_cmd failed for {id}");
            Some("verify_cmd failed".to_owned())
        }
        Err(err) => {
            eprintln!("mend: warning: verify_cmd error for {id}: {err:#}");
            Some(format!("verify_cmd error: {err:#}"))
        }
    }
}

/// Run a patch's configured `verify_cmd` after apply, logging a warning and
/// returning an event detail note if it fails or errors. Skips under UID 0.
pub(super) fn check_post_apply_verify(id: &str, meta: &Meta) -> Option<String> {
    check_post_apply_verify_with(
        id,
        meta.verify_cmd.as_deref(),
        unsafe { libc::geteuid() },
        run_verify_cmd,
    )
}

/// Run a patch's verification command non-interactively via `sh -c` with a
/// bounded timeout. Never runs as root (`geteuid() == 0`).
pub(crate) fn run_verify_cmd(cmd: &str) -> Result<bool> {
    run_verify_cmd_with_timeout(cmd, VERIFY_CMD_TIMEOUT)
}

fn run_verify_cmd_with_timeout(cmd: &str, timeout: std::time::Duration) -> Result<bool> {
    run_verify_cmd_with_shell("sh", cmd, timeout)
}

fn run_verify_cmd_with_shell(shell: &str, cmd: &str, timeout: std::time::Duration) -> Result<bool> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    ensure!(
        unsafe { libc::geteuid() } != 0,
        "refusing to run verify_cmd as root"
    );
    ensure!(!cmd.trim().is_empty(), "verify command must not be empty");
    let mut child = Command::new(shell)
        .args(["-c", cmd])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .context("spawn verify command")?;
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        if Instant::now() >= deadline {
            let pgid = child.id() as libc::pid_t;
            // SAFETY: child was spawned into its own process group (pgid == pid).
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "verify command timed out after {:.1}s",
                timeout.as_secs_f64()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ApplyFileResult {
    path: String,
    original_sha256: String,
    patched_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ApplyRecord {
    patch_id: String,
    version: String,
    action: db::PatchAction,
    files: Vec<ApplyFileResult>,
    detail: Option<String>,
}

mod apply;
mod capture;
#[path = "fs.rs"]
mod fs_util;
pub(crate) mod overrides;
mod privileged;
mod reapply;
mod rebase;

use apply::{apply_diff, rollback, set_enabled, show};
pub(crate) use apply::{
    diff_patch, edit_patch, export_patch, import_patch, list_patches_cmd, remove_patch,
    verify_patches_cmd,
};
pub(crate) use capture::{ExpectedTargetIdentity, capture_cmd, capture_cmd_verified};
#[cfg(test)]
use capture::{capture, copy_tree, make_diff, tree_diff};
pub(crate) use fs_util::validate_id;
use fs_util::{
    atomic_write, can_write_file, fresh_work_dir, is_package_owned, save_meta, slug, write_target,
};
use overrides::create_override;
pub(crate) use privileged::privileged_apply;

use privileged::{prepare_system_dir, privileged_apply_bytes, read_approved_hashes};
pub(crate) use reapply::{emit_user_plan, reapply_cmd};
pub(crate) use rebase::rebase_cmd;

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn run_verify_cmd_reports_exit_status_and_timeout() {
        if unsafe { libc::geteuid() } == 0 {
            let err = run_verify_cmd("true").unwrap_err();
            assert!(
                err.to_string()
                    .contains("refusing to run verify_cmd as root"),
                "{err:#}"
            );
            let err =
                run_verify_cmd_with_timeout("sleep 5", Duration::from_millis(80)).unwrap_err();
            assert!(
                err.to_string()
                    .contains("refusing to run verify_cmd as root"),
                "{err:#}"
            );
            return;
        }
        assert!(run_verify_cmd("true").unwrap());
        assert!(!run_verify_cmd("false").unwrap());
        assert!(run_verify_cmd("   ").is_err());
        let err = run_verify_cmd_with_timeout("sleep 5", Duration::from_millis(80)).unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err:#}");
    }

    #[test]
    fn verify_cmd_spawn_error_and_post_apply_detail_exclude_command_text() {
        let secret_cmd = "API_KEY=super_secret_token_98765 false";
        if unsafe { libc::geteuid() } != 0 {
            let err = run_verify_cmd_with_shell(
                "/nonexistent/mend-missing-shell",
                secret_cmd,
                Duration::from_secs(1),
            )
            .unwrap_err();
            let rendered = format!("{err:#}");
            assert!(rendered.contains("spawn verify command"), "{rendered}");
            assert!(
                !rendered.contains("super_secret_token_98765") && !rendered.contains(secret_cmd),
                "spawn error must not leak command text: {rendered}"
            );

            let detail = check_post_apply_verify_with("pkg/demo", Some(secret_cmd), 1000, |cmd| {
                run_verify_cmd_with_shell(
                    "/nonexistent/mend-missing-shell",
                    cmd,
                    Duration::from_secs(1),
                )
            })
            .unwrap();
            assert!(detail.contains("verify_cmd error:"), "{detail}");
            assert!(
                !detail.contains("super_secret_token_98765") && !detail.contains(secret_cmd),
                "event detail must not leak command text: {detail}"
            );
        }

        let fail_detail =
            check_post_apply_verify_with("pkg/demo", Some(secret_cmd), 1000, |_| Ok(false))
                .unwrap();
        assert_eq!(fail_detail, "verify_cmd failed");
    }

    #[test]
    fn is_covered_by_later_respects_ordering_status_and_hash() {
        let mk_row = |id: &str, status: db::PatchStatus, order: i64| db::PatchRow {
            id: id.into(),
            package: "pkg".into(),
            kind: db::PatchKind::File,
            status,
            created: 1,
            order,
            crash_id: None,
        };
        let mk_meta = |order: i64, original: &str, patched: &str| Meta {
            package: "pkg".into(),
            version: "1.0".into(),
            kind: db::PatchKind::File,
            created: 1,
            order,
            crash_id: None,
            files: vec![FileMeta {
                path: "/usr/bin/demo".into(),
                original_sha256: original.into(),
                patched_sha256: patched.into(),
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

        let base = mk_row("pkg/a", db::PatchStatus::Active, 10);
        let chained_b = mk_row("pkg/b", db::PatchStatus::Active, 20);
        let chained_c = mk_row("pkg/c", db::PatchStatus::Active, 30);
        let disabled_d = mk_row("pkg/d", db::PatchStatus::Disabled, 40);
        let unchained_e = mk_row("pkg/e", db::PatchStatus::Active, 50);
        let out_of_order_first = mk_row("pkg/ooo1", db::PatchStatus::Active, 60);
        let out_of_order_second = mk_row("pkg/ooo2", db::PatchStatus::Active, 70);
        let rows = vec![
            base.clone(),
            chained_c.clone(),
            chained_b.clone(),
            disabled_d,
            unchained_e,
            out_of_order_first,
            out_of_order_second,
        ];

        let loader = |id: &str| -> Option<Meta> {
            match id {
                "pkg/a" => Some(mk_meta(10, "orig", "hash-a")),
                "pkg/b" => Some(mk_meta(20, "hash-a", "hash-b")),
                "pkg/c" => Some(mk_meta(30, "hash-b", "hash-c")),
                "pkg/d" => Some(mk_meta(40, "hash-c", "hash-d")),
                // Built on "orig", NOT "hash-a": must NOT prove pkg/a's edits remain.
                "pkg/e" => Some(mk_meta(50, "orig", "hash-e")),
                // Backwards ordering: order 60 requires hash-mid, which order 70 produces.
                "pkg/ooo1" => Some(mk_meta(60, "hash-mid", "hash-ooo")),
                "pkg/ooo2" => Some(mk_meta(70, "hash-a", "hash-mid")),
                _ => None,
            }
        };

        // Direct chain A -> B.
        assert!(is_covered_by_later(
            &rows,
            &base,
            "/usr/bin/demo",
            "hash-b",
            loader
        ));
        // Transitive chain A -> B -> C (even when rows are unsorted).
        assert!(is_covered_by_later(
            &rows,
            &base,
            "/usr/bin/demo",
            "hash-c",
            loader
        ));
        // Disabled later patch D is not accepted.
        assert!(!is_covered_by_later(
            &rows,
            &base,
            "/usr/bin/demo",
            "hash-d",
            loader
        ));
        // Unchained active later patch E (built from orig, skipping A) is NOT accepted.
        assert!(!is_covered_by_later(
            &rows,
            &base,
            "/usr/bin/demo",
            "hash-e",
            loader
        ));
        // Out-of-order transition (order 60 needing order 70's output) is NOT accepted.
        assert!(!is_covered_by_later(
            &rows,
            &base,
            "/usr/bin/demo",
            "hash-ooo",
            loader
        ));
        assert!(!is_covered_by_later(
            &rows,
            &base,
            "/usr/bin/demo",
            "other",
            loader
        ));
    }

    #[test]
    fn git_apply_command_applies_inside_enclosing_git_repository() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("enclosing-repo");
        fs::create_dir_all(&repo).unwrap();
        assert!(
            Command::new("git")
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove("GIT_INDEX_FILE")
                .env_remove("GIT_COMMON_DIR")
                .env_remove("GIT_OBJECT_DIRECTORY")
                .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
                .env_remove("GIT_CONFIG_PARAMETERS")
                .env_remove("GIT_CONFIG_COUNT")
                .env_remove("GIT_CONFIG")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(["init", "-q"])
                .current_dir(&repo)
                .status()
                .unwrap()
                .success()
        );

        let diff_path = dir.path().join("fix.diff");
        fs::write(
            &diff_path,
            concat!(
                "diff --git a/opt/demo/app.py b/opt/demo/app.py\n",
                "--- a/opt/demo/app.py\n",
                "+++ b/opt/demo/app.py\n",
                "@@ -1,2 +1,2 @@\n",
                " a = 1\n",
                "-b = 2\n",
                "+b = 42\n",
            ),
        )
        .unwrap();

        for rel_stage in [
            "nested/mend-home/data/work/stage/mirror",
            "nested:with:colon/mend-home/data/work/stage/mirror",
        ] {
            let stage = repo.join(rel_stage);
            let staged_file = stage.join("opt/demo/app.py");
            fs::create_dir_all(staged_file.parent().unwrap()).unwrap();
            fs::write(&staged_file, "a = 1\nb = 2\n").unwrap();

            let status = git_apply_command(&stage)
                .args([
                    "apply",
                    "--unidiff-zero",
                    "--whitespace=nowarn",
                    "-p1",
                    "--",
                ])
                .arg(&diff_path)
                .status()
                .unwrap();
            assert!(status.success(), "stage {rel_stage} failed");
            assert_eq!(fs::read_to_string(&staged_file).unwrap(), "a = 1\nb = 42\n");
        }
    }
}
