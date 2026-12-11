use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, ensure};

use super::Meta;
use crate::paths;

pub(super) fn patch_dir(id: &str) -> PathBuf {
    paths::patches_dir().join(id)
}

pub(super) fn load_meta(id: &str) -> Result<Meta> {
    let path = patch_dir(id).join("meta.toml");
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parse {}", path.display()))
}

pub(super) fn commit(message: &str) -> Result<()> {
    commit_in(&paths::patches_dir(), message)
}

fn isolated_store_git(repo: &std::path::Path, safe: &str) -> Command {
    let mut cmd = Command::new("git");
    cmd.env_remove("GIT_DIR")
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
        .args([
            "-c",
            safe,
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.excludesFile=/dev/null",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .current_dir(repo);
    cmd
}

fn commit_in(repo: &std::path::Path, message: &str) -> Result<()> {
    std::fs::create_dir_all(repo)?;
    let canonical = std::fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
    let safe = format!("safe.directory={}", canonical.display());
    if !canonical.join(".git").exists() {
        let status = isolated_store_git(&canonical, &safe)
            .args(["init", "--quiet"])
            .status()?;
        ensure!(status.success(), "git init failed");
    }
    let status = isolated_store_git(&canonical, &safe)
        .args(["add", "--all"])
        .status()?;
    ensure!(status.success(), "git add failed");
    let status = isolated_store_git(&canonical, &safe)
        .args(["status", "--porcelain"])
        .output()?;
    ensure!(status.status.success(), "git status failed");
    if status.stdout.is_empty() {
        return Ok(());
    }
    // Read user identity without repo-override env vars so ~/.gitconfig name/email
    // are still honored, while the actual commit stays isolated from global hooks/ignores/gpgsign.
    let config = |key: &str| {
        Command::new("git")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .args(["-c", &safe, "config", "--get", key])
            .current_dir(&canonical)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let name = config("user.name").unwrap_or_else(|| "mend".into());
    let email = config("user.email").unwrap_or_else(|| "mend@localhost".into());
    let status = isolated_store_git(&canonical, &safe)
        .args([
            "-c",
            &format!("user.name={name}"),
            "-c",
            &format!("user.email={email}"),
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "commit",
            "--no-verify",
            "--quiet",
            "-m",
            message,
        ])
        .status()?;
    ensure!(status.success(), "git commit failed (no changes?)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn clean_test_git(repo: &std::path::Path) -> Command {
        let mut cmd = Command::new("git");
        cmd.env_remove("GIT_DIR")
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
            .current_dir(repo);
        cmd
    }

    #[test]
    fn commit_ignores_gpgsign_and_failing_git_hooks() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("patches");
        std::fs::create_dir_all(&repo).unwrap();
        assert!(
            clean_test_git(&repo)
                .args(["init", "--quiet"])
                .status()
                .unwrap()
                .success()
        );
        // Simulate a developer's global config with GPG signing enabled and a failing hook.
        for args in [
            ["config", "commit.gpgsign", "true"],
            ["config", "gpg.program", "/bin/false"],
        ] {
            assert!(clean_test_git(&repo).args(args).status().unwrap().success());
        }
        let hooks_dir = repo.join(".git/hooks");
        std::fs::create_dir_all(&hooks_dir).unwrap();
        let pre_commit = hooks_dir.join("pre-commit");
        std::fs::write(&pre_commit, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&pre_commit, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::fs::write(repo.join("demo.txt"), "patched\n").unwrap();
        commit_in(&repo, "record test patch").unwrap();

        let log = clean_test_git(&repo)
            .args(["log", "-1", "--format=%s"])
            .output()
            .unwrap();
        assert!(log.status.success());
        assert_eq!(
            String::from_utf8_lossy(&log.stdout).trim(),
            "record test patch"
        );

        // Also verify commits through a symlinked repo path succeed (canonicalized safe.directory).
        let link_repo = dir.path().join("patches-link");
        std::os::unix::fs::symlink(&repo, &link_repo).unwrap();
        std::fs::write(link_repo.join("second.txt"), "via symlink\n").unwrap();
        commit_in(&link_repo, "record symlinked patch").unwrap();
        let log = clean_test_git(&repo)
            .args(["log", "-1", "--format=%s"])
            .output()
            .unwrap();
        assert!(log.status.success());
        assert_eq!(
            String::from_utf8_lossy(&log.stdout).trim(),
            "record symlinked patch"
        );
    }
}
