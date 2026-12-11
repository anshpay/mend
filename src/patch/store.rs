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

fn commit_in(repo: &std::path::Path, message: &str) -> Result<()> {
    std::fs::create_dir_all(repo)?;
    let safe = format!("safe.directory={}", repo.display());
    if !repo.join(".git").exists() {
        let status = Command::new("git")
            .args([
                "-c",
                &safe,
                "-c",
                "core.hooksPath=/dev/null",
                "init",
                "--quiet",
            ])
            .current_dir(repo)
            .status()?;
        ensure!(status.success(), "git init failed");
    }
    let status = Command::new("git")
        .args(["-c", &safe, "add", "--all"])
        .current_dir(repo)
        .status()?;
    ensure!(status.success(), "git add failed");
    let status = Command::new("git")
        .args(["-c", &safe, "status", "--porcelain"])
        .current_dir(repo)
        .output()?;
    ensure!(status.status.success(), "git status failed");
    if status.stdout.is_empty() {
        return Ok(());
    }
    let config = |key: &str| {
        Command::new("git")
            .args(["-c", &safe, "config", "--get", key])
            .current_dir(repo)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let name = config("user.name").unwrap_or_else(|| "mend".into());
    let email = config("user.email").unwrap_or_else(|| "mend@localhost".into());
    let status = Command::new("git")
        .args([
            "-c",
            &safe,
            "-c",
            &format!("user.name={name}"),
            "-c",
            &format!("user.email={email}"),
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "--no-verify",
            "--quiet",
            "-m",
            message,
        ])
        .current_dir(repo)
        .status()?;
    ensure!(status.success(), "git commit failed (no changes?)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn commit_ignores_gpgsign_and_failing_git_hooks() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("patches");
        std::fs::create_dir_all(&repo).unwrap();
        assert!(
            Command::new("git")
                .args(["init", "--quiet"])
                .current_dir(&repo)
                .status()
                .unwrap()
                .success()
        );
        // Simulate a developer's global config with GPG signing enabled and a failing hook.
        for args in [
            ["config", "commit.gpgsign", "true"],
            ["config", "gpg.program", "/bin/false"],
        ] {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(&repo)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let hooks_dir = repo.join(".git/hooks");
        std::fs::create_dir_all(&hooks_dir).unwrap();
        let pre_commit = hooks_dir.join("pre-commit");
        std::fs::write(&pre_commit, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&pre_commit, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::fs::write(repo.join("demo.txt"), "patched\n").unwrap();
        commit_in(&repo, "record test patch").unwrap();

        let log = Command::new("git")
            .args(["log", "-1", "--format=%s"])
            .current_dir(&repo)
            .output()
            .unwrap();
        assert!(log.status.success());
        assert_eq!(
            String::from_utf8_lossy(&log.stdout).trim(),
            "record test patch"
        );
    }
}
