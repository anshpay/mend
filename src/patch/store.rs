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
    let repo = paths::patches_dir();
    std::fs::create_dir_all(&repo)?;
    let safe = format!("safe.directory={}", repo.display());
    if !repo.join(".git").exists() {
        let status = Command::new("git")
            .args(["-c", &safe, "init", "--quiet"])
            .current_dir(&repo)
            .status()?;
        ensure!(status.success(), "git init failed");
    }
    let status = Command::new("git")
        .args(["-c", &safe, "add", "--all"])
        .current_dir(&repo)
        .status()?;
    ensure!(status.success(), "git add failed");
    let status = Command::new("git")
        .args(["-c", &safe, "status", "--porcelain"])
        .current_dir(&repo)
        .output()?;
    ensure!(status.status.success(), "git status failed");
    if status.stdout.is_empty() {
        return Ok(());
    }
    let config = |key: &str| {
        Command::new("git")
            .args(["-c", &safe, "config", "--get", key])
            .current_dir(&repo)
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
            "commit",
            "--quiet",
            "-m",
            message,
        ])
        .current_dir(&repo)
        .status()?;
    ensure!(status.success(), "git commit failed (no changes?)");
    Ok(())
}
