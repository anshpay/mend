//! XDG locations. Everything user-owned lives under the invoking user's home;
//! `MEND_HOME` overrides the root (tests, and the pacman hook running as root
//! on behalf of a user).

use std::path::PathBuf;

fn home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/root"))
}

fn xdg(var: &str, fallback: &str) -> PathBuf {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home().join(fallback))
}

/// `~/.local/share/mend`
pub fn data_dir() -> PathBuf {
    if let Some(root) = std::env::var_os("MEND_HOME") {
        return PathBuf::from(root).join("data");
    }
    xdg("XDG_DATA_HOME", ".local/share").join("mend")
}

/// Root-owned state used to authorize and back up privileged patch applies.
pub fn system_dir() -> PathBuf {
    #[cfg(not(test))]
    if unsafe { libc::geteuid() } == 0 {
        return PathBuf::from("/var/lib/mend");
    }
    std::env::var_os("MEND_SYSTEM_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/mend"))
}

/// `~/.config/mend`
pub fn config_dir() -> PathBuf {
    if let Some(root) = std::env::var_os("MEND_HOME") {
        return PathBuf::from(root).join("config");
    }
    xdg("XDG_CONFIG_HOME", ".config").join("mend")
}

pub fn db_path() -> PathBuf {
    data_dir().join("mend.db")
}

/// Git repo holding `<package>/<patch-name>/{solve.md,diff,meta.toml}`.
pub fn patches_dir() -> PathBuf {
    data_dir().join("patches")
}

/// Content-addressed backups of original files, `<sha256>`.
pub fn backups_dir() -> PathBuf {
    data_dir().join("backups")
}

/// Per-crash context bundles, `<crash-id>/`.
pub fn bundles_dir() -> PathBuf {
    data_dir().join("bundles")
}

pub fn agents_toml() -> PathBuf {
    config_dir().join("agents.toml")
}

/// Daemon settings (dedupe window, ignore pattern).
pub fn config_toml() -> PathBuf {
    config_dir().join("config.toml")
}

/// Root of the user's home, for scanning `~/.config/*/Crashpad`.
pub fn home_dir() -> PathBuf {
    home()
}

/// XDG config home (`~/.config`), where Electron apps keep Crashpad dirs.
pub fn xdg_config_home() -> PathBuf {
    xdg("XDG_CONFIG_HOME", ".config")
}
