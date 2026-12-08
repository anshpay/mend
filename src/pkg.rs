//! Multi-distro package manager backend abstraction (pacman, dpkg, rpm, flatpak).

use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};

use crate::{paths, util};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackendKind {
    Pacman,
    Dpkg,
    Rpm,
    Flatpak,
}

impl BackendKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pacman => "pacman",
            Self::Dpkg => "dpkg",
            Self::Rpm => "rpm",
            Self::Flatpak => "flatpak",
        }
    }
}

impl fmt::Display for BackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub trait PackageBackend: Send + Sync {
    #[allow(dead_code)]
    fn kind(&self) -> BackendKind;
    fn owning_package(&self, path: &Path) -> Option<(String, String)>;
    fn package_version(&self, pkg: &str) -> Option<String>;

    fn package_versions(&self, pkgs: &[&str]) -> HashMap<String, String> {
        let mut versions = HashMap::new();
        for &pkg in pkgs {
            if let Some(version) = self.package_version(pkg) {
                versions.insert(pkg.to_owned(), version);
            }
        }
        versions
    }

    fn list_package_files(&self, pkg: &str) -> Result<Vec<PathBuf>>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PacmanBackend;

impl PackageBackend for PacmanBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Pacman
    }

    fn owning_package(&self, path: &Path) -> Option<(String, String)> {
        let out = Command::new("pacman")
            .env("LC_MESSAGES", "C")
            .arg("-Qoq")
            .arg("--")
            .arg(path)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let name = parse_pacman_owner(&String::from_utf8_lossy(&out.stdout))?;
        let version = self.package_version(&name)?;
        Some((name, version))
    }

    fn package_version(&self, pkg: &str) -> Option<String> {
        let out = Command::new("pacman")
            .env("LC_MESSAGES", "C")
            .args(["-Q", "--", pkg])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_pacman_version(&String::from_utf8_lossy(&out.stdout))
    }

    fn package_versions(&self, pkgs: &[&str]) -> HashMap<String, String> {
        if pkgs.is_empty() {
            return HashMap::new();
        }
        let Ok(out) = Command::new("pacman")
            .env("LC_MESSAGES", "C")
            .args(["-Q", "--"])
            .args(pkgs)
            .output()
        else {
            return HashMap::new();
        };
        // `pacman -Q` exits non-zero if any single package is missing while still
        // printing all found packages to stdout.
        parse_pacman_versions(&String::from_utf8_lossy(&out.stdout))
    }

    fn list_package_files(&self, pkg: &str) -> Result<Vec<PathBuf>> {
        let out = Command::new("pacman")
            .env("LC_MESSAGES", "C")
            .args(["-Qlq", "--", pkg])
            .output()
            .context("run pacman -Qlq")?;
        ensure!(out.status.success(), "pacman could not list package {pkg}");
        Ok(parse_file_list(&String::from_utf8_lossy(&out.stdout)))
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DpkgBackend;

impl PackageBackend for DpkgBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Dpkg
    }

    fn owning_package(&self, path: &Path) -> Option<(String, String)> {
        self.owning_package_with(Path::new("dpkg"), Path::new("dpkg-query"), path)
    }

    fn package_version(&self, pkg: &str) -> Option<String> {
        self.package_version_with(Path::new("dpkg-query"), pkg)
    }

    fn package_versions(&self, pkgs: &[&str]) -> HashMap<String, String> {
        self.package_versions_with(Path::new("dpkg-query"), pkgs)
    }

    fn list_package_files(&self, pkg: &str) -> Result<Vec<PathBuf>> {
        self.list_package_files_with(Path::new("dpkg"), pkg)
    }
}

impl DpkgBackend {
    fn owning_package_with(
        &self,
        dpkg_bin: &Path,
        dpkg_query_bin: &Path,
        path: &Path,
    ) -> Option<(String, String)> {
        if !path.is_absolute() || has_dpkg_glob_chars(path) {
            return None;
        }
        let query_once = |candidate: &Path| -> Option<String> {
            let out = Command::new(dpkg_bin)
                .env("LC_ALL", "C")
                .arg("-S")
                .arg("--")
                .arg(candidate)
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            parse_dpkg_owner(&String::from_utf8_lossy(&out.stdout), path)
        };
        let name = query_once(path)
            .or_else(|| usr_merge_alias(path).and_then(|alias| query_once(&alias)))?;
        let version = self.package_version_with(dpkg_query_bin, &name)?;
        Some((name, version))
    }

    fn package_version_with(&self, dpkg_query_bin: &Path, pkg: &str) -> Option<String> {
        if !is_valid_dpkg_name(pkg) {
            return None;
        }
        let out = Command::new(dpkg_query_bin)
            .env("LC_ALL", "C")
            .args([
                "-W",
                "-f=${db:Status-Status}\t${Package}\t${Architecture}\t${Version}\n",
                "--",
                pkg,
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_dpkg_version(&String::from_utf8_lossy(&out.stdout), pkg)
    }

    fn package_versions_with(
        &self,
        dpkg_query_bin: &Path,
        pkgs: &[&str],
    ) -> HashMap<String, String> {
        let valid: Vec<&str> = pkgs
            .iter()
            .copied()
            .filter(|pkg| is_valid_dpkg_name(pkg))
            .collect();
        if valid.is_empty() {
            return HashMap::new();
        }
        let Ok(out) = Command::new(dpkg_query_bin)
            .env("LC_ALL", "C")
            .args([
                "-W",
                "-f=${db:Status-Status}\t${Package}\t${Architecture}\t${Version}\n",
                "--",
            ])
            .args(&valid)
            .output()
        else {
            return HashMap::new();
        };
        parse_dpkg_versions(&String::from_utf8_lossy(&out.stdout), &valid)
    }

    fn list_package_files_with(&self, dpkg_bin: &Path, pkg: &str) -> Result<Vec<PathBuf>> {
        ensure!(is_valid_dpkg_name(pkg), "invalid dpkg package name: {pkg}");
        let out = Command::new(dpkg_bin)
            .env("LC_ALL", "C")
            .args(["-L", "--", pkg])
            .output()
            .context("run dpkg -L")?;
        ensure!(out.status.success(), "dpkg could not list package {pkg}");
        Ok(parse_dpkg_file_list(&String::from_utf8_lossy(&out.stdout)))
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RpmBackend;

impl PackageBackend for RpmBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Rpm
    }

    fn owning_package(&self, path: &Path) -> Option<(String, String)> {
        self.owning_package_with(Path::new("rpm"), path)
    }

    fn package_version(&self, pkg: &str) -> Option<String> {
        let out = Command::new("rpm")
            .env("LC_MESSAGES", "C")
            .args(["-q", "--qf", "%{VERSION}-%{RELEASE}\n", "--", pkg])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_rpm_version(&String::from_utf8_lossy(&out.stdout))
    }

    fn package_versions(&self, pkgs: &[&str]) -> HashMap<String, String> {
        if pkgs.is_empty() {
            return HashMap::new();
        }
        let Ok(out) = Command::new("rpm")
            .env("LC_MESSAGES", "C")
            .args(["-q", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n", "--"])
            .args(pkgs)
            .output()
        else {
            return HashMap::new();
        };
        parse_rpm_versions(&String::from_utf8_lossy(&out.stdout))
    }

    fn list_package_files(&self, pkg: &str) -> Result<Vec<PathBuf>> {
        let out = Command::new("rpm")
            .env("LC_MESSAGES", "C")
            .args(["-ql", "--", pkg])
            .output()
            .context("run rpm -ql")?;
        ensure!(out.status.success(), "rpm could not list package {pkg}");
        Ok(parse_rpm_file_list(&String::from_utf8_lossy(&out.stdout)))
    }
}

impl RpmBackend {
    fn owning_package_with(&self, rpm_bin: &Path, path: &Path) -> Option<(String, String)> {
        let out = Command::new(rpm_bin)
            .env("LC_MESSAGES", "C")
            .args(["-qf", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n", "--"])
            .arg(path)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_rpm_owner_and_version(&String::from_utf8_lossy(&out.stdout))
    }
}

const MAX_FLATPAK_PACKAGE_ID_LEN: usize = 255;

fn encode_flatpak_dir(path: &Path) -> Option<String> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return None;
    }
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
    }
    Some(out)
}

fn decode_flatpak_dir(encoded: &str) -> Option<PathBuf> {
    if encoded.is_empty() || encoded.len() % 4 == 1 {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    };
    let raw = encoded.as_bytes();
    let mut bytes = Vec::with_capacity((raw.len() * 3) / 4);
    for chunk in raw.chunks(4) {
        let c0 = val(chunk[0])?;
        let c1 = val(chunk[1])?;
        match chunk.len() {
            2 => {
                if (c1 & 0x0f) != 0 {
                    return None;
                }
                bytes.push((c0 << 2) | (c1 >> 4));
            }
            3 => {
                let c2 = val(chunk[2])?;
                if (c2 & 0x03) != 0 {
                    return None;
                }
                bytes.push((c0 << 2) | (c1 >> 4));
                bytes.push((c1 << 4) | (c2 >> 2));
            }
            4 => {
                let c2 = val(chunk[2])?;
                let c3 = val(chunk[3])?;
                bytes.push((c0 << 2) | (c1 >> 4));
                bytes.push((c1 << 4) | (c2 >> 2));
                bytes.push((c2 << 6) | c3);
            }
            _ => return None,
        }
    }
    if bytes.is_empty() || bytes.contains(&0) {
        return None;
    }
    let path = PathBuf::from(OsString::from_vec(bytes));
    if encode_flatpak_dir(&path).as_deref() != Some(encoded) {
        return None;
    }
    Some(path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlatpakInstallation {
    Any,
    System,
    User,
    Named(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatpakTarget {
    pub installation: FlatpakInstallation,
    pub installation_dir: Option<PathBuf>,
    pub app_id: String,
    pub arch: Option<String>,
    pub branch: Option<String>,
    explicit_dir: bool,
    app_only: bool,
}

impl FlatpakTarget {
    pub fn to_package_id(&self) -> String {
        let scope = match &self.installation {
            FlatpakInstallation::Any => {
                if let (Some(arch), Some(branch)) = (&self.arch, &self.branch) {
                    return format!("flatpak:any:{}:{arch}:{branch}", self.app_id);
                }
                return self.app_id.clone();
            }
            FlatpakInstallation::System => {
                if self.explicit_dir
                    && let Some(dir) = &self.installation_dir
                    && let Some(enc) = encode_flatpak_dir(dir)
                {
                    format!("system+dir={enc}")
                } else {
                    "system".to_owned()
                }
            }
            FlatpakInstallation::User => {
                if self.explicit_dir
                    && let Some(dir) = &self.installation_dir
                    && let Some(enc) = encode_flatpak_dir(dir)
                {
                    format!("user+dir={enc}")
                } else {
                    "user".to_owned()
                }
            }
            FlatpakInstallation::Named(name) => format!("installation={name}"),
        };
        match (&self.arch, &self.branch) {
            (Some(arch), Some(branch)) => {
                format!("flatpak:{scope}:{}:{arch}:{branch}", self.app_id)
            }
            _ => format!("flatpak:{scope}:{}", self.app_id),
        }
    }

    pub fn parse_pkg_spec(pkg: &str) -> Option<Self> {
        if let Some(rest) = pkg.strip_prefix("flatpak:") {
            let parts: Vec<&str> = rest.split(':').collect();
            let (scope, app_id, arch, branch) = match parts.as_slice() {
                [scope, app_id] => (*scope, *app_id, None, None),
                [scope, app_id, arch, branch] => (*scope, *app_id, Some(*arch), Some(*branch)),
                _ => return None,
            };
            let (installation, installation_dir, explicit_dir) = match scope {
                "system" => (FlatpakInstallation::System, None, false),
                "user" => (FlatpakInstallation::User, None, false),
                "any" => (FlatpakInstallation::Any, None, false),
                _ if scope.starts_with("system+dir=") => {
                    let enc = scope.strip_prefix("system+dir=")?;
                    let dir = decode_flatpak_dir(enc)?;
                    (FlatpakInstallation::System, Some(dir), true)
                }
                _ if scope.starts_with("user+dir=") => {
                    let enc = scope.strip_prefix("user+dir=")?;
                    let dir = decode_flatpak_dir(enc)?;
                    (FlatpakInstallation::User, Some(dir), true)
                }
                _ => {
                    let name = scope.strip_prefix("installation=")?;
                    if !is_valid_flatpak_ref_segment(name) {
                        return None;
                    }
                    (FlatpakInstallation::Named(name.to_owned()), None, false)
                }
            };
            if !looks_like_flatpak_id(app_id) {
                return None;
            }
            if let (Some(arch), Some(branch)) = (arch, branch)
                && (!is_valid_flatpak_ref_segment(arch) || !is_valid_flatpak_ref_segment(branch))
            {
                return None;
            }
            return Some(Self {
                installation,
                installation_dir,
                app_id: app_id.to_owned(),
                arch: arch.map(str::to_owned),
                branch: branch.map(str::to_owned),
                explicit_dir,
                app_only: true,
            });
        }

        if pkg.contains('/') {
            let (stripped, app_only) = match pkg.strip_prefix("app/") {
                Some(rest) => (rest, true),
                None => (pkg, false),
            };
            let mut parts = stripped.split('/');
            let (Some(app_id), Some(arch), Some(branch), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return None;
            };
            if !looks_like_flatpak_id(app_id)
                || !is_valid_flatpak_ref_segment(arch)
                || !is_valid_flatpak_ref_segment(branch)
            {
                return None;
            }
            return Some(Self {
                installation: FlatpakInstallation::Any,
                installation_dir: None,
                app_id: app_id.to_owned(),
                arch: Some(arch.to_owned()),
                branch: Some(branch.to_owned()),
                explicit_dir: false,
                app_only,
            });
        }

        if looks_like_flatpak_id(pkg) {
            return Some(Self {
                installation: FlatpakInstallation::Any,
                installation_dir: None,
                app_id: pkg.to_owned(),
                arch: None,
                branch: None,
                explicit_dir: false,
                app_only: false,
            });
        }

        None
    }

    pub fn is_explicit_spec(pkg: &str) -> bool {
        pkg.starts_with("flatpak:")
            || (pkg.starts_with("app/") && Self::parse_pkg_spec(pkg).is_some())
    }

    pub fn info_args(&self, extra: &[&str]) -> Vec<String> {
        let mut args = vec!["info".to_owned()];
        match &self.installation {
            FlatpakInstallation::Any => {}
            FlatpakInstallation::System => args.push("--system".to_owned()),
            FlatpakInstallation::User => args.push("--user".to_owned()),
            FlatpakInstallation::Named(name) => args.push(format!("--installation={name}")),
        }
        if let Some(arch) = &self.arch {
            args.push(format!("--arch={arch}"));
        }
        args.extend(extra.iter().map(|s| (*s).to_owned()));
        args.push("--".to_owned());
        if self.app_only {
            args.push(format!("app/{}", self.app_id));
        } else {
            args.push(self.app_id.clone());
        }
        if let Some(branch) = &self.branch {
            args.push(branch.clone());
        }
        args
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct FlatpakBackend;

impl PackageBackend for FlatpakBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Flatpak
    }

    fn owning_package(&self, path: &Path) -> Option<(String, String)> {
        self.owning_package_with(Path::new("flatpak"), path)
    }

    fn package_version(&self, pkg: &str) -> Option<String> {
        self.package_version_with(Path::new("flatpak"), pkg)
    }

    fn list_package_files(&self, pkg: &str) -> Result<Vec<PathBuf>> {
        self.list_package_files_with(Path::new("flatpak"), pkg)
    }
}

impl FlatpakBackend {
    fn info_command(flatpak_bin: &Path, target: &FlatpakTarget, extra: &[&str]) -> Command {
        let mut cmd = Command::new(flatpak_bin);
        cmd.env("LC_ALL", "C");
        if let Some(dir) = &target.installation_dir {
            match target.installation {
                FlatpakInstallation::User => {
                    cmd.env("FLATPAK_USER_DIR", dir);
                }
                FlatpakInstallation::System => {
                    cmd.env("FLATPAK_SYSTEM_DIR", dir);
                }
                _ => {}
            }
        }
        cmd.args(target.info_args(extra));
        cmd
    }

    fn query_info_and_version_with(
        &self,
        flatpak_bin: &Path,
        target: &FlatpakTarget,
    ) -> Option<(String, Option<(String, String)>)> {
        let out = Self::info_command(flatpak_bin, target, &[]).output().ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        if target.app_only && info_ref_is_non_app(&stdout) {
            return None;
        }
        let parsed_ref = parse_flatpak_ref_from_info(&stdout, &target.app_id);
        let version = parse_flatpak_metadata_version(&stdout)
            .or_else(|| {
                let mut qualified = target.clone();
                if let Some((arch, branch)) = &parsed_ref {
                    if qualified.arch.is_none() {
                        qualified.arch = Some(arch.clone());
                    }
                    if qualified.branch.is_none() {
                        qualified.branch = Some(branch.clone());
                    }
                }
                self.query_commit_with(flatpak_bin, &qualified)
            })
            .or_else(|| parse_flatpak_version(&stdout))?;
        Some((version, parsed_ref))
    }

    fn query_commit_with(&self, flatpak_bin: &Path, target: &FlatpakTarget) -> Option<String> {
        let out = Self::info_command(flatpak_bin, target, &["--show-commit"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_flatpak_commit(&String::from_utf8_lossy(&out.stdout))
    }

    fn query_location_with(&self, flatpak_bin: &Path, target: &FlatpakTarget) -> Option<PathBuf> {
        let out = Self::info_command(flatpak_bin, target, &["--show-location"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if trimmed.is_empty() {
            return None;
        }
        let location = PathBuf::from(trimmed);
        location.is_dir().then_some(location)
    }

    fn owning_package_with(&self, flatpak_bin: &Path, path: &Path) -> Option<(String, String)> {
        let mut target = parse_flatpak_target(path)?;
        self.resolve_target_owning_with(flatpak_bin, path, &mut target)
    }

    fn resolve_target_owning_with(
        &self,
        flatpak_bin: &Path,
        path: &Path,
        target: &mut FlatpakTarget,
    ) -> Option<(String, String)> {
        if (target.arch.is_none() || target.branch.is_none())
            && let Some(dir) = &target.installation_dir
            && let Some((arch, branch)) = resolve_flatpak_current_symlink(dir, &target.app_id)
        {
            target.arch = Some(arch);
            target.branch = Some(branch);
        }
        let (version, parsed_ref) = self.query_info_and_version_with(flatpak_bin, target)?;
        if (target.arch.is_none() || target.branch.is_none())
            && let Some((arch, branch)) = parsed_ref
        {
            target.arch = Some(arch);
            target.branch = Some(branch);
        }
        let location = self.query_location_with(flatpak_bin, target)?;
        if !path_in_flatpak_deployment(path, &location) {
            return None;
        }
        if target.explicit_dir
            && target
                .installation_dir
                .as_deref()
                .and_then(encode_flatpak_dir)
                .is_none()
        {
            return None;
        }
        let pkg_id = target.to_package_id();
        if pkg_id.len() > MAX_FLATPAK_PACKAGE_ID_LEN {
            return None;
        }
        let reparsed = FlatpakTarget::parse_pkg_spec(&pkg_id)?;
        if target.explicit_dir && reparsed.installation_dir != target.installation_dir {
            return None;
        }
        Some((pkg_id, version))
    }

    fn package_version_with(&self, flatpak_bin: &Path, pkg: &str) -> Option<String> {
        let target = FlatpakTarget::parse_pkg_spec(pkg)?;
        self.query_info_and_version_with(flatpak_bin, &target)
            .map(|(version, _)| version)
    }

    fn list_package_files_with(&self, flatpak_bin: &Path, pkg: &str) -> Result<Vec<PathBuf>> {
        let target = FlatpakTarget::parse_pkg_spec(pkg)
            .with_context(|| format!("invalid flatpak package identifier: {pkg}"))?;
        let out = Self::info_command(flatpak_bin, &target, &["--show-location"])
            .output()
            .context("run flatpak info --show-location")?;
        ensure!(
            out.status.success(),
            "flatpak could not locate package {pkg}"
        );
        let location = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        ensure!(
            location.is_dir(),
            "flatpak install location does not exist: {}",
            location.display()
        );
        let files_root = location.join("files");
        let root = if files_root.is_dir() {
            files_root
        } else {
            location
        };
        let mut files = Vec::new();
        collect_regular_files(&root, &mut files)?;
        files.sort();
        Ok(files)
    }
}

fn collect_regular_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let ty = entry.file_type()?;
        if ty.is_dir() {
            collect_regular_files(&path, out)?;
        } else if ty.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

/// Pure backend detection helper checking both binary availability (`has_bin`)
/// and native package database presence (`path_exists`).
pub(crate) fn detect_backends_in(
    has_bin: impl Fn(&str) -> bool,
    path_exists: impl Fn(&Path) -> bool,
) -> Vec<BackendKind> {
    let mut backends = Vec::new();
    if has_bin("pacman") && path_exists(Path::new("/var/lib/pacman/local")) {
        backends.push(BackendKind::Pacman);
    }
    if has_bin("dpkg-query") && path_exists(Path::new("/var/lib/dpkg/status")) {
        backends.push(BackendKind::Dpkg);
    }
    if has_bin("rpm")
        && (path_exists(Path::new("/var/lib/rpm"))
            || path_exists(Path::new("/usr/lib/sysimage/rpm")))
    {
        backends.push(BackendKind::Rpm);
    }
    if has_bin("flatpak") {
        backends.push(BackendKind::Flatpak);
    }
    backends
}

/// Detect all available package manager backends on `PATH` whose native DB exists.
pub fn detected_backends() -> Vec<BackendKind> {
    detect_backends_in(|bin| util::which(bin).is_some(), |path| path.exists())
}

/// Primary system package backend (first available of Pacman, Dpkg, Rpm).
pub fn primary_backend() -> Option<Box<dyn PackageBackend>> {
    detected_backends().into_iter().find_map(|kind| match kind {
        BackendKind::Pacman => Some(Box::new(PacmanBackend) as Box<dyn PackageBackend>),
        BackendKind::Dpkg => Some(Box::new(DpkgBackend) as Box<dyn PackageBackend>),
        BackendKind::Rpm => Some(Box::new(RpmBackend) as Box<dyn PackageBackend>),
        BackendKind::Flatpak => None,
    })
}

/// Owning package and installed version of a file.
/// Tries the primary distro backend first, then Flatpak when the path lies under a Flatpak tree.
pub fn owning_package(path: &Path) -> Option<(String, String)> {
    if let Some(backend) = primary_backend()
        && let Some(found) = backend.owning_package(path)
    {
        return Some(found);
    }
    if parse_flatpak_target(path).is_some() && util::which("flatpak").is_some() {
        return FlatpakBackend.owning_package(path);
    }
    None
}

/// Installed version of a package.
/// Tries the primary distro backend first, then Flatpak if `pkg` identifies a Flatpak target.
pub fn package_version(pkg: &str) -> Option<String> {
    if FlatpakTarget::is_explicit_spec(pkg) {
        return util::which("flatpak").and_then(|_| FlatpakBackend.package_version(pkg));
    }
    if let Some(backend) = primary_backend()
        && let Some(version) = backend.package_version(pkg)
    {
        return Some(version);
    }
    if FlatpakTarget::parse_pkg_spec(pkg).is_some() && util::which("flatpak").is_some() {
        return FlatpakBackend.package_version(pkg);
    }
    None
}

/// Batch version lookup across the primary backend, falling back to Flatpak for unresolved targets.
pub fn package_versions_batch(pkgs: &[&str]) -> HashMap<String, String> {
    let mut seen = std::collections::HashSet::new();
    let unique: Vec<&str> = pkgs
        .iter()
        .copied()
        .filter(|pkg| !pkg.is_empty() && seen.insert(*pkg))
        .collect();
    if unique.is_empty() {
        return HashMap::new();
    }
    let primary_pkgs: Vec<&str> = unique
        .iter()
        .copied()
        .filter(|pkg| !FlatpakTarget::is_explicit_spec(pkg))
        .collect();
    let mut versions = if primary_pkgs.is_empty() {
        HashMap::new()
    } else {
        primary_backend()
            .map(|backend| backend.package_versions(&primary_pkgs))
            .unwrap_or_default()
    };

    let missing_flatpaks = unique
        .iter()
        .copied()
        .filter(|pkg| !versions.contains_key(*pkg) && FlatpakTarget::parse_pkg_spec(pkg).is_some())
        .collect::<Vec<_>>();
    if !missing_flatpaks.is_empty() && util::which("flatpak").is_some() {
        for pkg in missing_flatpaks {
            if let Some(version) = FlatpakBackend.package_version(pkg) {
                versions.insert(pkg.to_owned(), version);
            }
        }
    }
    versions
}

/// List files owned by a package using the primary backend, falling back to Flatpak for app targets.
pub fn list_package_files(pkg: &str) -> Result<Vec<PathBuf>> {
    if FlatpakTarget::is_explicit_spec(pkg) {
        ensure!(util::which("flatpak").is_some(), "flatpak is not installed");
        return FlatpakBackend.list_package_files(pkg);
    }
    let primary_err = match primary_backend() {
        Some(backend) => match backend.list_package_files(pkg) {
            Ok(files) => return Ok(files),
            Err(err) => Some(err),
        },
        None => None,
    };
    if FlatpakTarget::parse_pkg_spec(pkg).is_some() && util::which("flatpak").is_some() {
        return FlatpakBackend.list_package_files(pkg);
    }
    match primary_err {
        Some(err) => Err(err),
        None => bail!("no supported package manager detected"),
    }
}

// --- Pure parsers ---

pub fn looks_like_flatpak_id(pkg: &str) -> bool {
    if pkg.is_empty() || pkg.starts_with('-') {
        return false;
    }
    let mut parts = pkg.split('.');
    let mut count = 0usize;
    for part in &mut parts {
        if part.is_empty()
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return false;
        }
        count += 1;
    }
    count >= 2
}

pub fn parse_pacman_owner(output: &str) -> Option<String> {
    output
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned)
}

pub fn parse_pacman_version(output: &str) -> Option<String> {
    let line = output.lines().map(str::trim).find(|l| !l.is_empty())?;
    line.split_whitespace().nth(1).map(str::to_owned)
}

pub fn parse_pacman_versions(output: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(name), Some(version), None) = (parts.next(), parts.next(), parts.next()) {
            map.insert(name.to_owned(), version.to_owned());
        }
    }
    map
}

pub fn has_dpkg_glob_chars(path: &Path) -> bool {
    path.to_string_lossy()
        .chars()
        .any(|c| matches!(c, '*' | '?' | '[' | ']'))
}

pub fn usr_merge_alias(path: &Path) -> Option<PathBuf> {
    const PAIRS: [(&str, &str); 8] = [
        ("/usr/bin", "/bin"),
        ("/bin", "/usr/bin"),
        ("/usr/sbin", "/sbin"),
        ("/sbin", "/usr/sbin"),
        ("/usr/lib", "/lib"),
        ("/lib", "/usr/lib"),
        ("/usr/lib64", "/lib64"),
        ("/lib64", "/usr/lib64"),
    ];
    for (from, to) in PAIRS {
        if let Ok(rest) = path.strip_prefix(from) {
            return Some(if rest.as_os_str().is_empty() {
                PathBuf::from(to)
            } else {
                Path::new(to).join(rest)
            });
        }
    }
    None
}

pub fn is_valid_dpkg_name(pkg: &str) -> bool {
    if pkg.is_empty()
        || pkg.starts_with('-')
        || pkg.contains(char::is_whitespace)
        || pkg.contains('/')
        || pkg.chars().any(|c| matches!(c, '*' | '?' | '[' | ']'))
    {
        return false;
    }
    match pkg.split_once(':') {
        Some((name, arch)) => !name.is_empty() && !arch.is_empty() && !arch.contains(':'),
        None => true,
    }
}

pub fn parse_dpkg_owner(output: &str, queried: &Path) -> Option<String> {
    let alias = usr_merge_alias(queried);
    for line in output.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if line.starts_with("diversion by ") || line.starts_with("local diversion ") {
            continue;
        }
        let Some((lhs, path)) = line.split_once(": ") else {
            continue;
        };
        let rhs_path = Path::new(path.trim_start());
        if !rhs_path.is_absolute() {
            continue;
        }
        let matches_queried =
            rhs_path == queried || alias.as_deref().is_some_and(|a| rhs_path == a);
        if !matches_queried {
            continue;
        }
        let first = lhs.split(',').next()?.trim();
        if is_valid_dpkg_name(first) {
            return Some(first.to_owned());
        }
    }
    None
}

fn parse_dpkg_query_line(line: &str) -> Option<(&str, Option<&str>, &str)> {
    let mut parts = line.split('\t');
    let status = parts.next()?.trim();
    let pkg = parts.next()?.trim();
    let arch = parts.next()?.trim();
    let version = parts.next()?.trim();
    if parts.next().is_some() {
        return None;
    }
    if status != "installed" || pkg.is_empty() || version.is_empty() {
        return None;
    }
    let arch = (!arch.is_empty()).then_some(arch);
    Some((pkg, arch, version))
}

pub fn parse_dpkg_version(output: &str, requested: &str) -> Option<String> {
    let (req_name, req_arch) = match requested.split_once(':') {
        Some((name, arch)) => (name, Some(arch)),
        None => (requested, None),
    };
    for line in output.lines() {
        let Some((pkg, arch, version)) = parse_dpkg_query_line(line) else {
            continue;
        };
        if pkg != req_name {
            continue;
        }
        if let Some(expected_arch) = req_arch
            && arch != Some(expected_arch)
        {
            continue;
        }
        return Some(version.to_owned());
    }
    None
}

pub fn parse_dpkg_versions(output: &str, requested: &[&str]) -> HashMap<String, String> {
    let mut by_qualified: HashMap<String, String> = HashMap::new();
    let mut by_name: HashMap<String, String> = HashMap::new();
    for line in output.lines() {
        let Some((pkg, arch, version)) = parse_dpkg_query_line(line) else {
            continue;
        };
        if let Some(arch) = arch {
            by_qualified
                .entry(format!("{pkg}:{arch}"))
                .or_insert_with(|| version.to_owned());
        }
        by_name
            .entry(pkg.to_owned())
            .or_insert_with(|| version.to_owned());
    }
    let mut map = HashMap::new();
    for &req in requested {
        let version = if req.contains(':') {
            by_qualified.get(req)
        } else {
            by_name.get(req)
        };
        if let Some(version) = version {
            map.insert(req.to_owned(), version.clone());
        }
    }
    map
}

pub fn parse_dpkg_file_list(output: &str) -> Vec<PathBuf> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with('/') && *line != "/.")
        .map(PathBuf::from)
        .collect()
}

pub fn parse_rpm_owner_and_version(output: &str) -> Option<(String, String)> {
    let line = output.lines().map(str::trim).find(|l| !l.is_empty())?;
    let (name, version) = line.split_once('\t')?;
    let name = name.trim();
    let version = version.trim();
    if name.is_empty()
        || version.is_empty()
        || name.contains(char::is_whitespace)
        || version.contains(char::is_whitespace)
    {
        return None;
    }
    Some((name.to_owned(), version.to_owned()))
}

pub fn parse_rpm_version(output: &str) -> Option<String> {
    let line = output.lines().map(str::trim).find(|l| !l.is_empty())?;
    if line.contains(char::is_whitespace) {
        return None;
    }
    Some(line.to_owned())
}

pub fn parse_rpm_versions(output: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in output.lines() {
        if let Some((name, version)) = line.split_once('\t') {
            let name = name.trim();
            let version = version.trim();
            if !name.is_empty()
                && !version.is_empty()
                && !name.contains(char::is_whitespace)
                && !version.contains(char::is_whitespace)
            {
                map.insert(name.to_owned(), version.to_owned());
            }
        }
    }
    map
}

pub fn parse_rpm_file_list(output: &str) -> Vec<PathBuf> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with('/'))
        .map(PathBuf::from)
        .collect()
}

fn is_valid_flatpak_ref_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.starts_with('-')
        && seg != "."
        && seg != ".."
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn resolve_flatpak_current_symlink(
    installation_dir: &Path,
    app_id: &str,
) -> Option<(String, String)> {
    let target = fs::read_link(installation_dir.join("app").join(app_id).join("current")).ok()?;
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
    {
        return None;
    }
    let comps: Vec<&str> = target
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    if comps.len() == 2
        && is_valid_flatpak_ref_segment(comps[0])
        && is_valid_flatpak_ref_segment(comps[1])
    {
        Some((comps[0].to_owned(), comps[1].to_owned()))
    } else {
        None
    }
}

fn flatpak_installations_d_dir(config_dir: Option<&Path>) -> PathBuf {
    match config_dir {
        Some(dir) if dir.is_absolute() => dir.join("installations.d"),
        _ => PathBuf::from("/etc/flatpak/installations.d"),
    }
}

fn load_named_flatpak_installations_from(dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|ext| ext == "conf"))
        .collect();
    paths.sort();
    let mut installations = Vec::new();
    for path in paths {
        if let Ok(content) = fs::read_to_string(&path) {
            installations.extend(parse_flatpak_installation_configs(&content));
        }
    }
    installations
}

fn load_named_flatpak_installations() -> Vec<(String, PathBuf)> {
    let config_dir = std::env::var_os("FLATPAK_CONFIG_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    let dir = flatpak_installations_d_dir(config_dir.as_deref());
    load_named_flatpak_installations_from(&dir)
}

pub fn parse_flatpak_installation_configs(content: &str) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_path: Option<PathBuf> = None;

    let flush = |name: &mut Option<String>,
                 path: &mut Option<PathBuf>,
                 out: &mut Vec<(String, PathBuf)>| {
        if let (Some(n), Some(p)) = (name.take(), path.take())
            && is_valid_flatpak_ref_segment(&n)
            && p.is_absolute()
        {
            out.push((n, p));
        }
    };

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            flush(&mut current_name, &mut current_path, &mut out);
            let inner = line[1..line.len() - 1].trim();
            if let Some(rest) = inner.strip_prefix("Installation ") {
                let name = rest.trim().trim_matches('"');
                if is_valid_flatpak_ref_segment(name) {
                    current_name = Some(name.to_owned());
                }
            }
            continue;
        }
        if current_name.is_some()
            && let Some((key, value)) = line.split_once('=')
            && key.trim() == "Path"
        {
            let value = value.trim();
            if !value.is_empty() {
                current_path = Some(PathBuf::from(value));
            }
        }
    }
    flush(&mut current_name, &mut current_path, &mut out);
    out
}

pub fn parse_flatpak_target(path: &Path) -> Option<FlatpakTarget> {
    let home = paths::home_dir();
    let data_home = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".local/share"));
    let user_dir = std::env::var_os("FLATPAK_USER_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    let system_dir = std::env::var_os("FLATPAK_SYSTEM_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    let named = load_named_flatpak_installations();
    parse_flatpak_target_with_config(
        path,
        Some(&home),
        Some(&data_home),
        user_dir.as_deref(),
        system_dir.as_deref(),
        &named,
    )
}

#[cfg(test)]
pub fn parse_flatpak_target_with_roots(
    path: &Path,
    home: Option<&Path>,
    data_home: Option<&Path>,
) -> Option<FlatpakTarget> {
    parse_flatpak_target_with_config(path, home, data_home, None, None, &[])
}

pub fn parse_flatpak_target_with_config(
    path: &Path,
    home: Option<&Path>,
    data_home: Option<&Path>,
    user_dir: Option<&Path>,
    system_dir: Option<&Path>,
    named_installations: &[(String, PathBuf)],
) -> Option<FlatpakTarget> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }

    if let Some(sys_dir) = system_dir
        && let Ok(rest) = path.strip_prefix(sys_dir.join("app"))
    {
        let explicit_dir = sys_dir != Path::new("/var/lib/flatpak");
        return parse_flatpak_after_app(
            rest,
            FlatpakInstallation::System,
            Some(sys_dir.to_path_buf()),
            explicit_dir,
        );
    }
    if let Ok(rest) = path.strip_prefix("/var/lib/flatpak/app") {
        let explicit_dir = system_dir.is_some_and(|dir| dir != Path::new("/var/lib/flatpak"));
        return parse_flatpak_after_app(
            rest,
            FlatpakInstallation::System,
            Some(PathBuf::from("/var/lib/flatpak")),
            explicit_dir,
        );
    }
    for (name, dir) in named_installations {
        if let Ok(rest) = path.strip_prefix(dir.join("app")) {
            return parse_flatpak_after_app(
                rest,
                FlatpakInstallation::Named(name.clone()),
                Some(dir.clone()),
                false,
            );
        }
    }
    if let Some(u_dir) = user_dir
        && let Ok(rest) = path.strip_prefix(u_dir.join("app"))
    {
        let default_user = data_home
            .map(|d| d.join("flatpak"))
            .or_else(|| home.map(|h| h.join(".local/share/flatpak")));
        let explicit_dir = default_user.as_deref() != Some(u_dir);
        return parse_flatpak_after_app(
            rest,
            FlatpakInstallation::User,
            Some(u_dir.to_path_buf()),
            explicit_dir,
        );
    }
    if let Some(data_home) = data_home {
        let install_dir = data_home.join("flatpak");
        if let Ok(rest) = path.strip_prefix(install_dir.join("app")) {
            let explicit_dir = user_dir.is_some_and(|u| u != install_dir);
            return parse_flatpak_after_app(
                rest,
                FlatpakInstallation::User,
                Some(install_dir),
                explicit_dir,
            );
        }
    }
    if let Some(home) = home {
        let install_dir = home.join(".local/share/flatpak");
        if let Ok(rest) = path.strip_prefix(install_dir.join("app")) {
            let explicit_dir = user_dir.is_some_and(|u| u != install_dir)
                || data_home.is_some_and(|d| d.join("flatpak") != install_dir);
            return parse_flatpak_after_app(
                rest,
                FlatpakInstallation::User,
                Some(install_dir),
                explicit_dir,
            );
        }
    }

    // Fallback for installed user Flatpak paths under another user's home directory (e.g. root hooks).
    let comps: Vec<Component<'_>> = path.components().collect();
    for i in 0..comps.len() {
        let normal_at = |idx: usize| match comps.get(idx) {
            Some(Component::Normal(s)) => s.to_str(),
            _ => None,
        };
        if normal_at(i) == Some(".local")
            && normal_at(i + 1) == Some("share")
            && normal_at(i + 2) == Some("flatpak")
            && normal_at(i + 3) == Some("app")
        {
            let mut install_dir = PathBuf::new();
            for comp in &comps[..=i + 2] {
                install_dir.push(comp.as_os_str());
            }
            let mut rest = PathBuf::new();
            for comp in &comps[i + 4..] {
                rest.push(comp.as_os_str());
            }
            if let Some(target) =
                parse_flatpak_after_app(&rest, FlatpakInstallation::User, Some(install_dir), true)
            {
                return Some(target);
            }
        }
    }
    None
}

fn is_valid_flatpak_commit_dir(seg: &str) -> bool {
    seg.len() == 64 && seg.bytes().all(|b| b.is_ascii_hexdigit())
}

fn path_in_flatpak_deployment(path: &Path, location: &Path) -> bool {
    let Ok(canon_location) = fs::canonicalize(location) else {
        return false;
    };
    let Ok(canon_path) = fs::canonicalize(path) else {
        return false;
    };
    if !canon_path.is_file() {
        return false;
    }
    let Ok(rel) = canon_path.strip_prefix(&canon_location) else {
        return false;
    };
    let has_standard_subdirs =
        canon_location.join("files").is_dir() || canon_location.join("export").is_dir();
    let mut comps = rel.components();
    if has_standard_subdirs {
        matches!(
            comps.next(),
            Some(Component::Normal(s)) if s == "files" || s == "export"
        ) && comps.next().is_some()
    } else {
        comps.next().is_some()
    }
}

fn info_ref_is_non_app(output: &str) -> bool {
    for line in output.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("Ref") {
            let value = value.trim();
            if !value.is_empty() && !value.starts_with("app/") {
                return true;
            }
        }
    }
    false
}

fn parse_flatpak_after_app(
    rest: &Path,
    installation: FlatpakInstallation,
    installation_dir: Option<PathBuf>,
    explicit_dir: bool,
) -> Option<FlatpakTarget> {
    let comps: Vec<&str> = rest
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    let app_id = *comps.first()?;
    if !looks_like_flatpak_id(app_id) {
        return None;
    }
    let (arch, branch) = match comps.get(1..) {
        Some(["current", "active", "files" | "export", _, ..]) => (None, None),
        Some([cand_arch, cand_branch, deploy, "files" | "export", _, ..])
            if is_valid_flatpak_ref_segment(cand_arch)
                && is_valid_flatpak_ref_segment(cand_branch)
                && (*deploy == "active" || is_valid_flatpak_commit_dir(deploy)) =>
        {
            (
                Some((*cand_arch).to_owned()),
                Some((*cand_branch).to_owned()),
            )
        }
        _ => return None,
    };
    Some(FlatpakTarget {
        installation,
        installation_dir,
        app_id: app_id.to_owned(),
        arch,
        branch,
        explicit_dir,
        app_only: true,
    })
}

#[allow(dead_code)]
pub fn parse_flatpak_app_id(path: &Path) -> Option<String> {
    parse_flatpak_target(path).map(|t| t.app_id)
}

#[cfg(test)]
pub fn parse_flatpak_app_id_with_home(path: &Path, home: Option<&Path>) -> Option<String> {
    let data_home = home.map(|h| h.join(".local/share"));
    parse_flatpak_target_with_roots(path, home, data_home.as_deref()).map(|t| t.app_id)
}

#[cfg(test)]
pub fn parse_flatpak_app_id_with_roots(
    path: &Path,
    home: Option<&Path>,
    data_home: Option<&Path>,
) -> Option<String> {
    parse_flatpak_target_with_roots(path, home, data_home).map(|t| t.app_id)
}

pub fn parse_flatpak_metadata_version(output: &str) -> Option<String> {
    for line in output.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("Version") {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_owned());
            }
        }
    }
    None
}

pub fn parse_flatpak_commit(output: &str) -> Option<String> {
    let line = output.lines().map(str::trim).find(|l| !l.is_empty())?;
    if line.contains(char::is_whitespace) {
        return None;
    }
    Some(line.to_owned())
}

pub fn parse_flatpak_ref_from_info(
    output: &str,
    expected_app_id: &str,
) -> Option<(String, String)> {
    let mut arch_field = None;
    let mut branch_field = None;
    for line in output.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if key.eq_ignore_ascii_case("Ref") {
            let mut parts = value.split('/');
            if let (Some("app"), Some(id), Some(arch), Some(branch), None) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) && id == expected_app_id
                && is_valid_flatpak_ref_segment(arch)
                && is_valid_flatpak_ref_segment(branch)
            {
                return Some((arch.to_owned(), branch.to_owned()));
            }
        } else if key.eq_ignore_ascii_case("Arch") && is_valid_flatpak_ref_segment(value) {
            arch_field = Some(value.to_owned());
        } else if key.eq_ignore_ascii_case("Branch") && is_valid_flatpak_ref_segment(value) {
            branch_field = Some(value.to_owned());
        }
    }
    arch_field.zip(branch_field)
}

pub fn parse_flatpak_version(output: &str) -> Option<String> {
    let mut version = None;
    let mut active_commit = None;
    let mut commit = None;
    for line in output.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if key.eq_ignore_ascii_case("Version") {
            version = Some(value.to_owned());
        } else if key.eq_ignore_ascii_case("Active commit") {
            active_commit = Some(value.to_owned());
        } else if key.eq_ignore_ascii_case("Commit") {
            commit = Some(value.to_owned());
        }
    }
    version.or(active_commit).or(commit)
}

fn parse_file_list(output: &str) -> Vec<PathBuf> {
    output
        .lines()
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_kind_display_and_as_str() {
        assert_eq!(BackendKind::Pacman.as_str(), "pacman");
        assert_eq!(BackendKind::Dpkg.as_str(), "dpkg");
        assert_eq!(BackendKind::Rpm.as_str(), "rpm");
        assert_eq!(BackendKind::Flatpak.as_str(), "flatpak");
        assert_eq!(BackendKind::Pacman.to_string(), "pacman");
        assert_eq!(BackendKind::Flatpak.to_string(), "flatpak");
    }

    #[test]
    fn parses_pacman_outputs() {
        assert_eq!(
            parse_pacman_owner("obsidian\n").as_deref(),
            Some("obsidian")
        );
        assert_eq!(parse_pacman_owner("  \n"), None);
        assert_eq!(
            parse_pacman_version("obsidian 1.7.4-1\n").as_deref(),
            Some("1.7.4-1")
        );
        assert_eq!(parse_pacman_version("malformed\n"), None);

        let batch = parse_pacman_versions(
            "bash 5.2.037-1\nobsidian 1.7.4-1\nerror: package 'missing' was not found\n",
        );
        assert_eq!(batch.len(), 2);
        assert_eq!(batch.get("bash").map(String::as_str), Some("5.2.037-1"));
        assert_eq!(batch.get("obsidian").map(String::as_str), Some("1.7.4-1"));
    }

    #[test]
    fn detect_backends_requires_native_db_paths() {
        // Binaries installed without native DBs are ignored (except flatpak).
        assert_eq!(
            detect_backends_in(|_| true, |_| false),
            vec![BackendKind::Flatpak]
        );
        // Arch system with alien dpkg/rpm tools on PATH still detects only Pacman + Flatpak.
        assert_eq!(
            detect_backends_in(
                |bin| matches!(bin, "pacman" | "dpkg-query" | "rpm" | "flatpak"),
                |p| p == Path::new("/var/lib/pacman/local")
            ),
            vec![BackendKind::Pacman, BackendKind::Flatpak]
        );
        // Debian system detects Dpkg when /var/lib/dpkg/status exists.
        assert_eq!(
            detect_backends_in(
                |bin| matches!(bin, "pacman" | "dpkg-query"),
                |p| p == Path::new("/var/lib/dpkg/status")
            ),
            vec![BackendKind::Dpkg]
        );
        // Fedora/RHEL with /usr/lib/sysimage/rpm or /var/lib/rpm detects Rpm.
        assert_eq!(
            detect_backends_in(
                |bin| bin == "rpm",
                |p| p == Path::new("/usr/lib/sysimage/rpm")
            ),
            vec![BackendKind::Rpm]
        );
        assert_eq!(
            detect_backends_in(|bin| bin == "rpm", |p| p == Path::new("/var/lib/rpm")),
            vec![BackendKind::Rpm]
        );
    }

    fn write_stub_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        let content = format!("#!/bin/sh\n{body}\n");
        let status = Command::new("/bin/sh")
            .args([
                "-c",
                "printf '%s' \"$1\" > \"$2\" && chmod 755 \"$2\"",
                "sh",
                &content,
            ])
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        path
    }

    #[test]
    fn parses_dpkg_outputs() {
        assert_eq!(
            parse_dpkg_owner("coreutils: /usr/bin/ls\n", Path::new("/usr/bin/ls")).as_deref(),
            Some("coreutils")
        );
        // Usr-merge alias matching: /usr/bin/ls matches /bin/ls and /usr/lib/... matches /lib/...
        assert_eq!(
            parse_dpkg_owner("coreutils: /bin/ls\n", Path::new("/usr/bin/ls")).as_deref(),
            Some("coreutils")
        );
        // Multi-arch qualifiers (:amd64, :i386) are preserved instead of stripped.
        assert_eq!(
            parse_dpkg_owner(
                "libc6:amd64: /lib/x86_64-linux-gnu/libc.so.6\n",
                Path::new("/usr/lib/x86_64-linux-gnu/libc.so.6")
            )
            .as_deref(),
            Some("libc6:amd64")
        );
        assert_eq!(
            parse_dpkg_owner(
                "libc6:i386: /lib/i386-linux-gnu/libc.so.6\n",
                Path::new("/usr/lib/i386-linux-gnu/libc.so.6")
            )
            .as_deref(),
            Some("libc6:i386")
        );
        assert_eq!(
            parse_dpkg_owner(
                "libc6:amd64, libc6:i386: /usr/share/doc/libc6/copyright\n",
                Path::new("/usr/share/doc/libc6/copyright")
            )
            .as_deref(),
            Some("libc6:amd64")
        );
        // Rejects non-matching RHS paths returned by substring/glob searches.
        assert_eq!(
            parse_dpkg_owner(
                "util-linux: /usr/bin/lsblk\ncoreutils: /usr/bin/ls\n",
                Path::new("/usr/bin/ls")
            )
            .as_deref(),
            Some("coreutils")
        );
        assert_eq!(
            parse_dpkg_owner("util-linux: /usr/bin/lsblk\n", Path::new("/usr/bin/ls")),
            None
        );
        assert_eq!(
            parse_dpkg_owner(
                "diversion by foo from: /usr/bin/bar\nbar:amd64: /usr/bin/bar\n",
                Path::new("/usr/bin/bar")
            )
            .as_deref(),
            Some("bar:amd64")
        );
        assert_eq!(
            parse_dpkg_owner(
                "dpkg-query: no path found matching pattern /tmp/x\n",
                Path::new("/tmp/x")
            ),
            None
        );
        assert_eq!(
            parse_dpkg_owner(":amd64: /usr/bin/bad\n", Path::new("/usr/bin/bad")),
            None
        );
        assert_eq!(
            parse_dpkg_owner("foo:amd64:extra: /usr/bin/bad\n", Path::new("/usr/bin/bad")),
            None
        );

        // Glob rejection & usr-merge aliases.
        assert!(has_dpkg_glob_chars(Path::new("/usr/bin/*")));
        assert!(has_dpkg_glob_chars(Path::new("/usr/bin/foo?")));
        assert!(has_dpkg_glob_chars(Path::new("/usr/bin/[a-z]")));
        assert!(!has_dpkg_glob_chars(Path::new("/usr/bin/ls")));
        assert_eq!(DpkgBackend.owning_package(Path::new("/usr/bin/*")), None);
        assert!(is_valid_dpkg_name("coreutils"));
        assert!(is_valid_dpkg_name("libc6:amd64"));
        assert!(is_valid_dpkg_name("libc6:i386"));
        assert!(is_valid_dpkg_name("libstdc++6:amd64"));
        assert!(!is_valid_dpkg_name(""));
        assert!(!is_valid_dpkg_name("-bad"));
        assert!(!is_valid_dpkg_name("libc6:"));
        assert!(!is_valid_dpkg_name(":amd64"));
        assert!(!is_valid_dpkg_name("libc6:amd64:extra"));
        assert!(!is_valid_dpkg_name("libc6*"));
        assert_eq!(
            usr_merge_alias(Path::new("/usr/bin/ls")),
            Some(PathBuf::from("/bin/ls"))
        );
        assert_eq!(
            usr_merge_alias(Path::new("/sbin/init")),
            Some(PathBuf::from("/usr/sbin/init"))
        );
        assert_eq!(
            usr_merge_alias(Path::new("/lib64/ld-linux.so.2")),
            Some(PathBuf::from("/usr/lib64/ld-linux.so.2"))
        );
        assert_eq!(usr_merge_alias(Path::new("/library/foo")), None);

        // Status filtering & multi-arch matching in parse_dpkg_version / parse_dpkg_versions.
        assert_eq!(
            parse_dpkg_version("installed\tlibc6\tamd64\t2.39-0ubuntu8.3\n", "libc6:amd64")
                .as_deref(),
            Some("2.39-0ubuntu8.3")
        );
        assert_eq!(
            parse_dpkg_version(
                "installed\tlibc6\tamd64\t2.39-0ubuntu8.3\ninstalled\tlibc6\ti386\t2.39-0ubuntu8.2\n",
                "libc6:i386"
            )
            .as_deref(),
            Some("2.39-0ubuntu8.2")
        );
        // Qualified query never matches a different architecture.
        assert_eq!(
            parse_dpkg_version("installed\tlibc6\tamd64\t2.39-0ubuntu8.3\n", "libc6:i386"),
            None
        );
        // Unqualified queries still work for both single-arch and multi-arch packages.
        assert_eq!(
            parse_dpkg_version("installed\tbash\tamd64\t5.2.21-2ubuntu4\n", "bash").as_deref(),
            Some("5.2.21-2ubuntu4")
        );
        assert_eq!(
            parse_dpkg_version("config-files\tremoved-pkg\tamd64\t1.0-1\n", "removed-pkg"),
            None
        );
        assert_eq!(
            parse_dpkg_version(
                "config-files\tlibc6\ti386\t2.38-1\ninstalled\tlibc6\tamd64\t2.39-0ubuntu8.3\ninstalled\tlibc6\ti386\t2.39-0ubuntu8.2\n",
                "libc6"
            )
            .as_deref(),
            Some("2.39-0ubuntu8.3")
        );
        assert_eq!(parse_dpkg_version("  \n", "libc6"), None);

        let batch = parse_dpkg_versions(
            "installed\tbash\tamd64\t5.2.21-2ubuntu4\n\
             config-files\toldpkg\tamd64\t1.0-1\n\
             installed\tlibc6\tamd64\t2.39-0ubuntu8.3\n\
             installed\tlibc6\ti386\t2.39-0ubuntu8.2\n\
             config-files\tlibfoo\ti386\t1.0-1\n\
             installed\tlibfoo\tamd64\t1.1-1\n\
             not-installed\tuninstalled\tamd64\t\n",
            &[
                "bash",
                "bash:amd64",
                "oldpkg",
                "libc6",
                "libc6:amd64",
                "libc6:i386",
                "libfoo:i386",
                "libfoo:amd64",
                "uninstalled",
            ],
        );
        assert_eq!(batch.len(), 6);
        assert_eq!(
            batch.get("bash").map(String::as_str),
            Some("5.2.21-2ubuntu4")
        );
        assert_eq!(
            batch.get("bash:amd64").map(String::as_str),
            Some("5.2.21-2ubuntu4")
        );
        assert_eq!(
            batch.get("libc6").map(String::as_str),
            Some("2.39-0ubuntu8.3")
        );
        assert_eq!(
            batch.get("libc6:amd64").map(String::as_str),
            Some("2.39-0ubuntu8.3")
        );
        assert_eq!(
            batch.get("libc6:i386").map(String::as_str),
            Some("2.39-0ubuntu8.2")
        );
        assert_eq!(batch.get("libfoo:amd64").map(String::as_str), Some("1.1-1"));
        assert!(!batch.contains_key("libfoo:i386"));
        assert!(!batch.contains_key("oldpkg"));
        assert!(!batch.contains_key("uninstalled"));

        let files = parse_dpkg_file_list("/.\n/usr\n/usr/bin/ls\ndiverted by foo\n");
        assert_eq!(
            files,
            vec![PathBuf::from("/usr"), PathBuf::from("/usr/bin/ls")]
        );
    }

    #[test]
    fn dpkg_backend_preserves_arch_qualifier_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let dpkg_bin = write_stub_script(
            dir.path(),
            "dpkg",
            r#"case "$1" in
    -S)
        case "$3" in
            /usr/lib/i386-linux-gnu/libc.so.6)
                printf 'libc6:i386: /lib/i386-linux-gnu/libc.so.6\n'
                ;;
            /usr/bin/ls)
                printf 'coreutils: /usr/bin/ls\n'
                ;;
            *) exit 1 ;;
        esac
        ;;
    -L)
        case "$3" in
            libc6:i386)
                printf '/.\n/lib/i386-linux-gnu/libc.so.6\n'
                ;;
            coreutils)
                printf '/.\n/usr/bin/ls\n'
                ;;
            *) exit 1 ;;
        esac
        ;;
    *) exit 1 ;;
esac"#,
        );
        let dpkg_query_bin = write_stub_script(
            dir.path(),
            "dpkg-query",
            r#"shift; shift; shift
for p in "$@"; do
    case "$p" in
        libc6:i386) printf 'installed\tlibc6\ti386\t2.39-0ubuntu8.2\n' ;;
        libc6:amd64) printf 'installed\tlibc6\tamd64\t2.39-0ubuntu8.3\n' ;;
        coreutils) printf 'installed\tcoreutils\tamd64\t9.4-2ubuntu2\n' ;;
    esac
done"#,
        );

        let (pkg, ver) = DpkgBackend
            .owning_package_with(
                &dpkg_bin,
                &dpkg_query_bin,
                Path::new("/usr/lib/i386-linux-gnu/libc.so.6"),
            )
            .unwrap();
        assert_eq!(pkg, "libc6:i386");
        assert_eq!(ver, "2.39-0ubuntu8.2");

        let files = DpkgBackend
            .list_package_files_with(&dpkg_bin, &pkg)
            .unwrap();
        assert_eq!(files, vec![PathBuf::from("/lib/i386-linux-gnu/libc.so.6")]);

        // Unqualified packages continue to work end-to-end as well.
        let (unqual_pkg, unqual_ver) = DpkgBackend
            .owning_package_with(&dpkg_bin, &dpkg_query_bin, Path::new("/usr/bin/ls"))
            .unwrap();
        assert_eq!(unqual_pkg, "coreutils");
        assert_eq!(unqual_ver, "9.4-2ubuntu2");
        assert_eq!(
            DpkgBackend
                .list_package_files_with(&dpkg_bin, &unqual_pkg)
                .unwrap(),
            vec![PathBuf::from("/usr/bin/ls")]
        );

        let batch = DpkgBackend
            .package_versions_with(&dpkg_query_bin, &["libc6:i386", "libc6:amd64", "coreutils"]);
        assert_eq!(
            batch.get("libc6:i386").map(String::as_str),
            Some("2.39-0ubuntu8.2")
        );
        assert_eq!(
            batch.get("libc6:amd64").map(String::as_str),
            Some("2.39-0ubuntu8.3")
        );
        assert_eq!(
            batch.get("coreutils").map(String::as_str),
            Some("9.4-2ubuntu2")
        );
    }

    #[test]
    fn parses_rpm_outputs() {
        assert_eq!(
            parse_rpm_owner_and_version("bash\t5.2.26-3.fc40\n"),
            Some(("bash".to_owned(), "5.2.26-3.fc40".to_owned()))
        );
        assert_eq!(
            parse_rpm_owner_and_version("file /tmp/x is not owned by any package\n"),
            None
        );
        assert_eq!(parse_rpm_owner_and_version("bash\t\n"), None);
        assert_eq!(parse_rpm_owner_and_version("\t5.2.26-3.fc40\n"), None);
        assert_eq!(
            parse_rpm_owner_and_version("bash\t5.2.26-3.fc40\textra\n"),
            None
        );
        assert_eq!(
            parse_rpm_version("5.2.26-3.fc40\n").as_deref(),
            Some("5.2.26-3.fc40")
        );
        assert_eq!(
            parse_rpm_version("package missing is not installed\n"),
            None
        );

        let batch = parse_rpm_versions(
            "bash\t5.2.26-3.fc40\npackage missing is not installed\nglibc\t2.39-22.fc40\n",
        );
        assert_eq!(batch.len(), 2);
        assert_eq!(batch.get("bash").map(String::as_str), Some("5.2.26-3.fc40"));
        assert_eq!(batch.get("glibc").map(String::as_str), Some("2.39-22.fc40"));

        assert_eq!(
            parse_rpm_file_list("(contains no files)\n"),
            Vec::<PathBuf>::new()
        );
        assert_eq!(
            parse_rpm_file_list("/usr/bin/bash\n/etc/skel/.bashrc\n"),
            vec![
                PathBuf::from("/usr/bin/bash"),
                PathBuf::from("/etc/skel/.bashrc")
            ]
        );
    }

    #[test]
    fn rpm_owning_package_reads_owner_and_version_in_single_query() {
        let dir = tempfile::tempdir().unwrap();
        let count_file = dir.path().join("calls.log");
        let qf_file = dir.path().join("qf.txt");
        let rpm_bin = write_stub_script(
            dir.path(),
            "rpm",
            &format!(
                r#"printf 'call\n' >> "{count}"
if [ "$1" = "-qf" ] && [ "$2" = "--qf" ] && [ "$4" = "--" ] && [ "$5" = "/usr/bin/bash" ]; then
    printf '%s' "$3" > "{qf}"
    printf 'bash\t5.2.26-3.fc40\n'
    exit 0
fi
exit 1"#,
                count = count_file.display(),
                qf = qf_file.display(),
            ),
        );

        let result = RpmBackend.owning_package_with(&rpm_bin, Path::new("/usr/bin/bash"));
        assert_eq!(
            result,
            Some(("bash".to_owned(), "5.2.26-3.fc40".to_owned()))
        );
        assert_eq!(
            fs::read_to_string(&qf_file).unwrap(),
            "%{NAME}\t%{VERSION}-%{RELEASE}\n"
        );
        // Must have executed exactly one rpm query (no follow-up `rpm -q`).
        let calls: Vec<String> = fs::read_to_string(&count_file)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(calls.len(), 1, "expected 1 rpm call, got: {calls:?}");
    }

    #[test]
    fn parses_flatpak_paths_and_info() {
        let home = Path::new("/home/alice");
        assert_eq!(
            parse_flatpak_app_id_with_home(
                Path::new(
                    "/var/lib/flatpak/app/org.mozilla.firefox/current/active/files/bin/firefox"
                ),
                Some(home)
            )
            .as_deref(),
            Some("org.mozilla.firefox")
        );
        // Preserves installation scope, installation dir, arch, and branch from concrete paths.
        let sys_target = parse_flatpak_target_with_roots(
            Path::new(
                "/var/lib/flatpak/app/org.mozilla.firefox/x86_64/stable/active/files/bin/firefox",
            ),
            Some(home),
            Some(Path::new("/home/alice/.local/share")),
        )
        .unwrap();
        assert_eq!(sys_target.installation, FlatpakInstallation::System);
        assert_eq!(
            sys_target.installation_dir,
            Some(PathBuf::from("/var/lib/flatpak"))
        );
        assert_eq!(sys_target.app_id, "org.mozilla.firefox");
        assert_eq!(sys_target.arch.as_deref(), Some("x86_64"));
        assert_eq!(sys_target.branch.as_deref(), Some("stable"));
        assert_eq!(
            sys_target.to_package_id(),
            "flatpak:system:org.mozilla.firefox:x86_64:stable"
        );

        let user_target = parse_flatpak_target_with_roots(
            Path::new(
                "/home/alice/.local/share/flatpak/app/md.obsidian.Obsidian/x86_64/beta/active/files/app.asar",
            ),
            Some(home),
            Some(Path::new("/home/alice/.local/share")),
        )
        .unwrap();
        assert_eq!(user_target.installation, FlatpakInstallation::User);
        assert_eq!(
            user_target.installation_dir,
            Some(PathBuf::from("/home/alice/.local/share/flatpak"))
        );
        assert_eq!(
            user_target.to_package_id(),
            "flatpak:user:md.obsidian.Obsidian:x86_64:beta"
        );

        // Named system installation config parsing and matching.
        let named = parse_flatpak_installation_configs(
            "[Installation \"extra\"]\nPath=/mnt/flatpak\nDisplayName=Extra\n",
        );
        assert_eq!(
            named,
            vec![("extra".to_owned(), PathBuf::from("/mnt/flatpak"))]
        );
        let named_target = parse_flatpak_target_with_config(
            Path::new("/mnt/flatpak/app/org.example.App/aarch64/stable/active/files/run"),
            Some(home),
            None,
            None,
            None,
            &named,
        )
        .unwrap();
        assert_eq!(
            named_target.installation,
            FlatpakInstallation::Named("extra".to_owned())
        );
        assert_eq!(
            named_target.to_package_id(),
            "flatpak:installation=extra:org.example.App:aarch64:stable"
        );

        // User config/cache under ~/.var/app must NOT be treated as installed package files.
        assert_eq!(
            parse_flatpak_app_id_with_home(
                Path::new("/home/alice/.var/app/com.spotify.Client/config/prefs"),
                Some(home)
            ),
            None
        );
        // Reject parent-dir traversal under Flatpak trees.
        assert_eq!(
            parse_flatpak_target_with_roots(
                Path::new("/var/lib/flatpak/app/org.mozilla.firefox/../../etc/passwd"),
                Some(home),
                None,
            ),
            None
        );
        assert_eq!(
            parse_flatpak_app_id_with_home(
                Path::new(
                    "/home/alice/.local/share/flatpak/app/md.obsidian.Obsidian/current/active/files/app.asar"
                ),
                Some(home)
            )
            .as_deref(),
            Some("md.obsidian.Obsidian")
        );
        assert_eq!(
            parse_flatpak_app_id_with_roots(
                Path::new(
                    "/custom/xdg/data/flatpak/app/com.spotify.Client/current/active/files/bin/spotify"
                ),
                Some(home),
                Some(Path::new("/custom/xdg/data"))
            )
            .as_deref(),
            Some("com.spotify.Client")
        );
        assert_eq!(
            parse_flatpak_app_id_with_home(
                Path::new("/home/bob/.var/app/com.discordapp.Discord/cache/foo"),
                Some(Path::new("/root"))
            ),
            None
        );
        let other_user = parse_flatpak_target_with_roots(
            Path::new(
                "/home/bob/.local/share/flatpak/app/com.discordapp.Discord/x86_64/stable/active/files/app.asar",
            ),
            Some(Path::new("/root")),
            Some(Path::new("/root/.local/share")),
        )
        .unwrap();
        assert_eq!(other_user.installation, FlatpakInstallation::User);
        assert_eq!(
            other_user.installation_dir,
            Some(PathBuf::from("/home/bob/.local/share/flatpak"))
        );
        let other_user_id = other_user.to_package_id();
        assert!(
            other_user_id.starts_with("flatpak:user+dir=")
                && other_user_id.ends_with(":com.discordapp.Discord:x86_64:stable"),
            "unexpected other-user package id: {other_user_id}"
        );
        assert!(crate::patch::validate_id(&format!("{other_user_id}/fix")).is_ok());
        let reparsed_other = FlatpakTarget::parse_pkg_spec(&other_user_id).unwrap();
        assert_eq!(reparsed_other.installation, FlatpakInstallation::User);
        assert_eq!(
            reparsed_other.installation_dir,
            Some(PathBuf::from("/home/bob/.local/share/flatpak"))
        );
        assert_eq!(reparsed_other.to_package_id(), other_user_id);

        // Paths outside deployed `files/` or `export/` subtrees are rejected.
        for non_deployed in [
            "/var/lib/flatpak/app/org.mozilla.firefox/unowned.txt",
            "/var/lib/flatpak/app/org.mozilla.firefox/x86_64/stable/unowned.txt",
            "/var/lib/flatpak/app/org.mozilla.firefox/x86_64/stable/not-a-commit/files/bin/firefox",
            "/var/lib/flatpak/app/org.mozilla.firefox/x86_64/stable/active/deploy",
            "/var/lib/flatpak/app/org.mozilla.firefox/current/unowned.txt",
            "/usr/bin/firefox",
        ] {
            assert_eq!(
                parse_flatpak_target_with_roots(Path::new(non_deployed), Some(home), None),
                None,
                "should reject non-deployment path: {non_deployed}"
            );
        }

        let info_with_version = "\
Firefox - Fast, Private & Safe Web Browser

          ID: org.mozilla.firefox
         Ref: app/org.mozilla.firefox/x86_64/stable
     Version: 131.0.3
      Commit: abcdef1234567890
";
        assert_eq!(
            parse_flatpak_version(info_with_version).as_deref(),
            Some("131.0.3")
        );
        assert_eq!(
            parse_flatpak_ref_from_info(info_with_version, "org.mozilla.firefox"),
            Some(("x86_64".to_owned(), "stable".to_owned()))
        );

        let info_commit_only = "\
          ID: org.example.Nightly
      Commit: 0123456789abcdef0123456789abcdef
";
        assert_eq!(
            parse_flatpak_version(info_commit_only).as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );

        // Recognizes Active commit and never falls back to Latest commit.
        let info_active_and_latest = "\
          ID: org.example.Pinned
         Ref: app/org.example.Pinned/x86_64/stable
Active commit: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
Latest commit: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
";
        assert_eq!(
            parse_flatpak_version(info_active_and_latest).as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(parse_flatpak_metadata_version(info_active_and_latest), None);

        let info_latest_only = "\
          ID: org.example.LatestOnly
Latest commit: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
";
        assert_eq!(parse_flatpak_version(info_latest_only), None);
        assert_eq!(parse_flatpak_version("ID: org.example.Empty\n"), None);
    }

    #[test]
    fn flatpak_pkg_spec_round_trips_and_builds_selector_args() {
        for spec in [
            "flatpak:system:org.mozilla.firefox:x86_64:stable",
            "flatpak:user:com.discordapp.Discord:x86_64:beta",
            "flatpak:installation=extra:org.example.App:aarch64:24.08",
            "flatpak:system:org.mozilla.firefox",
            "org.mozilla.firefox",
        ] {
            let parsed = FlatpakTarget::parse_pkg_spec(spec).unwrap();
            assert_eq!(parsed.to_package_id(), spec);
        }

        let sys = FlatpakTarget::parse_pkg_spec("flatpak:system:org.mozilla.firefox:x86_64:beta")
            .unwrap();
        assert_eq!(
            sys.info_args(&[]),
            vec![
                "info",
                "--system",
                "--arch=x86_64",
                "--",
                "app/org.mozilla.firefox",
                "beta"
            ]
        );
        assert_eq!(
            sys.info_args(&["--show-location"]),
            vec![
                "info",
                "--system",
                "--arch=x86_64",
                "--show-location",
                "--",
                "app/org.mozilla.firefox",
                "beta"
            ]
        );

        let named = FlatpakTarget::parse_pkg_spec(
            "flatpak:installation=extra:org.example.App:aarch64:stable",
        )
        .unwrap();
        assert_eq!(
            named.info_args(&["--show-commit"]),
            vec![
                "info",
                "--installation=extra",
                "--arch=aarch64",
                "--show-commit",
                "--",
                "app/org.example.App",
                "stable"
            ]
        );

        // Explicit `app/` refs preserve the `app` kind in `info_args`.
        let bare_ref =
            FlatpakTarget::parse_pkg_spec("app/org.mozilla.firefox/x86_64/stable").unwrap();
        assert_eq!(bare_ref.installation, FlatpakInstallation::Any);
        assert_eq!(bare_ref.app_id, "org.mozilla.firefox");
        assert_eq!(bare_ref.arch.as_deref(), Some("x86_64"));
        assert_eq!(bare_ref.branch.as_deref(), Some("stable"));
        assert_eq!(
            bare_ref.info_args(&[]),
            vec![
                "info",
                "--arch=x86_64",
                "--",
                "app/org.mozilla.firefox",
                "stable"
            ]
        );

        // Invalid specs and Debian arch-qualified names are rejected.
        for bad in [
            "libc6:amd64",
            "flatpak:bogus:org.mozilla.firefox",
            "flatpak:system:org.mozilla.firefox:x86_64",
            "flatpak:system:--flag.bad",
            "flatpak:installation=-bad:org.mozilla.firefox",
            "flatpak:user:org.mozilla.firefox:-arch:stable",
            "flatpak:user+dir=!!!:org.mozilla.firefox:x86_64:stable",
            "runtime/org.freedesktop.Platform/x86_64/24.08",
        ] {
            assert_eq!(
                FlatpakTarget::parse_pkg_spec(bad),
                None,
                "should reject {bad}"
            );
        }
    }

    #[test]
    fn flatpak_backend_preserves_installation_sets_lc_all_and_uses_show_commit() {
        let dir = tempfile::tempdir().unwrap();
        let active_sys_commit = "a".repeat(64);
        let old_sys_commit = "b".repeat(64);
        let active_bob_commit = "1".repeat(64);

        let sys_root = dir.path().join("sys-flatpak");
        let sys_app = sys_root.join("app/org.example.Dual");
        let sys_branch = sys_app.join("x86_64/stable");
        let sys_deploy = sys_branch.join(&active_sys_commit);
        let sys_old_deploy = sys_branch.join(&old_sys_commit);
        fs::create_dir_all(sys_deploy.join("files/bin")).unwrap();
        fs::create_dir_all(sys_old_deploy.join("files/bin")).unwrap();
        let sys_bin = sys_deploy.join("files/bin/sys-app");
        let sys_old_bin = sys_old_deploy.join("files/bin/sys-app");
        fs::write(&sys_bin, b"sys").unwrap();
        fs::write(&sys_old_bin, b"old-sys").unwrap();
        fs::write(sys_deploy.join("deploy"), b"meta").unwrap();
        fs::write(sys_app.join("unowned.txt"), b"nope").unwrap();
        std::os::unix::fs::symlink(&active_sys_commit, sys_branch.join("active")).unwrap();
        std::os::unix::fs::symlink("x86_64/stable", sys_app.join("current")).unwrap();

        let bob_flatpak = dir.path().join("home/bob/.local/share/flatpak");
        let bob_branch = bob_flatpak.join("app/org.example.Dual/x86_64/beta");
        let bob_deploy = bob_branch.join(&active_bob_commit);
        fs::create_dir_all(bob_deploy.join("files/bin")).unwrap();
        fs::write(bob_deploy.join("files/bin/user-app"), b"bob-usr").unwrap();
        std::os::unix::fs::symlink(&active_bob_commit, bob_branch.join("active")).unwrap();

        let caller_deploy = dir.path().join("caller-user-deploy");
        fs::create_dir_all(caller_deploy.join("files/bin")).unwrap();
        fs::write(caller_deploy.join("files/bin/caller-app"), b"caller-usr").unwrap();

        let flatpak_bin = write_stub_script(
            dir.path(),
            "flatpak",
            &format!(
                r#"if [ "$LC_ALL" != "C" ]; then
    echo "expected LC_ALL=C, got $LC_ALL" >&2
    exit 99
fi
args="$*"
case "$args" in
    "info --system --arch=x86_64 -- app/org.example.Dual stable")
        if [ "$FLATPAK_SYSTEM_DIR" != "{sys_root}" ]; then
            exit 97
        fi
        printf '          ID: org.example.Dual\n         Ref: app/org.example.Dual/x86_64/stable\n     Version: 1.0-sys\n'
        ;;
    "info --system --arch=x86_64 --show-location -- app/org.example.Dual stable")
        if [ "$FLATPAK_SYSTEM_DIR" != "{sys_root}" ]; then
            exit 97
        fi
        printf '%s\n' "{sys_deploy}"
        ;;
    "info --user --arch=x86_64 -- app/org.example.Dual beta")
        if [ "$FLATPAK_USER_DIR" = "{bob_flatpak}" ]; then
            printf '          ID: org.example.Dual\n         Ref: app/org.example.Dual/x86_64/beta\nLatest commit: ffffffffffffffffffffffffffffffffffffffff\n'
        elif [ -z "$FLATPAK_USER_DIR" ]; then
            printf '          ID: org.example.Dual\n         Ref: app/org.example.Dual/x86_64/beta\n     Version: 9.9-caller-default\n'
        else
            exit 98
        fi
        ;;
    "info --user --arch=x86_64 --show-commit -- app/org.example.Dual beta")
        if [ "$FLATPAK_USER_DIR" = "{bob_flatpak}" ]; then
            printf '1111111111111111111111111111111111111111\n'
        elif [ -z "$FLATPAK_USER_DIR" ]; then
            printf '9999999999999999999999999999999999999999\n'
        else
            exit 98
        fi
        ;;
    "info --user --arch=x86_64 --show-location -- app/org.example.Dual beta")
        if [ "$FLATPAK_USER_DIR" = "{bob_flatpak}" ]; then
            printf '%s\n' "{bob_deploy}"
        elif [ -z "$FLATPAK_USER_DIR" ]; then
            printf '%s\n' "{caller_deploy}"
        else
            exit 98
        fi
        ;;
    *)
        exit 1
        ;;
esac"#,
                sys_root = sys_root.display(),
                sys_deploy = sys_deploy.display(),
                bob_flatpak = bob_flatpak.display(),
                bob_deploy = bob_deploy.display(),
                caller_deploy = caller_deploy.display(),
            ),
        );

        // System deployment owning_package -> package_version -> list_package_files.
        let sys_active_path = sys_branch.join("active/files/bin/sys-app");
        let mut sys_target = parse_flatpak_target_with_config(
            &sys_active_path,
            Some(Path::new("/home/alice")),
            None,
            None,
            Some(&sys_root),
            &[],
        )
        .unwrap();
        let (sys_pkg, sys_ver) = FlatpakBackend
            .resolve_target_owning_with(&flatpak_bin, &sys_active_path, &mut sys_target)
            .unwrap();
        assert!(
            sys_pkg.starts_with("flatpak:system+dir=")
                && sys_pkg.ends_with(":org.example.Dual:x86_64:stable"),
            "unexpected custom system pkg id: {sys_pkg}"
        );
        assert!(crate::patch::validate_id(&format!("{sys_pkg}/fix")).is_ok());
        assert_eq!(sys_ver, "1.0-sys");
        assert_eq!(
            FlatpakBackend
                .package_version_with(&flatpak_bin, &sys_pkg)
                .as_deref(),
            Some("1.0-sys")
        );
        assert_eq!(
            FlatpakBackend
                .list_package_files_with(&flatpak_bin, &sys_pkg)
                .unwrap(),
            vec![sys_deploy.join("files/bin/sys-app")]
        );

        // Canonical path inside the active commit deployment is also owned, while
        // inactive commits, internal `deploy` metadata, and unowned files are rejected!
        let mut canon_sys_target =
            parse_flatpak_target_with_config(&sys_bin, None, None, None, Some(&sys_root), &[])
                .unwrap();
        assert!(
            FlatpakBackend
                .resolve_target_owning_with(&flatpak_bin, &sys_bin, &mut canon_sys_target)
                .is_some()
        );
        let mut old_commit_target =
            parse_flatpak_target_with_config(&sys_old_bin, None, None, None, Some(&sys_root), &[])
                .unwrap();
        assert_eq!(
            FlatpakBackend.resolve_target_owning_with(
                &flatpak_bin,
                &sys_old_bin,
                &mut old_commit_target
            ),
            None,
            "file in an inactive commit deployment must not be treated as owned"
        );
        let ghost = sys_branch.join("active/files/bin/does-not-exist");
        let mut ghost_target =
            parse_flatpak_target_with_config(&ghost, None, None, None, Some(&sys_root), &[])
                .unwrap();
        assert_eq!(
            FlatpakBackend.resolve_target_owning_with(&flatpak_bin, &ghost, &mut ghost_target),
            None
        );
        let escape_target = dir.path().join("outside-secret");
        fs::write(&escape_target, b"secret").unwrap();
        let escape_link = sys_deploy.join("files/bin/escape");
        std::os::unix::fs::symlink(&escape_target, &escape_link).unwrap();
        let mut escape_fp =
            parse_flatpak_target_with_config(&escape_link, None, None, None, Some(&sys_root), &[])
                .unwrap();
        assert_eq!(
            FlatpakBackend.resolve_target_owning_with(&flatpak_bin, &escape_link, &mut escape_fp),
            None,
            "symlink escaping deployment root must not be treated as owned"
        );
        fs::remove_file(&escape_link).unwrap();

        // Bob's user deployment preserves Bob's root in package ID so follow-up calls
        // hit Bob's tree (`1111...` / `user-app`), NOT the caller's default user tree
        // (`9.9-caller-default` / `caller-app`)!
        let bob_file = bob_branch.join("active/files/bin/user-app");
        let mut user_target = parse_flatpak_target_with_roots(
            &bob_file,
            Some(Path::new("/root")),
            Some(Path::new("/root/.local/share")),
        )
        .unwrap();
        let (user_pkg, user_ver) = FlatpakBackend
            .resolve_target_owning_with(&flatpak_bin, &bob_file, &mut user_target)
            .unwrap();
        assert!(
            user_pkg.starts_with("flatpak:user+dir=")
                && user_pkg.ends_with(":org.example.Dual:x86_64:beta"),
            "unexpected Bob pkg id: {user_pkg}"
        );
        assert!(crate::patch::validate_id(&format!("{user_pkg}/fix")).is_ok());
        assert_eq!(user_ver, "1111111111111111111111111111111111111111");
        assert_eq!(
            FlatpakBackend
                .package_version_with(&flatpak_bin, &user_pkg)
                .as_deref(),
            Some("1111111111111111111111111111111111111111")
        );
        assert_eq!(
            FlatpakBackend
                .list_package_files_with(&flatpak_bin, &user_pkg)
                .unwrap(),
            vec![bob_deploy.join("files/bin/user-app")]
        );
        // Contrast: caller's default user tree returns caller's distinct version & files.
        assert_eq!(
            FlatpakBackend
                .package_version_with(&flatpak_bin, "flatpak:user:org.example.Dual:x86_64:beta")
                .as_deref(),
            Some("9.9-caller-default")
        );
        assert_eq!(
            FlatpakBackend
                .list_package_files_with(&flatpak_bin, "flatpak:user:org.example.Dual:x86_64:beta")
                .unwrap(),
            vec![caller_deploy.join("files/bin/caller-app")]
        );

        // Wrong installation for beta (system instead of user) fails cleanly instead of falling back.
        assert_eq!(
            FlatpakBackend
                .package_version_with(&flatpak_bin, "flatpak:system:org.example.Dual:x86_64:beta"),
            None
        );

        // Resolving a `current -> x86_64/stable` symlink on disk preserves the concrete arch/branch.
        let current_file = sys_app.join("current/active/files/bin/sys-app");
        let mut current_target =
            parse_flatpak_target_with_config(&current_file, None, None, None, Some(&sys_root), &[])
                .unwrap();
        assert_eq!(current_target.arch, None);
        assert_eq!(current_target.branch, None);
        let (resolved_pkg, resolved_ver) = FlatpakBackend
            .resolve_target_owning_with(&flatpak_bin, &current_file, &mut current_target)
            .unwrap();
        assert_eq!(resolved_pkg, sys_pkg);
        assert_eq!(resolved_ver, "1.0-sys");
    }

    #[test]
    fn flatpak_system_query_binds_default_root_and_discovers_config_dir_and_pins_app_and_ref() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Named installation discovery respects FLATPAK_CONFIG_DIR and defaults to /etc/flatpak.
        assert_eq!(
            flatpak_installations_d_dir(None),
            PathBuf::from("/etc/flatpak/installations.d")
        );
        let custom_cfg = dir.path().join("flatpak-config");
        let inst_d = custom_cfg.join("installations.d");
        fs::create_dir_all(&inst_d).unwrap();
        assert_eq!(flatpak_installations_d_dir(Some(&custom_cfg)), inst_d);
        fs::write(
            inst_d.join("10-extra.conf"),
            "[Installation \"extra\"]\nPath=/srv/flatpak\n",
        )
        .unwrap();
        assert_eq!(
            load_named_flatpak_installations_from(&inst_d),
            vec![("extra".to_owned(), PathBuf::from("/srv/flatpak"))]
        );
        // Exercise the live FLATPAK_CONFIG_DIR env var path in load_named_flatpak_installations.
        let prev_cfg = std::env::var_os("FLATPAK_CONFIG_DIR");
        unsafe {
            std::env::set_var("FLATPAK_CONFIG_DIR", &custom_cfg);
        }
        struct CfgEnvGuard(Option<OsString>);
        impl Drop for CfgEnvGuard {
            fn drop(&mut self) {
                unsafe {
                    if let Some(v) = self.0.take() {
                        std::env::set_var("FLATPAK_CONFIG_DIR", v);
                    } else {
                        std::env::remove_var("FLATPAK_CONFIG_DIR");
                    }
                }
            }
        }
        let _cfg_guard = CfgEnvGuard(prev_cfg);
        assert_eq!(
            load_named_flatpak_installations(),
            vec![("extra".to_owned(), PathBuf::from("/srv/flatpak"))]
        );
        drop(_cfg_guard);

        // 2. System ownership query binds FLATPAK_SYSTEM_DIR even for `/var/lib/flatpak`
        // so an inherited FLATPAK_SYSTEM_DIR=/alt/flatpak cannot resolve a different tree.
        let var_lib_target = parse_flatpak_target_with_config(
            Path::new("/var/lib/flatpak/app/org.example.App/x86_64/stable/active/files/bin/app"),
            None,
            None,
            None,
            Some(Path::new("/alt/flatpak")),
            &[],
        )
        .unwrap();
        assert_eq!(
            var_lib_target.installation_dir,
            Some(PathBuf::from("/var/lib/flatpak"))
        );
        assert!(var_lib_target.explicit_dir);
        let env_check_bin = write_stub_script(
            dir.path(),
            "flatpak-env",
            r#"printf '%s\n' "$FLATPAK_SYSTEM_DIR""#,
        );
        let mut cmd = FlatpakBackend::info_command(&env_check_bin, &var_lib_target, &[]);
        assert!(
            cmd.get_envs().any(|(k, v)| {
                k == "FLATPAK_SYSTEM_DIR" && v == Some(std::ffi::OsStr::new("/var/lib/flatpak"))
            }),
            "info_command must explicitly bind FLATPAK_SYSTEM_DIR=/var/lib/flatpak"
        );
        let out = cmd.output().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "/var/lib/flatpak"
        );
        let var_lib_pkg = var_lib_target.to_package_id();
        assert!(var_lib_pkg.starts_with("flatpak:system+dir="));
        assert_eq!(
            FlatpakTarget::parse_pkg_spec(&var_lib_pkg)
                .unwrap()
                .installation_dir,
            Some(PathBuf::from("/var/lib/flatpak"))
        );

        // 3. Explicit `app/` refs reject runtime refs AND commit fallback stays tied
        // to the exact ref returned by the first `flatpak info` call (stable, not beta).
        let multi_root = dir.path().join("multi-flatpak");
        let multi_commit = "a".repeat(64);
        let multi_deploy = multi_root.join(format!(
            "app/org.example.Multi/x86_64/stable/{multi_commit}"
        ));
        fs::create_dir_all(multi_deploy.join("files/bin")).unwrap();
        let multi_file = multi_deploy.join("files/bin/multi");
        fs::write(&multi_file, b"multi").unwrap();
        std::os::unix::fs::symlink(
            &multi_commit,
            multi_root.join("app/org.example.Multi/x86_64/stable/active"),
        )
        .unwrap();
        let ref_pin_bin = write_stub_script(
            dir.path(),
            "flatpak-ref-pin",
            &format!(
                r#"args="$*"
case "$args" in
    "info --system -- app/org.example.Multi")
        printf '          ID: org.example.Multi\n         Ref: app/org.example.Multi/x86_64/stable\n'
        ;;
    "info --system --arch=x86_64 --show-commit -- app/org.example.Multi stable")
        printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'
        ;;
    "info --system --show-commit -- app/org.example.Multi")
        printf 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n'
        ;;
    "info --system --arch=x86_64 --show-location -- app/org.example.Multi stable")
        printf '%s\n' "{multi_deploy}"
        ;;
    "info -- org.example.Multi")
        printf '          ID: org.example.Multi\n         Ref: app/org.example.Multi/x86_64/stable\n'
        ;;
    "info --arch=x86_64 --show-commit -- org.example.Multi stable")
        printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'
        ;;
    "info --show-commit -- org.example.Multi")
        printf 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n'
        ;;
    "info --arch=x86_64 -- org.freedesktop.Platform 24.08")
        printf '          ID: org.freedesktop.Platform\n         Ref: runtime/org.freedesktop.Platform/x86_64/24.08\n     Version: 24.08\n'
        ;;
    "info --arch=x86_64 -- app/org.freedesktop.Platform 24.08")
        exit 1
        ;;
    *)
        exit 1
        ;;
esac"#,
                multi_deploy = multi_deploy.display(),
            ),
        );
        // Bare ID without `app/` gets stable's commit (qualified from parsed_ref), NOT beta's.
        assert_eq!(
            FlatpakBackend
                .package_version_with(&ref_pin_bin, "org.example.Multi")
                .as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        // Ownership lookup on an unqualified target pairs `stable` ID with `stable`'s commit.
        let mut unqual_owner = FlatpakTarget {
            installation: FlatpakInstallation::System,
            installation_dir: Some(multi_root.clone()),
            app_id: "org.example.Multi".to_owned(),
            arch: None,
            branch: None,
            explicit_dir: true,
            app_only: true,
        };
        let (owner_pkg, owner_ver) = FlatpakBackend
            .resolve_target_owning_with(&ref_pin_bin, &multi_file, &mut unqual_owner)
            .unwrap();
        assert!(
            owner_pkg.ends_with(":org.example.Multi:x86_64:stable"),
            "{owner_pkg}"
        );
        assert_eq!(owner_ver, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        // App-qualified ref for a runtime is rejected, while runtime-only lookup fails on `app/`.
        assert_eq!(
            FlatpakBackend
                .package_version_with(&ref_pin_bin, "app/org.freedesktop.Platform/x86_64/24.08"),
            None
        );
        assert_eq!(
            FlatpakBackend.package_version_with(
                &ref_pin_bin,
                "flatpak:any:org.freedesktop.Platform:x86_64:24.08"
            ),
            None
        );

        // 4. Rejects an installation_dir whose encoded package ID would exceed 255 bytes.
        let huge_dir = PathBuf::from(format!("/{}", "a/".repeat(120)));
        let mut huge_target = FlatpakTarget {
            installation: FlatpakInstallation::System,
            installation_dir: Some(huge_dir),
            app_id: "org.example.Multi".to_owned(),
            arch: None,
            branch: None,
            explicit_dir: true,
            app_only: true,
        };
        assert_eq!(
            FlatpakBackend.resolve_target_owning_with(&ref_pin_bin, &multi_file, &mut huge_target),
            None
        );
    }

    #[test]
    fn validates_flatpak_ids() {
        assert!(looks_like_flatpak_id("org.mozilla.firefox"));
        assert!(looks_like_flatpak_id("com.spotify.Client"));
        assert!(!looks_like_flatpak_id("firefox"));
        assert!(!looks_like_flatpak_id("--flag.foo"));
        assert!(!looks_like_flatpak_id("org..firefox"));
        assert!(!looks_like_flatpak_id("../etc/passwd"));
    }
}
