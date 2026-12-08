use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;

use super::capture::create_patch_dir_exclusive;
use super::fs_util::creation_order;
use super::*;
use crate::launch;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CaptureState {
    #[serde(default)]
    desktop_source: Option<String>,
    #[serde(default)]
    desktop_template: Option<String>,
}

#[derive(Default)]
struct RenderOptions<'a> {
    status_override: Option<(&'a str, db::PatchStatus)>,
    meta_override: Option<(&'a str, &'a Meta)>,
    extra_active: Option<(&'a str, &'a Meta)>,
    force_capture: Option<bool>,
    fallback_capture_state: Option<&'a CaptureState>,
}

enum DesktopAction {
    Write { path: PathBuf, content: String },
    Remove { path: PathBuf },
    Noop,
}

pub(crate) fn normalize_desktop_id(id: &str) -> Result<String> {
    let trimmed = id.trim();
    ensure!(!trimmed.is_empty(), "desktop id must not be empty");
    let desktop_id = if trimmed.ends_with(".desktop") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}.desktop")
    };
    validate_desktop_id(&desktop_id)?;
    Ok(desktop_id)
}

pub(crate) fn validate_desktop_id(desktop_id: &str) -> Result<()> {
    ensure!(
        desktop_id.ends_with(".desktop")
            && desktop_id != ".desktop"
            && !desktop_id.trim().is_empty()
            && !desktop_id.contains('/')
            && !desktop_id.contains('\\')
            && !desktop_id.contains("..")
            && !desktop_id.contains('\0')
            && Path::new(desktop_id).components().count() == 1,
        "invalid desktop id: {desktop_id:?}"
    );
    Ok(())
}

fn is_dbus_activatable_true(line: &str) -> bool {
    line.split_once('=')
        .is_some_and(|(k, v)| k.trim() == "DBusActivatable" && v.trim() == "true")
}

fn is_capture_marker_line(line: &str) -> bool {
    line.split_once('=')
        .is_some_and(|(k, v)| k.trim() == "X-Mend-Capture" && v.trim() == "true")
}

fn has_dbus_activatable_true(text: &str) -> bool {
    let mut section = None;
    for line in text.lines() {
        if let Some(next) = launch::parse_desktop_section(line) {
            if section == Some(launch::DesktopSection::DesktopEntry) {
                return false;
            }
            section = Some(next);
            continue;
        }
        if section == Some(launch::DesktopSection::DesktopEntry) && is_dbus_activatable_true(line) {
            return true;
        }
    }
    false
}

fn atomic_symlink(path: &Path, target: &Path) -> Result<()> {
    let parent = path.parent().context("target has no parent")?;
    fs::create_dir_all(parent)?;
    for attempt in 0..100 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temp_path = parent.join(format!(
            ".mend-link-{}-{nanos}-{attempt}",
            std::process::id()
        ));
        match std::os::unix::fs::symlink(target, &temp_path) {
            Ok(()) => {
                if let Err(err) = fs::rename(&temp_path, path) {
                    let _ = fs::remove_file(&temp_path);
                    return Err(err).with_context(|| format!("restore symlink {}", path.display()));
                }
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("create temporary symlink in {}", parent.display()));
            }
        }
    }
    bail!(
        "could not allocate a temporary symlink in {}",
        parent.display()
    )
}

#[derive(Debug, Clone)]
pub(super) enum LauncherSnapshot {
    Missing,
    Regular { bytes: Vec<u8>, mode: u32 },
    Symlink { target: PathBuf },
}

impl LauncherSnapshot {
    pub(super) fn capture(path: &Path) -> Result<Self> {
        match fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_symlink() => {
                let target = fs::read_link(path)
                    .with_context(|| format!("read symlink {}", path.display()))?;
                Ok(Self::Symlink { target })
            }
            Ok(m) if m.is_file() => {
                let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
                let mode = m.permissions().mode() & 0o7777;
                Ok(Self::Regular { bytes, mode })
            }
            Ok(_) => Ok(Self::Missing),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Self::Missing),
            Err(err) => Err(err).with_context(|| format!("inspect {}", path.display())),
        }
    }

    pub(super) fn restore(&self, path: &Path) -> Result<()> {
        match self {
            Self::Regular { bytes, mode } => atomic_write(path, bytes, *mode),
            Self::Symlink { target } => atomic_symlink(path, target),
            Self::Missing => match fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e).with_context(|| format!("remove {}", path.display())),
            },
        }
    }
}

pub(super) struct OverrideEnableRollback {
    override_path: PathBuf,
    prior_launcher: LauncherSnapshot,
    launcher_changed: bool,
    meta_backup: Option<(PathBuf, Vec<u8>, bool)>,
}

impl OverrideEnableRollback {
    pub(super) fn rollback(self, id: &str) -> Result<()> {
        let mut issues = Vec::new();
        if self.launcher_changed
            && let Err(err) = self.prior_launcher.restore(&self.override_path)
        {
            issues.push(format!("restore launcher: {err:#}"));
        }
        if let Some((meta_path, old_bytes, committed)) = self.meta_backup {
            if let Err(err) = fs::write(&meta_path, &old_bytes) {
                issues.push(format!("restore meta.toml: {err}"));
            } else if committed && let Err(err) = store::commit(&format!("revert enable {id}")) {
                issues.push(format!("revert meta commit: {err:#}"));
            }
        }
        if !issues.is_empty() {
            bail!("{}", issues.join("; "));
        }
        Ok(())
    }
}

fn is_file_or_url_field_code(arg: &str) -> bool {
    matches!(arg, "%f" | "%F" | "%u" | "%U")
}

fn is_spec_field_code_char(ch: char) -> bool {
    matches!(
        ch,
        'f' | 'F' | 'u' | 'U' | 'd' | 'D' | 'n' | 'N' | 'i' | 'c' | 'k' | 'v' | 'm'
    )
}

fn contains_field_code(arg: &str) -> bool {
    let mut chars = arg.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            match chars.peek().copied() {
                Some('%') => {
                    chars.next();
                }
                Some(c) if is_spec_field_code_char(c) => return true,
                _ => {}
            }
        }
    }
    false
}

fn quote_exec_arg_preserving_field_codes(arg: &str) -> String {
    let mut escaped = String::with_capacity(arg.len());
    let mut chars = arg.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            match chars.peek().copied() {
                Some('%') => {
                    chars.next();
                    escaped.push_str("%%");
                }
                Some(c) if is_spec_field_code_char(c) => {
                    chars.next();
                    escaped.push('%');
                    escaped.push(c);
                }
                _ => {
                    escaped.push_str("%%");
                }
            }
        } else {
            escaped.push(ch);
        }
    }
    launch::quote_exec_arg_raw(&escaped)
}

pub(super) fn capture_state_path(desktop_id: &str) -> PathBuf {
    paths::data_dir().join("capture").join(desktop_id)
}

fn read_capture_state(desktop_id: &str) -> Result<Option<CaptureState>> {
    let path = capture_state_path(desktop_id);
    match fs::read_to_string(&path) {
        Ok(text) => {
            if text.trim().is_empty() {
                Ok(Some(CaptureState::default()))
            } else {
                let state = toml::from_str::<CaptureState>(&text)
                    .with_context(|| format!("parse capture state {}", path.display()))?;
                Ok(Some(state))
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("read capture state {}", path.display())),
    }
}

fn has_legacy_capture_marker(path: &Path) -> bool {
    fs::read_to_string(path)
        .ok()
        .is_some_and(|text| launch::has_desktop_entry_capture_marker(&text))
}

fn strip_legacy_capture_template(contents: &str) -> String {
    let mut out = Vec::new();
    let mut section: Option<launch::DesktopSection> = None;
    for line in contents.lines() {
        if let Some(next) = launch::parse_desktop_section(line) {
            section = Some(next);
            out.push(line.to_owned());
            continue;
        }
        if section == Some(launch::DesktopSection::DesktopEntry) && is_capture_marker_line(line) {
            continue;
        }
        let is_rewrite_section = matches!(
            section,
            Some(launch::DesktopSection::DesktopEntry | launch::DesktopSection::DesktopAction)
        );
        if is_rewrite_section
            && let Some(exec) = launch::parse_exec_line(line)
            && let Some((_, rest)) = exec.split_once(" launch -- ")
        {
            out.push(format!("Exec={rest}"));
        } else {
            out.push(line.to_owned());
        }
    }
    format!("{}\n", out.join("\n"))
}

fn capture_fresh_desktop_baseline(
    desktop_id: &str,
    override_path: &Path,
) -> Result<Option<(Option<PathBuf>, String)>> {
    if override_path.is_file() && has_legacy_capture_marker(override_path) {
        if let Some((upstream, contents)) = find_upstream_desktop(desktop_id) {
            return Ok(Some((Some(upstream), contents)));
        }
        let contents = fs::read_to_string(override_path)?;
        return Ok(Some((
            Some(override_path.to_path_buf()),
            strip_legacy_capture_template(&contents),
        )));
    }
    for dir in launch::desktop_dirs(applications_dir()) {
        let path = dir.join(desktop_id);
        if let Ok(contents) = fs::read_to_string(&path) {
            return Ok(Some((Some(path), contents)));
        }
    }
    Ok(None)
}

pub(super) fn find_upstream_desktop(desktop_id: &str) -> Option<(PathBuf, String)> {
    let user_apps = applications_dir();
    for dir in launch::desktop_dirs(user_apps.clone()) {
        if dir == user_apps {
            continue;
        }
        let path = dir.join(desktop_id);
        if let Ok(contents) = fs::read_to_string(&path) {
            return Some((path, contents));
        }
    }
    None
}

struct DesktopOverrideEntry {
    id: String,
    stored_status: db::PatchStatus,
    status: db::PatchStatus,
    order: i64,
    created: i64,
    meta: Meta,
}

fn load_desktop_overrides(
    desktop_id: &str,
    options: &RenderOptions<'_>,
) -> Result<Vec<DesktopOverrideEntry>> {
    let conn = db::open()?;
    let rows = db::list_patches(&conn)?;
    let mut entries = Vec::new();
    for row in rows {
        if row.kind != db::PatchKind::Override {
            continue;
        }
        let meta = match options.meta_override {
            Some((override_id, forced_meta)) if override_id == row.id => forced_meta.clone(),
            _ => match store::load_meta(&row.id) {
                Ok(meta) => meta,
                Err(_) => continue,
            },
        };
        if meta.desktop_id.as_deref() != Some(desktop_id) {
            continue;
        }
        let status = match options.status_override {
            Some((override_id, forced)) if override_id == row.id => forced,
            _ => row.status,
        };
        let order = if row.order == 0 {
            row.created
        } else {
            row.order
        };
        entries.push(DesktopOverrideEntry {
            id: row.id,
            stored_status: row.status,
            status,
            order,
            created: row.created,
            meta,
        });
    }
    if let Some((extra_id, extra_meta)) = options.extra_active
        && !entries.iter().any(|entry| entry.id == extra_id)
    {
        let order = if extra_meta.order == 0 {
            extra_meta.created
        } else {
            extra_meta.order
        };
        entries.push(DesktopOverrideEntry {
            id: extra_id.to_owned(),
            stored_status: db::PatchStatus::Disabled,
            status: db::PatchStatus::Active,
            order,
            created: extra_meta.created,
            meta: extra_meta.clone(),
        });
    }
    entries.sort_by(|a, b| (a.order, a.created, &a.id).cmp(&(b.order, b.created, &b.id)));
    Ok(entries)
}

/// Resolve the unpatched source path and template contents for `desktop_id`,
/// preferring fresh upstream system `.desktop` content when the original source
/// was a system file, and preserving the saved user template from currently
/// active overrides or capture state when the user originally had a custom file
/// at `override_path`.
fn resolve_base_template(
    desktop_id: &str,
    override_path: &Path,
    active_patches: &[&DesktopOverrideEntry],
    capture_state: Option<&CaptureState>,
) -> Result<Option<(Option<PathBuf>, String)>> {
    // 1. Check recorded source/template ONLY from active overrides or capture state.
    let mut recorded_source: Option<&str> = None;
    let mut recorded_template: Option<&str> = None;

    for entry in active_patches {
        if recorded_source.is_none() {
            recorded_source = entry.meta.desktop_source.as_deref();
        }
        if recorded_template.is_none() {
            recorded_template = entry.meta.desktop_template.as_deref();
        }
    }
    if let Some(state) = capture_state {
        if recorded_source.is_none() {
            recorded_source = state.desktop_source.as_deref();
        }
        if recorded_template.is_none() {
            recorded_template = state.desktop_template.as_deref();
        }
    }

    if let Some(source_str) = recorded_source {
        let source_path = Path::new(source_str);
        if source_path != override_path && source_path.is_file() {
            let fresh = fs::read_to_string(source_path)
                .with_context(|| format!("read upstream desktop {}", source_path.display()))?;
            return Ok(Some((Some(source_path.to_path_buf()), fresh)));
        }
        if let Some(template) = recorded_template {
            return Ok(Some((Some(source_path.to_path_buf()), template.to_owned())));
        }
        if source_path != override_path
            && let Some((upstream, contents)) = find_upstream_desktop(desktop_id)
        {
            return Ok(Some((Some(upstream), contents)));
        }
    } else if let Some(template) = recorded_template {
        return Ok(Some((None, template.to_owned())));
    }

    // 2. Fallback: look up upstream system desktop file (skipping applications_dir()).
    if let Some((upstream, contents)) = find_upstream_desktop(desktop_id) {
        return Ok(Some((Some(upstream), contents)));
    }

    // 3. Fallback: existing user desktop file (stripping legacy capture marker if present).
    if override_path.is_file() {
        let existing = fs::read_to_string(override_path)?;
        if launch::has_desktop_entry_capture_marker(&existing) {
            return Ok(Some((
                Some(override_path.to_path_buf()),
                strip_legacy_capture_template(&existing),
            )));
        }
        return Ok(Some((Some(override_path.to_path_buf()), existing)));
    }

    Ok(None)
}

fn merge_env(metas: &[&Meta]) -> Vec<String> {
    let mut order = Vec::new();
    let mut map = HashMap::new();
    for meta in metas {
        for pair in &meta.env {
            let key = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
            if !map.contains_key(key) {
                order.push(key.to_owned());
            }
            map.insert(key.to_owned(), pair.clone());
        }
    }
    order
        .into_iter()
        .filter_map(|key| map.remove(&key))
        .collect()
}

fn merge_flags(metas: &[&Meta]) -> Vec<String> {
    let mut flags = Vec::new();
    for meta in metas {
        flags.extend(meta.flags.iter().cloned());
    }
    flags
}

#[cfg(test)]
fn rewrite_desktop_content(
    template: &str,
    env: &[String],
    flags: &[String],
    capture_binary: Option<&str>,
) -> Result<String> {
    let allow_dbus_rewrite = !(capture_binary.is_some() && env.is_empty() && flags.is_empty());
    rewrite_desktop_content_with_dbus_policy(
        template,
        env,
        flags,
        capture_binary,
        allow_dbus_rewrite,
    )
}

fn rewrite_desktop_content_with_dbus_policy(
    template: &str,
    env: &[String],
    flags: &[String],
    capture_binary: Option<&str>,
    allow_dbus_rewrite: bool,
) -> Result<String> {
    let main_exec = launch::desktop_entry_exec(template).context("desktop Exec missing")?;
    ensure!(
        !launch::split_exec(main_exec)?.is_empty(),
        "desktop Exec missing"
    );
    let quoted_capture = capture_binary.map(|bin| {
        let q = launch::quote_exec_arg(bin);
        if q.starts_with('"') {
            q
        } else {
            format!("\"{q}\"")
        }
    });
    let mut out = Vec::new();
    let mut marked_capture = false;
    let mut section: Option<launch::DesktopSection> = None;
    for line in template.lines() {
        if let Some(next) = launch::parse_desktop_section(line) {
            section = Some(next);
            out.push(line.to_owned());
            continue;
        }
        if section == Some(launch::DesktopSection::DesktopEntry) && is_capture_marker_line(line) {
            continue;
        }
        if section == Some(launch::DesktopSection::DesktopEntry) && is_dbus_activatable_true(line) {
            if !allow_dbus_rewrite {
                bail!("cannot enable capture for DBusActivatable desktop entry");
            }
            out.push("DBusActivatable=false".to_owned());
            continue;
        }
        let is_rewrite_section = matches!(
            section,
            Some(launch::DesktopSection::DesktopEntry | launch::DesktopSection::DesktopAction)
        );
        let Some(exec) = is_rewrite_section
            .then(|| launch::parse_exec_line(line))
            .flatten()
        else {
            out.push(line.to_owned());
            continue;
        };
        let tokens = launch::split_exec(exec)?;
        ensure!(!tokens.is_empty(), "desktop Exec is empty");
        let exec_body = if env.is_empty() && flags.is_empty() {
            exec.to_owned()
        } else {
            let format_existing = |a: &String| -> String {
                if launch::is_field_code(a) {
                    a.clone()
                } else if contains_field_code(a) {
                    quote_exec_arg_preserving_field_codes(a)
                } else {
                    launch::quote_exec_arg(&a.replace("%%", "%"))
                }
            };
            let mut split_at = tokens.len();
            if !flags.is_empty() {
                let app_args_start = app_args_start_index(&tokens);
                while split_at > app_args_start && is_file_or_url_field_code(&tokens[split_at - 1])
                {
                    split_at -= 1;
                }
                if let Some(rel_idx) = tokens[app_args_start..split_at]
                    .iter()
                    .position(|t| t == "--")
                {
                    split_at = app_args_start + rel_idx;
                }
            }
            let mut base = Vec::new();
            if !env.is_empty() {
                base.push("env".to_string());
                base.extend(env.iter().map(|a| launch::quote_exec_arg(a)));
            }
            base.extend(tokens[..split_at].iter().map(format_existing));
            base.extend(flags.iter().map(|a| launch::quote_exec_arg(a)));
            base.extend(tokens[split_at..].iter().map(format_existing));
            base.join(" ")
        };
        if let Some(bin) = quoted_capture.as_deref() {
            if section == Some(launch::DesktopSection::DesktopEntry) && !marked_capture {
                out.push("X-Mend-Capture=true".to_owned());
                marked_capture = true;
            }
            out.push(format!("Exec={bin} launch -- {exec_body}"));
        } else {
            out.push(format!("Exec={exec_body}"));
        }
    }
    Ok(format!("{}\n", out.join("\n")))
}

fn compute_desktop_action(desktop_id: &str, options: &RenderOptions<'_>) -> Result<DesktopAction> {
    validate_desktop_id(desktop_id)?;
    let override_path = applications_dir().join(desktop_id);
    let all_patches = load_desktop_overrides(desktop_id, options)?;
    let active_entries: Vec<&DesktopOverrideEntry> = all_patches
        .iter()
        .filter(|entry| entry.status == db::PatchStatus::Active)
        .collect();
    let active_metas: Vec<&Meta> = active_entries.iter().map(|entry| &entry.meta).collect();

    let disk_capture_state = read_capture_state(desktop_id)?;
    let effective_capture_state = disk_capture_state
        .as_ref()
        .or(options.fallback_capture_state);
    let had_capture = disk_capture_state.is_some() || has_legacy_capture_marker(&override_path);
    let capture_enabled = match options.force_capture {
        Some(flag) => flag,
        None => had_capture,
    };
    let was_managed = all_patches
        .iter()
        .any(|entry| entry.stored_status == db::PatchStatus::Active)
        || had_capture;

    if active_metas.is_empty() && !capture_enabled {
        if !was_managed {
            return Ok(DesktopAction::Noop);
        }
        // Nothing active remains: restore original user file using ONLY the entry
        // or capture state that was actively managing this launcher, otherwise
        // remove the mend-generated user override file.
        let restore_template = all_patches
            .iter()
            .filter(|entry| entry.stored_status == db::PatchStatus::Active)
            .find_map(|entry| {
                if entry.meta.desktop_source.as_deref().map(Path::new)
                    == Some(override_path.as_path())
                {
                    entry.meta.desktop_template.as_deref()
                } else {
                    None
                }
            })
            .or_else(|| {
                effective_capture_state.and_then(|state| {
                    if state.desktop_source.as_deref().map(Path::new)
                        == Some(override_path.as_path())
                    {
                        state.desktop_template.as_deref()
                    } else {
                        None
                    }
                })
            });
        if let Some(template) = restore_template {
            return Ok(DesktopAction::Write {
                path: override_path,
                content: template.to_owned(),
            });
        }
        if override_path.exists() {
            return Ok(DesktopAction::Remove {
                path: override_path,
            });
        }
        return Ok(DesktopAction::Noop);
    }

    let (_, template) = resolve_base_template(
        desktop_id,
        &override_path,
        &active_entries,
        effective_capture_state,
    )?
    .context("desktop source template missing")?;
    let capture_only = capture_enabled && active_metas.is_empty();
    if capture_only && has_dbus_activatable_true(&template) {
        bail!("cannot enable capture for DBusActivatable entry {desktop_id:?}");
    }
    let merged_env = merge_env(&active_metas);
    let merged_flags = merge_flags(&active_metas);
    let capture_binary = if capture_enabled {
        let exe = std::env::current_exe()?
            .canonicalize()
            .context("canonicalize mend executable")?;
        Some(exe.to_string_lossy().into_owned())
    } else {
        None
    };
    let content = rewrite_desktop_content_with_dbus_policy(
        &template,
        &merged_env,
        &merged_flags,
        capture_binary.as_deref(),
        !capture_only,
    )?;
    Ok(DesktopAction::Write {
        path: override_path,
        content,
    })
}

fn render_desktop_entry_inner(
    desktop_id: &str,
    options: &RenderOptions<'_>,
    dry_run: bool,
) -> Result<bool> {
    match compute_desktop_action(desktop_id, options)? {
        DesktopAction::Write { path, content } => {
            if fs::read_to_string(&path).ok().as_deref() == Some(content.as_str()) {
                return Ok(false);
            }
            if !dry_run {
                atomic_write(&path, content.as_bytes(), 0o644)?;
            }
            Ok(true)
        }
        DesktopAction::Remove { path } => {
            if !path.exists() {
                return Ok(false);
            }
            if !dry_run {
                fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
            }
            Ok(true)
        }
        DesktopAction::Noop => Ok(false),
    }
}

/// Compose all active `Override` patches and any active `mend capture` state for
/// `desktop_id` and write the resulting `.desktop` file atomically (or restore /
/// remove it when neither overrides nor capture remain). Returns `Ok(true)` if
/// the user `.desktop` file changed.
pub(crate) fn render_desktop_entry(desktop_id: &str) -> Result<bool> {
    render_desktop_entry_inner(desktop_id, &RenderOptions::default(), false)
}

/// Alias used by `launch` and `reapply` to synchronize a `.desktop` entry.
pub(crate) fn sync_desktop_entry(desktop_id: &str) -> Result<bool> {
    render_desktop_entry(desktop_id)
}

/// Scan `paths::data_dir().join("capture")` and re-render any capture-managed
/// `.desktop` files so capture-only entries pick up upstream `.desktop` updates.
pub(crate) fn sync_all_captured_desktops() -> Result<()> {
    let dir = paths::data_dir().join("capture");
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).with_context(|| format!("read {}", dir.display())),
    };
    let mut desktop_ids = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if validate_desktop_id(&name).is_ok() {
            desktop_ids.push(name);
        }
    }
    desktop_ids.sort();
    for desktop_id in desktop_ids {
        if let Err(err) = render_desktop_entry(&desktop_id) {
            eprintln!("mend: failed to sync captured desktop {desktop_id}: {err:#}");
        }
    }
    Ok(())
}

/// Recompose the `.desktop` entry associated with an `Override` patch metadata.
pub(super) fn sync_desktop_override(meta: &Meta) -> Result<bool> {
    let desktop_id = meta
        .desktop_id
        .as_deref()
        .context("override missing desktop id")?;
    render_desktop_entry(desktop_id)
}

/// Preview whether recomposing `meta`'s `.desktop` entry would make any change,
/// without touching disk.
pub(super) fn would_change_override(meta: &Meta) -> Result<bool> {
    let desktop_id = meta
        .desktop_id
        .as_deref()
        .context("override missing desktop id")?;
    render_desktop_entry_inner(desktop_id, &RenderOptions::default(), true)
}

pub(super) fn enable_desktop_override(
    meta: &Meta,
    id: &str,
) -> Result<(bool, Option<OverrideEnableRollback>)> {
    enable_desktop_override_with(meta, id, save_meta)
}

fn enable_desktop_override_with<S>(
    meta: &Meta,
    id: &str,
    save_updated_meta: S,
) -> Result<(bool, Option<OverrideEnableRollback>)>
where
    S: FnOnce(&Path, &Meta) -> Result<()>,
{
    let desktop_id = meta
        .desktop_id
        .as_deref()
        .context("override missing desktop id")?;
    let override_path = applications_dir().join(desktop_id);
    let all_patches = load_desktop_overrides(desktop_id, &RenderOptions::default())?;
    let already_active = all_patches
        .iter()
        .any(|entry| entry.id == id && entry.stored_status == db::PatchStatus::Active);
    if already_active {
        let changed = render_desktop_entry_inner(
            desktop_id,
            &RenderOptions {
                status_override: Some((id, db::PatchStatus::Active)),
                ..Default::default()
            },
            false,
        )?;
        return Ok((changed, None));
    }

    let other_active: Vec<&DesktopOverrideEntry> = all_patches
        .iter()
        .filter(|entry| entry.id != id && entry.stored_status == db::PatchStatus::Active)
        .collect();
    let disk_capture = read_capture_state(desktop_id)?;
    let (fresh_source, fresh_template) = if !other_active.is_empty() || disk_capture.is_some() {
        resolve_base_template(
            desktop_id,
            &override_path,
            &other_active,
            disk_capture.as_ref(),
        )?
        .context("desktop source template missing")?
    } else {
        capture_fresh_desktop_baseline(desktop_id, &override_path)?
            .context("desktop source template missing")?
    };
    let mut updated_meta = meta.clone();
    updated_meta.desktop_source = fresh_source.map(|p| p.to_string_lossy().into_owned());
    updated_meta.desktop_template = Some(fresh_template);
    let meta_changed = updated_meta.desktop_source != meta.desktop_source
        || updated_meta.desktop_template != meta.desktop_template;
    let meta_path = store::patch_dir(id).join("meta.toml");
    let old_meta_bytes = if meta_changed {
        Some(fs::read(&meta_path).with_context(|| format!("read {}", meta_path.display()))?)
    } else {
        None
    };

    let prior_launcher = LauncherSnapshot::capture(&override_path)?;
    let changed = render_desktop_entry_inner(
        desktop_id,
        &RenderOptions {
            status_override: Some((id, db::PatchStatus::Active)),
            meta_override: Some((id, &updated_meta)),
            ..Default::default()
        },
        false,
    )?;

    let mut meta_written = false;
    let mut meta_committed = false;
    if meta_changed {
        let persist_meta = (|| -> Result<()> {
            meta_written = true;
            save_updated_meta(&store::patch_dir(id), &updated_meta)?;
            store::commit(&format!("enable {id}: refresh desktop baseline"))?;
            meta_committed = true;
            Ok(())
        })();
        if let Err(err) = persist_meta {
            let rb = OverrideEnableRollback {
                override_path,
                prior_launcher,
                launcher_changed: changed,
                meta_backup: meta_written
                    .then(|| old_meta_bytes.map(|bytes| (meta_path, bytes, meta_committed)))
                    .flatten(),
            };
            if let Err(rb_err) = rb.rollback(id) {
                return Err(err)
                    .with_context(|| format!("enable {id} failed; recovery issues: {rb_err:#}"));
            }
            return Err(err);
        }
    }

    let rollback = OverrideEnableRollback {
        override_path,
        prior_launcher,
        launcher_changed: changed,
        meta_backup: meta_written
            .then(|| old_meta_bytes.map(|bytes| (meta_path, bytes, meta_committed)))
            .flatten(),
    };
    Ok((changed, Some(rollback)))
}

pub(super) fn sync_desktop_with_status(
    meta: &Meta,
    id: &str,
    status: db::PatchStatus,
) -> Result<bool> {
    if status == db::PatchStatus::Active {
        let (changed, _) = enable_desktop_override(meta, id)?;
        return Ok(changed);
    }
    let desktop_id = meta
        .desktop_id
        .as_deref()
        .context("override missing desktop id")?;
    render_desktop_entry_inner(
        desktop_id,
        &RenderOptions {
            status_override: Some((id, status)),
            ..Default::default()
        },
        false,
    )
}

pub(crate) fn enable_desktop_capture(id: &str) -> Result<()> {
    let desktop_id = normalize_desktop_id(id)?;
    let override_path = applications_dir().join(&desktop_id);
    let all_patches = load_desktop_overrides(&desktop_id, &RenderOptions::default())?;
    let active_patches: Vec<&DesktopOverrideEntry> = all_patches
        .iter()
        .filter(|entry| entry.status == db::PatchStatus::Active)
        .collect();
    let existing_capture = read_capture_state(&desktop_id)?;
    let had_capture_file = existing_capture.is_some();

    let (source_path, base_contents) = if !active_patches.is_empty() || existing_capture.is_some() {
        resolve_base_template(
            &desktop_id,
            &override_path,
            &active_patches,
            existing_capture.as_ref(),
        )?
        .with_context(|| format!("desktop entry {desktop_id:?} not found"))?
    } else {
        capture_fresh_desktop_baseline(&desktop_id, &override_path)?
            .with_context(|| format!("desktop entry {desktop_id:?} not found"))?
    };

    if has_dbus_activatable_true(&base_contents) {
        println!("Skipping DBusActivatable desktop entry: Exec is not used");
        bail!("cannot enable capture for DBusActivatable entry {id:?}");
    }
    let main_exec =
        launch::desktop_entry_exec(&base_contents).context("desktop entry has no Exec field")?;
    ensure!(
        !launch::split_exec(main_exec)?.is_empty(),
        "desktop entry has no Exec field"
    );
    let mut section = None;
    for line in base_contents.lines() {
        if let Some(next) = launch::parse_desktop_section(line) {
            section = Some(next);
            continue;
        }
        if section == Some(launch::DesktopSection::DesktopAction)
            && let Some(exec) = launch::parse_exec_line(line)
        {
            ensure!(
                !launch::split_exec(exec)?.is_empty(),
                "desktop action has empty Exec field"
            );
        }
    }

    let state = CaptureState {
        desktop_source: source_path.map(|p| p.to_string_lossy().into_owned()),
        desktop_template: Some(base_contents),
    };
    let state_path = capture_state_path(&desktop_id);
    let encoded = toml::to_string_pretty(&state)?;
    atomic_write(&state_path, encoded.as_bytes(), 0o600)?;

    if let Err(err) = sync_desktop_entry(&desktop_id) {
        if !had_capture_file {
            let _ = fs::remove_file(&state_path);
        }
        return Err(err);
    }

    println!("Enabled capture: {}", override_path.display());
    Ok(())
}

pub(crate) fn disable_desktop_capture(id: &str) -> Result<()> {
    let desktop_id = normalize_desktop_id(id)?;
    let override_path = applications_dir().join(&desktop_id);
    let state_path = capture_state_path(&desktop_id);
    let old_state = read_capture_state(&desktop_id)?;
    let has_legacy = has_legacy_capture_marker(&override_path);
    ensure!(
        old_state.is_some() || has_legacy,
        "desktop entry is not a mend capture override: {}",
        override_path.display()
    );
    render_desktop_entry_inner(
        &desktop_id,
        &RenderOptions {
            force_capture: Some(false),
            fallback_capture_state: old_state.as_ref(),
            ..Default::default()
        },
        false,
    )?;
    match fs::remove_file(&state_path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("remove {}", state_path.display()));
        }
    }
    println!("Disabled capture: {}", override_path.display());
    Ok(())
}

pub(super) fn create_override(
    target: &str,
    name: &str,
    env: Vec<String>,
    flags: Vec<String>,
) -> Result<()> {
    for pair in &env {
        ensure!(
            pair.split_once('=')
                .is_some_and(|(k, _)| !k.is_empty()
                    && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')),
            "invalid environment assignment: {pair}"
        );
    }
    let (desktop_id, found_path) = find_desktop(target)?;
    validate_desktop_id(&desktop_id)?;
    let override_path = applications_dir().join(&desktop_id);

    // If mend already actively manages this desktop_id (via an active override or capture),
    // reuse the original unpatched source/template instead of stacking on top of
    // our already-rewritten user override file. Never reuse stale templates from disabled overrides.
    let existing_patches = load_desktop_overrides(&desktop_id, &RenderOptions::default())?;
    let active_patches: Vec<&DesktopOverrideEntry> = existing_patches
        .iter()
        .filter(|entry| entry.status == db::PatchStatus::Active)
        .collect();
    let existing_capture = read_capture_state(&desktop_id)?;
    let (desktop_path, contents) = if !active_patches.is_empty() || existing_capture.is_some() {
        let (src, tmpl) = resolve_base_template(
            &desktop_id,
            &override_path,
            &active_patches,
            existing_capture.as_ref(),
        )?
        .context("desktop source template missing")?;
        (src.unwrap_or_else(|| found_path.clone()), tmpl)
    } else if found_path == override_path && has_legacy_capture_marker(&found_path) {
        if let Some((upstream, tmpl)) = find_upstream_desktop(&desktop_id) {
            (upstream, tmpl)
        } else {
            let raw = fs::read_to_string(&found_path)?;
            (found_path.clone(), strip_legacy_capture_template(&raw))
        }
    } else {
        let raw = fs::read_to_string(&found_path)?;
        (found_path.clone(), raw)
    };

    let main_exec =
        launch::desktop_entry_exec(&contents).context("desktop file has no Exec field")?;
    ensure!(
        !launch::split_exec(main_exec)?.is_empty(),
        "desktop file has no Exec field"
    );
    let pkg = resolve_override_package(target, &desktop_path, util::owning_package);
    let version = util::package_version(&pkg).unwrap_or_else(|| "unknown".into());
    let id = format!("{}/{}", pkg, slug(name));
    validate_id(&id)?;
    {
        let conn = db::open()?;
        ensure!(
            db::get_patch(&conn, &id)?.is_none(),
            "patch already exists in database: {id}"
        );
    }
    fs::create_dir_all(override_path.parent().unwrap())?;
    let prior_desktop = LauncherSnapshot::capture(&override_path)?;
    let created = util::now_unix();
    let meta = Meta {
        package: pkg.clone(),
        version,
        kind: db::PatchKind::Override,
        created,
        order: creation_order(),
        crash_id: None,
        files: vec![],
        env,
        flags,
        desktop_id: Some(desktop_id.clone()),
        override_path: Some(override_path.to_string_lossy().into_owned()),
        desktop_source: Some(desktop_path.to_string_lossy().into_owned()),
        desktop_template: Some(contents),
        verify_cmd: None,
    };
    let patch_dir = store::patch_dir(&id);
    create_patch_dir_exclusive(&patch_dir, &id)?;
    let mut rendered = false;
    let mut committed = false;
    let publish_and_register = (|| -> Result<()> {
        fs::write(
            patch_dir.join("solve.md"),
            format!(
                "# Desktop override\n\nEnvironment: {}\nFlags: {}\n",
                meta.env.join(", "),
                meta.flags.join(" ")
            ),
        )?;
        fs::write(patch_dir.join("diff"), "")?;
        save_meta(&patch_dir, &meta)?;
        render_desktop_entry_inner(
            &desktop_id,
            &RenderOptions {
                extra_active: Some((&id, &meta)),
                ..Default::default()
            },
            false,
        )?;
        rendered = true;
        store::commit(&format!("capture {id}"))?;
        committed = true;
        let mut conn = db::open()?;
        let tx = conn.transaction()?;
        db::upsert_patch(
            &tx,
            &db::PatchRow {
                id: id.clone(),
                package: pkg,
                kind: db::PatchKind::Override,
                status: db::PatchStatus::Active,
                created: meta.created,
                order: meta.order,
                crash_id: None,
            },
        )?;
        db::add_patch_event(
            &tx,
            &id,
            Some(&meta.version),
            db::PatchAction::Created,
            None,
        )?;
        db::add_patch_event(
            &tx,
            &id,
            Some(&meta.version),
            db::PatchAction::Applied,
            None,
        )?;
        tx.commit()?;
        Ok(())
    })();
    if let Err(err) = publish_and_register {
        let mut recovery_issues = Vec::new();
        if rendered && let Err(restore_err) = prior_desktop.restore(&override_path) {
            recovery_issues.push(format!("restore launcher: {restore_err:#}"));
        }
        if let Err(rm_err) = fs::remove_dir_all(&patch_dir)
            && rm_err.kind() != io::ErrorKind::NotFound
        {
            recovery_issues.push(format!("remove {}: {rm_err}", patch_dir.display()));
        }
        if let Some(parent) = patch_dir.parent() {
            let _ = fs::remove_dir(parent);
        }
        if committed {
            let _ = store::commit(&format!("revert failed capture {id}"));
        }
        if !recovery_issues.is_empty() {
            eprintln!(
                "mend: override creation failed and recovery was incomplete: {}",
                recovery_issues.join("; ")
            );
            return Err(err).with_context(|| {
                format!(
                    "create override {id} failed; recovery issues: {}",
                    recovery_issues.join("; ")
                )
            });
        }
        return Err(err);
    }
    Ok(())
}

pub(super) fn find_desktop(target: &str) -> Result<(String, PathBuf)> {
    let mut dirs = launch::desktop_dirs(applications_dir());
    dirs.dedup();
    let stem = desktop_stem(target);
    let wanted = format!("{stem}.desktop");
    let mut seen_ids = std::collections::HashSet::new();
    let mut files = Vec::new();
    for dir in dirs {
        if let Ok(entries) = fs::read_dir(dir) {
            let mut dir_files: Vec<PathBuf> = entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|p| p.extension().is_some_and(|e| e == "desktop"))
                .collect();
            dir_files.sort();
            for p in dir_files {
                let Some(name) = p.file_name() else {
                    continue;
                };
                if seen_ids.insert(name.to_os_string()) {
                    files.push(p);
                }
            }
        }
    }
    if let Some(path) = files.iter().find(|p| {
        p.file_name()
            .is_some_and(|n| n == std::ffi::OsStr::new(&wanted))
    }) {
        return Ok((wanted, path.clone()));
    }
    for path in files {
        let text = fs::read_to_string(&path).unwrap_or_default();
        if launch::desktop_entry_exec(&text)
            .is_some_and(|exec| exec_matches_target(&text, exec, target))
        {
            let id = path.file_name().unwrap().to_string_lossy().into_owned();
            return Ok((id, path));
        }
    }
    bail!("no desktop entry found for {target}")
}

fn matches_executable(executable: &str, target: &str) -> bool {
    if target.is_empty() || executable.is_empty() {
        return false;
    }
    if target.contains('/') {
        Path::new(executable) == Path::new(target)
    } else {
        Path::new(executable)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name == target)
    }
}

fn unwrap_env_wrapper(args: &[String]) -> &[String] {
    if !args
        .first()
        .is_some_and(|arg| Path::new(arg).file_name().is_some_and(|name| name == "env"))
    {
        return args;
    }
    let mut i = 1;
    let mut after_terminator = false;
    while let Some(arg) = args.get(i) {
        if !after_terminator {
            if arg == "--" {
                after_terminator = true;
                i += 1;
                continue;
            }
            if matches!(
                arg.as_str(),
                "-" | "-i" | "-0" | "-v" | "--ignore-environment" | "--null" | "--debug"
            ) {
                i += 1;
                continue;
            }
            if matches!(
                arg.as_str(),
                "-u" | "--unset" | "-C" | "--chdir" | "-S" | "--split-string"
            ) {
                i += 2;
                continue;
            }
            if arg.starts_with("--unset=")
                || arg.starts_with("--chdir=")
                || arg.starts_with("--split-string=")
                || (arg.starts_with("-u") && arg.len() > 2)
                || (arg.starts_with("-C") && arg.len() > 2)
                || (arg.starts_with("-S") && arg.len() > 2)
            {
                i += 1;
                continue;
            }
        }
        if let Some((key, _)) = arg.split_once('=')
            && !key.is_empty()
            && !key.contains('/')
            && !key.starts_with('-')
        {
            i += 1;
            continue;
        }
        break;
    }
    args.get(i..).unwrap_or(&[])
}

fn parse_flatpak_run(args: &[String]) -> (Option<&str>, Option<&str>, usize) {
    let mut command: Option<&str> = None;
    let mut app_ref: Option<&str> = None;
    let mut i = 2;
    let mut after_terminator = false;
    while let Some(arg) = args.get(i) {
        if !after_terminator {
            if arg == "--" {
                after_terminator = true;
                i += 1;
                continue;
            }
            if let Some(cmd) = arg.strip_prefix("--command=") {
                command = Some(cmd);
                i += 1;
                continue;
            }
            if arg == "--command" {
                command = args.get(i + 1).map(String::as_str);
                i += 2;
                continue;
            }
            if arg.starts_with('-') {
                if !arg.contains('=')
                    && matches!(
                        arg.as_str(),
                        "--branch"
                            | "--arch"
                            | "--installation"
                            | "--runtime"
                            | "--runtime-version"
                            | "--cwd"
                            | "--env"
                            | "--env-fd"
                            | "--filesystem"
                            | "--nofilesystem"
                            | "--socket"
                            | "--nosocket"
                            | "--device"
                            | "--nodevice"
                            | "--share"
                            | "--unshare"
                            | "--allow"
                            | "--disallow"
                            | "--persist"
                            | "--talk-name"
                            | "--own-name"
                            | "--system-talk-name"
                            | "--system-own-name"
                            | "--add-policy"
                            | "--remove-policy"
                            | "--parent-pid"
                            | "--parent-expose-pids"
                            | "--parent-share-pids"
                            | "--instance-id-fd"
                            | "--app-path"
                            | "--usr-path"
                    )
                {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
        }
        app_ref = Some(arg.as_str());
        return (command, app_ref, i + 1);
    }
    (command, app_ref, args.len())
}

fn app_args_start_index(tokens: &[String]) -> usize {
    let mut rest = tokens;
    loop {
        let next = unwrap_env_wrapper(rest);
        if next.len() == rest.len() {
            break;
        }
        rest = next;
    }
    let exec_idx = tokens.len() - rest.len();
    if exec_idx >= tokens.len() {
        return tokens.len();
    }
    if Path::new(&rest[0])
        .file_name()
        .is_some_and(|name| name == "flatpak")
        && rest.get(1).is_some_and(|sub| sub == "run")
    {
        let (_, _, rel_args_start) = parse_flatpak_run(rest);
        return exec_idx + rel_args_start;
    }
    exec_idx + 1
}

fn flatpak_run_matches_target(args: &[String], target: &str) -> bool {
    let (command, app_ref, _) = parse_flatpak_run(args);
    if command.is_some_and(|cmd| matches_executable(cmd, target)) {
        return true;
    }
    if !target.contains('/')
        && let Some(raw_ref) = app_ref
    {
        let stripped = raw_ref.strip_prefix("app/").unwrap_or(raw_ref);
        let app_id = stripped.split('/').next().unwrap_or(stripped);
        if app_id == target {
            return true;
        }
    }
    false
}

fn exec_matches_target(text: &str, exec: &str, target: &str) -> bool {
    if target.is_empty() {
        return false;
    }
    let Ok(args) = launch::exec_argv(exec) else {
        return false;
    };
    if args.is_empty() {
        return false;
    }
    let current_exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok());
    let args = launch::unwrap_capture_wrapper(text, args, current_exe.as_deref());
    let unwrapped = unwrap_env_wrapper(&args);
    let Some(first) = unwrapped.first() else {
        return false;
    };
    if Path::new(first)
        .file_name()
        .is_some_and(|name| name == "flatpak")
        && unwrapped.get(1).is_some_and(|sub| sub == "run")
    {
        return flatpak_run_matches_target(unwrapped, target);
    }
    matches_executable(first, target)
}

fn resolve_override_package(
    target: &str,
    desktop_path: &Path,
    owner_of: impl Fn(&Path) -> Option<(String, String)>,
) -> String {
    if let Some((pkg, _)) = owner_of(desktop_path) {
        return pkg;
    }
    if target.contains('/') && Path::new(target).exists() {
        return owner_of(Path::new(target))
            .map(|(pkg, _)| pkg)
            .unwrap_or_else(|| "local".into());
    }
    desktop_stem(target).to_owned()
}

fn desktop_stem(target: &str) -> &str {
    target
        .strip_suffix(".desktop")
        .filter(|stem| !stem.is_empty())
        .unwrap_or(target)
}

pub(crate) fn applications_dir() -> PathBuf {
    let data_home = if let Some(root) = std::env::var_os("MEND_HOME").map(PathBuf::from) {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute() && path.starts_with(&root))
            .unwrap_or_else(|| root.join("data"))
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| paths::home_dir().join(".local/share"))
    };
    data_home.join("applications")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::test_support::{ENV_LOCK, configure_test_home};

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<std::ffi::OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
            let previous = std::env::var_os(key);
            unsafe {
                std::env::set_var(key, value);
            }
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            unsafe {
                if let Some(value) = self.previous.take() {
                    std::env::set_var(self.key, value);
                } else {
                    std::env::remove_var(self.key);
                }
            }
        }
    }

    #[test]
    fn override_accepts_desktop_id_with_or_without_suffix() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let source = applications_dir().join("mend-fixture.desktop");
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(
            &source,
            "[Desktop Entry]\nType=Application\nName=Mend Fixture\nExec=/bin/echo works\n",
        )
        .unwrap();

        create_override("mend-fixture", "plain", vec![], vec!["--plain".into()]).unwrap();
        create_override(
            "mend-fixture.desktop",
            "suffixed",
            vec![],
            vec!["--suffixed".into()],
        )
        .unwrap();

        let plain = store::load_meta("mend-fixture/plain").unwrap();
        let suffixed = store::load_meta("mend-fixture/suffixed").unwrap();
        for meta in [&plain, &suffixed] {
            assert_eq!(meta.package, "mend-fixture");
            assert_eq!(meta.desktop_id.as_deref(), Some("mend-fixture.desktop"));
        }
        assert_eq!(plain.override_path, suffixed.override_path);
        assert_eq!(
            suffixed.override_path.as_deref(),
            Some(source.to_str().unwrap())
        );
        assert!(
            fs::read_to_string(&source)
                .unwrap()
                .contains("Exec=/bin/echo works --plain --suffixed")
        );

        let fallback = applications_dir().join("mend-renamed-fixture.desktop");
        fs::write(
            &fallback,
            "[Desktop Entry]\nType=Application\nExec=/bin/mend-package-fixture\n",
        )
        .unwrap();
        assert_eq!(
            find_desktop("mend-package-fixture").unwrap(),
            ("mend-renamed-fixture.desktop".into(), fallback)
        );

        let err = create_override("missing-fixture.desktop", "x", vec![], vec![]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "no desktop entry found for missing-fixture.desktop"
        );
    }

    #[test]
    fn multiple_overrides_and_capture_compose_and_unwind_cleanly() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let mend_home = root.path().join("mend");
        let (_guard, _agent_temp) = configure_test_home(&mend_home);
        let system_data = root.path().join("system-share");
        let system_apps = system_data.join("applications");
        fs::create_dir_all(&system_apps).unwrap();
        let _xdg_dirs = EnvVarGuard::set("XDG_DATA_DIRS", &system_data);

        let desktop_id = "mend-compose.desktop";
        let system_desktop = system_apps.join(desktop_id);
        fs::write(
            &system_desktop,
            "[Desktop Entry]\nType=Application\nName=Compose\nExec=/bin/echo app %U\n",
        )
        .unwrap();

        let user_desktop = applications_dir().join(desktop_id);

        // 1. Apply two overrides on the same system .desktop entry.
        create_override(
            "mend-compose",
            "first",
            vec!["A=1".into(), "B=old".into()],
            vec!["--one".into()],
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(&user_desktop).unwrap(),
            "[Desktop Entry]\nType=Application\nName=Compose\nExec=env A=1 B=old /bin/echo app --one %U\n"
        );

        create_override(
            "mend-compose",
            "second",
            vec!["B=new".into(), "C=3".into()],
            vec!["--two".into()],
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(&user_desktop).unwrap(),
            "[Desktop Entry]\nType=Application\nName=Compose\nExec=env A=1 B=new C=3 /bin/echo app --one --two %U\n"
        );

        // 2. Enable capture on top of existing overrides.
        launch::capture_enable("mend-compose").unwrap();
        assert!(capture_state_path(desktop_id).is_file());
        let with_capture = fs::read_to_string(&user_desktop).unwrap();
        assert!(with_capture.lines().any(|l| l == "X-Mend-Capture=true"));
        assert!(
            with_capture.contains("launch -- env A=1 B=new C=3 /bin/echo app --one --two %U"),
            "got:\n{with_capture}"
        );

        // 3. Upstream .desktop updates and recomposes with both overrides + capture.
        fs::write(
            &system_desktop,
            "[Desktop Entry]\nType=Application\nName=Compose\nExec=/bin/echo app-v2 %U\n",
        )
        .unwrap();
        assert!(render_desktop_entry(desktop_id).unwrap());
        let refreshed = fs::read_to_string(&user_desktop).unwrap();
        assert!(refreshed.lines().any(|l| l == "X-Mend-Capture=true"));
        assert!(
            refreshed.contains("launch -- env A=1 B=new C=3 /bin/echo app-v2 --one --two %U"),
            "got:\n{refreshed}"
        );
        // Second render is idempotent.
        assert!(!render_desktop_entry(desktop_id).unwrap());

        // 4. Disable capture: both overrides stay intact, capture prefix removed.
        launch::capture_disable("mend-compose").unwrap();
        assert!(!capture_state_path(desktop_id).exists());
        let without_capture = fs::read_to_string(&user_desktop).unwrap();
        assert!(!without_capture.contains("X-Mend-Capture=true"));
        assert!(!without_capture.contains("launch --"));
        assert_eq!(
            without_capture,
            "[Desktop Entry]\nType=Application\nName=Compose\nExec=env A=1 B=new C=3 /bin/echo app-v2 --one --two %U\n"
        );

        // 5. Disable first override: second override stays active.
        set_enabled("mend-compose/first", false).unwrap();
        assert_eq!(
            fs::read_to_string(&user_desktop).unwrap(),
            "[Desktop Entry]\nType=Application\nName=Compose\nExec=env B=new C=3 /bin/echo app-v2 --two %U\n"
        );

        // 6. Disable second override: no overrides or capture remain -> user file removed.
        set_enabled("mend-compose/second", false).unwrap();
        assert!(!user_desktop.exists());

        // 7. Reverse order: capture first, then override, then disable override, then disable capture.
        launch::capture_enable("mend-compose").unwrap();
        assert!(user_desktop.is_file());
        set_enabled("mend-compose/second", true).unwrap();
        let combined = fs::read_to_string(&user_desktop).unwrap();
        assert!(combined.contains("X-Mend-Capture=true"));
        assert!(combined.contains("launch -- env B=new C=3 /bin/echo app-v2 --two %U"));
        set_enabled("mend-compose/second", false).unwrap();
        let capture_only = fs::read_to_string(&user_desktop).unwrap();
        assert!(capture_only.contains("X-Mend-Capture=true"));
        assert!(capture_only.contains("launch -- /bin/echo app-v2 %U"));
        launch::capture_disable("mend-compose").unwrap();
        assert!(!user_desktop.exists());
    }

    #[test]
    fn dbus_activatable_rewritten_for_overrides_and_trimmed_in_capture() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let system_data = root.path().join("system-share");
        let system_apps = system_data.join("applications");
        fs::create_dir_all(&system_apps).unwrap();
        let _xdg_dirs = EnvVarGuard::set("XDG_DATA_DIRS", &system_data);

        let template = "\
[Desktop Entry]
Type=Application
Name=DBusApp
DBusActivatable = true
Exec=/usr/bin/dbus-app %U
";
        let rewritten =
            rewrite_desktop_content(template, &["FOO=1".into()], &["--bar".into()], None).unwrap();
        assert!(
            rewritten.lines().any(|l| l == "DBusActivatable=false"),
            "expected DBusActivatable=false in:\n{rewritten}"
        );
        assert!(
            !rewritten.contains("DBusActivatable=true")
                && !rewritten.contains("DBusActivatable = true"),
            "still activatable:\n{rewritten}"
        );

        let desktop_id = "mend-dbus-app.desktop";
        fs::write(system_apps.join(desktop_id), template).unwrap();
        let err = enable_desktop_capture("mend-dbus-app").unwrap_err();
        assert!(
            err.to_string().contains("DBusActivatable"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn compound_field_codes_preserved_while_literal_percents_escaped() {
        for code in [
            "%f", "%F", "%u", "%U", "%d", "%D", "%n", "%N", "%i", "%c", "%k", "%v", "%m",
        ] {
            let arg = format!("--arg={code}");
            assert!(contains_field_code(&arg), "should detect {code}");
            assert_eq!(quote_exec_arg_preserving_field_codes(&arg), arg);
        }
        assert!(!contains_field_code("100%"));
        assert!(!contains_field_code("100%%"));
        assert!(!contains_field_code("%%u"));
        assert!(!contains_field_code("%z"));

        assert_eq!(
            quote_exec_arg_preserving_field_codes("--url=%u"),
            "--url=%u"
        );
        assert_eq!(
            quote_exec_arg_preserving_field_codes("file://%f"),
            "file://%f"
        );
        assert_eq!(quote_exec_arg_preserving_field_codes("100%"), "100%%");
        assert_eq!(quote_exec_arg_preserving_field_codes("100%%"), "100%%");
        assert_eq!(quote_exec_arg_preserving_field_codes("%%u"), "%%u");
        assert_eq!(quote_exec_arg_preserving_field_codes("%z"), "%%z");
        assert_eq!(
            quote_exec_arg_preserving_field_codes("50% off %u"),
            "\"50%% off %u\""
        );

        let template = "\
[Desktop Entry]
Type=Application
Name=Browser
Exec=/usr/bin/browser --url=%u file://%f 100%% %U
";
        let rewritten =
            rewrite_desktop_content(template, &["A=1".into()], &["--flag".into()], None).unwrap();
        assert!(
            rewritten
                .contains("Exec=env A=1 /usr/bin/browser --url=%u file://%f 100%% --flag %U\n"),
            "got:\n{rewritten}"
        );
    }

    #[test]
    fn resolve_override_package_prefers_desktop_owner_and_ignores_cwd_files() {
        let desktop_path = Path::new("/usr/share/applications/org.mozilla.firefox.desktop");
        let pkg = resolve_override_package("org.mozilla.firefox", desktop_path, |p| {
            (p == desktop_path).then(|| ("firefox".into(), "131.0-1".into()))
        });
        assert_eq!(pkg, "firefox");

        // Bare target matching an existing file in CWD must NOT hijack pkg to "local".
        let dir = tempfile::tempdir().unwrap();
        let existing_name = "Cargo.toml";
        assert!(
            Path::new(existing_name).exists(),
            "sanity check: Cargo.toml exists in project root CWD"
        );
        let unowned_desktop = dir.path().join("Cargo.toml.desktop");
        let pkg = resolve_override_package(existing_name, &unowned_desktop, |_| None);
        assert_eq!(pkg, existing_name);

        // Explicit path with '/' falls back to target's owner or "local".
        let existing_file = dir.path().join("mybin");
        fs::write(&existing_file, "#!/bin/sh\n").unwrap();
        let existing_str = existing_file.to_string_lossy().into_owned();
        assert_eq!(
            resolve_override_package(&existing_str, &unowned_desktop, |_| None),
            "local"
        );
        assert_eq!(
            resolve_override_package(&existing_str, &unowned_desktop, |p| {
                (p == existing_file).then(|| ("mypkg".into(), "1.0".into()))
            }),
            "mypkg"
        );
    }

    #[test]
    fn disable_desktop_capture_keeps_state_file_if_render_fails() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let apps = applications_dir();
        fs::create_dir_all(&apps).unwrap();

        let desktop_id = "mend-fail-disable.desktop";
        let user_desktop = apps.join(desktop_id);
        let original_template =
            "[Desktop Entry]\nType=Application\nName=KeepMe\nExec=/bin/echo ok\n";
        fs::write(&user_desktop, original_template).unwrap();

        enable_desktop_capture(desktop_id).unwrap();
        let state_path = capture_state_path(desktop_id);
        assert!(state_path.is_file());

        // Replace the destination file with a directory so atomic_write fails
        // regardless of runner privileges (e.g. UID 0).
        fs::remove_file(&user_desktop).unwrap();
        fs::create_dir(&user_desktop).unwrap();
        let res = disable_desktop_capture(desktop_id);
        fs::remove_dir(&user_desktop).unwrap();

        assert!(
            res.is_err(),
            "expected render failure when destination is obstructed by a directory"
        );
        assert!(
            state_path.is_file(),
            "state_path must be preserved when render fails"
        );

        // Retrying after removing the obstruction succeeds and restores the original user template.
        disable_desktop_capture(desktop_id).unwrap();
        assert!(!state_path.exists());
        assert_eq!(
            fs::read_to_string(&user_desktop).unwrap(),
            original_template
        );
    }

    #[test]
    fn sync_all_captured_desktops_refreshes_capture_only_entries() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let system_data = root.path().join("system-share");
        let system_apps = system_data.join("applications");
        fs::create_dir_all(&system_apps).unwrap();
        let _xdg_dirs = EnvVarGuard::set("XDG_DATA_DIRS", &system_data);

        // No capture directory yet -> Ok(()).
        sync_all_captured_desktops().unwrap();

        let desktop_id = "mend-capture-only.desktop";
        let system_desktop = system_apps.join(desktop_id);
        fs::write(
            &system_desktop,
            "[Desktop Entry]\nType=Application\nName=CapOnly\nExec=/bin/echo v1 %U\n",
        )
        .unwrap();

        enable_desktop_capture(desktop_id).unwrap();
        let user_desktop = applications_dir().join(desktop_id);
        assert!(
            fs::read_to_string(&user_desktop)
                .unwrap()
                .contains("launch -- /bin/echo v1 %U")
        );

        // Upstream .desktop updates without any Override patches in DB.
        fs::write(
            &system_desktop,
            "[Desktop Entry]\nType=Application\nName=CapOnly\nExec=/bin/echo v2 %U\n",
        )
        .unwrap();

        sync_all_captured_desktops().unwrap();
        let updated = fs::read_to_string(&user_desktop).unwrap();
        assert!(
            updated.contains("launch -- /bin/echo v2 %U"),
            "expected v2 after sync_all_captured_desktops, got:\n{updated}"
        );
    }

    #[test]
    fn read_capture_state_allows_empty_legacy_marker_and_rejects_malformed_toml() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));

        let desktop_id = "mend-capture-state.desktop";
        let state_path = capture_state_path(desktop_id);
        fs::create_dir_all(state_path.parent().unwrap()).unwrap();

        // Empty legacy marker file -> Ok(Some(default)).
        fs::write(&state_path, "").unwrap();
        let empty = read_capture_state(desktop_id).unwrap().unwrap();
        assert!(empty.desktop_source.is_none());
        assert!(empty.desktop_template.is_none());

        // Whitespace-only legacy marker -> Ok(Some(default)).
        fs::write(&state_path, "   \n\t\n").unwrap();
        let ws = read_capture_state(desktop_id).unwrap().unwrap();
        assert!(ws.desktop_source.is_none());

        // Malformed nonempty TOML MUST fail closed (Err), never default!
        fs::write(&state_path, "desktop_source = [unterminated").unwrap();
        let err = read_capture_state(desktop_id).unwrap_err();
        assert!(
            err.to_string().contains("parse capture state"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn create_override_recovers_launcher_and_cleans_patch_dir_when_commit_fails() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let apps = applications_dir();
        fs::create_dir_all(&apps).unwrap();

        let desktop_id = "mend-recover.desktop";
        let user_desktop = apps.join(desktop_id);
        let original = "[Desktop Entry]\nType=Application\nName=Recover\nExec=/bin/echo orig\n";
        fs::write(&user_desktop, original).unwrap();

        // Obstruct git store::commit by placing a regular file at patches/.git so
        // commit fails AFTER render_desktop_entry_inner publishes the launcher.
        let patches_dir = paths::patches_dir();
        fs::create_dir_all(&patches_dir).unwrap();
        let bad_git = patches_dir.join(".git");
        fs::write(&bad_git, "not a git repo").unwrap();

        let err =
            create_override("mend-recover", "retryable", vec![], vec!["--x".into()]).unwrap_err();
        assert!(!err.to_string().is_empty());

        // Previous launcher MUST be restored and failed patch_dir MUST be cleaned up!
        assert_eq!(fs::read_to_string(&user_desktop).unwrap(), original);
        assert!(
            !store::patch_dir("mend-recover/retryable").exists(),
            "failed patch_dir must be removed so retrying the same ID succeeds"
        );
        let conn = db::open().unwrap();
        assert!(
            db::get_patch(&conn, "mend-recover/retryable")
                .unwrap()
                .is_none()
        );

        // Also test recovery when no prior user launcher existed (upstream-only desktop).
        let system_data = root.path().join("system-share");
        let system_apps = system_data.join("applications");
        fs::create_dir_all(&system_apps).unwrap();
        let _xdg_dirs = EnvVarGuard::set("XDG_DATA_DIRS", &system_data);
        let sys_id = "mend-sys-recover.desktop";
        fs::write(
            system_apps.join(sys_id),
            "[Desktop Entry]\nType=Application\nName=Sys\nExec=/bin/echo sys\n",
        )
        .unwrap();
        assert!(
            create_override("mend-sys-recover", "sysfail", vec![], vec!["--y".into()]).is_err()
        );
        assert!(
            !apps.join(sys_id).exists(),
            "generated user launcher must be removed when no prior user launcher existed"
        );
        assert!(!store::patch_dir("mend-sys-recover/sysfail").exists());

        // Clear the .git obstruction -> retrying the exact same patch ID now succeeds!
        fs::remove_file(&bad_git).unwrap();
        create_override("mend-recover", "retryable", vec![], vec!["--x".into()]).unwrap();
        assert!(
            fs::read_to_string(&user_desktop)
                .unwrap()
                .contains("Exec=/bin/echo orig --x")
        );
    }

    #[test]
    fn resuming_override_or_capture_uses_fresh_user_desktop_not_stale_disabled_template() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let apps = applications_dir();
        fs::create_dir_all(&apps).unwrap();

        let desktop_id = "mend-fresh-base.desktop";
        let user_desktop = apps.join(desktop_id);
        let v1 = "[Desktop Entry]\nType=Application\nName=Custom\nExec=/bin/echo v1\n";
        let v2 = "[Desktop Entry]\nType=Application\nName=Custom\nExec=/bin/echo v2\n";
        fs::write(&user_desktop, v1).unwrap();

        // 1. Create and disable first override (leaves disabled override with v1 template in DB).
        create_override("mend-fresh-base", "first", vec![], vec!["--one".into()]).unwrap();
        set_enabled("mend-fresh-base/first", false).unwrap();
        assert_eq!(fs::read_to_string(&user_desktop).unwrap(), v1);

        // 2. While unmanaged, user edits their custom launcher to v2.
        fs::write(&user_desktop, v2).unwrap();

        // 3a. Creating a second override MUST capture v2 (not stale v1) and restore v2 on disable.
        create_override("mend-fresh-base", "second", vec![], vec!["--two".into()]).unwrap();
        assert_eq!(
            fs::read_to_string(&user_desktop).unwrap(),
            "[Desktop Entry]\nType=Application\nName=Custom\nExec=/bin/echo v2 --two\n"
        );
        set_enabled("mend-fresh-base/second", false).unwrap();
        assert_eq!(fs::read_to_string(&user_desktop).unwrap(), v2);

        // 3b. Re-enabling the old disabled first override MUST also use fresh v2 and restore v2!
        set_enabled("mend-fresh-base/first", true).unwrap();
        assert_eq!(
            fs::read_to_string(&user_desktop).unwrap(),
            "[Desktop Entry]\nType=Application\nName=Custom\nExec=/bin/echo v2 --one\n"
        );
        set_enabled("mend-fresh-base/first", false).unwrap();
        assert_eq!(fs::read_to_string(&user_desktop).unwrap(), v2);

        // 3c. Enabling capture while all overrides are disabled MUST use fresh v2 and restore v2!
        let v3 = "[Desktop Entry]\nType=Application\nName=Custom\nExec=/bin/echo v3\n";
        fs::write(&user_desktop, v3).unwrap();
        enable_desktop_capture(desktop_id).unwrap();
        assert!(
            fs::read_to_string(&user_desktop)
                .unwrap()
                .contains("launch -- /bin/echo v3")
        );
        disable_desktop_capture(desktop_id).unwrap();
        assert_eq!(fs::read_to_string(&user_desktop).unwrap(), v3);
    }

    #[test]
    fn rewrite_and_capture_use_section_aware_exec_parser_with_spaces_around_equals() {
        // Spaces around '=' in [Desktop Entry] MUST be rewritten cleanly.
        let spaced = "\
[Desktop Entry]
Type=Application
Name=Spaced
Exec = /usr/bin/app --orig %U

[Desktop Action Extra]
Name=Extra
Exec = /usr/bin/app --extra %u
";
        let rewritten =
            rewrite_desktop_content(spaced, &["A=1".into()], &["--flag".into()], None).unwrap();
        assert!(
            rewritten.contains("Exec=env A=1 /usr/bin/app --orig --flag %U\n"),
            "got:\n{rewritten}"
        );
        assert!(
            rewritten.contains("Exec=env A=1 /usr/bin/app --extra --flag %u\n"),
            "got:\n{rewritten}"
        );

        // Missing Exec in [Desktop Entry] MUST fail even when [Desktop Action] has Exec=!
        let action_only = "\
[Desktop Entry]
Type=Application
Name=NoMainExec

[Desktop Action Other]
Name=Other
Exec=/usr/bin/other
";
        assert!(rewrite_desktop_content(action_only, &[], &["--flag".into()], None).is_err());

        // Verify enable_desktop_capture also rejects action-only Exec and accepts spaced Exec =.
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let apps = applications_dir();
        fs::create_dir_all(&apps).unwrap();

        fs::write(apps.join("action-only.desktop"), action_only).unwrap();
        assert!(enable_desktop_capture("action-only").is_err());

        fs::write(apps.join("spaced-cap.desktop"), spaced).unwrap();
        enable_desktop_capture("spaced-cap").unwrap();
        let rendered = fs::read_to_string(apps.join("spaced-cap.desktop")).unwrap();
        assert!(
            rendered.contains("launch -- /usr/bin/app --orig %U\n"),
            "got:\n{rendered}"
        );
    }

    #[test]
    fn rewrite_preserves_existing_exec_argument_order_and_option_field_codes() {
        let kde_template = "\
[Desktop Entry]
Type=Application
Name=Kate
Exec=/usr/bin/kate -b -caption %c --icon %i %U
";
        let rewritten =
            rewrite_desktop_content(kde_template, &[], &["--new".into()], None).unwrap();
        assert!(
            rewritten.contains("Exec=/usr/bin/kate -b -caption %c --icon %i --new %U\n"),
            "field codes must stay with their associated options; got:\n{rewritten}"
        );

        // Without trailing file/URL placeholder, %c remains in place before appended flags.
        let no_trailing = "\
[Desktop Entry]
Type=Application
Name=Tool
Exec=/usr/bin/tool -caption %c
";
        let rewritten_no_trailing =
            rewrite_desktop_content(no_trailing, &[], &["--extra".into()], None).unwrap();
        assert!(
            rewritten_no_trailing.contains("Exec=/usr/bin/tool -caption %c --extra\n"),
            "got:\n{rewritten_no_trailing}"
        );

        // Trailing `-- %F` keeps added flags before `--`.
        let dashdash = "\
[Desktop Entry]
Type=Application
Name=Editor
Exec=/usr/bin/editor -- %F
";
        let rewritten_dashdash =
            rewrite_desktop_content(dashdash, &[], &["--flag".into()], None).unwrap();
        assert!(
            rewritten_dashdash.contains("Exec=/usr/bin/editor --flag -- %F\n"),
            "got:\n{rewritten_dashdash}"
        );

        // Option terminator `--` with operands separating it from `%F` keeps added flags before `--`.
        let with_operand = "\
[Desktop Entry]
Type=Application
Name=Search
Exec=/usr/bin/grep -i -- needle %F
";
        let rewritten_operand =
            rewrite_desktop_content(with_operand, &[], &["--flag".into()], None).unwrap();
        assert!(
            rewritten_operand.contains("Exec=/usr/bin/grep -i --flag -- needle %F\n"),
            "got:\n{rewritten_operand}"
        );

        // Option terminator `--` with operands and no trailing field code also inserts before `--`.
        let operand_no_field = "\
[Desktop Entry]
Type=Application
Name=Search
Exec=/usr/bin/grep -- needle
";
        let rewritten_no_field =
            rewrite_desktop_content(operand_no_field, &[], &["--flag".into()], None).unwrap();
        assert!(
            rewritten_no_field.contains("Exec=/usr/bin/grep --flag -- needle\n"),
            "got:\n{rewritten_no_field}"
        );
    }

    #[test]
    fn re_enabling_override_restores_launcher_on_post_write_failure_and_preserves_baseline() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let apps = applications_dir();
        fs::create_dir_all(&apps).unwrap();

        let desktop_id = "mend-reenable-recover.desktop";
        let user_desktop = apps.join(desktop_id);
        let v1 = "[Desktop Entry]\nType=Application\nName=Reenable\nExec=/bin/echo v1\n";
        let v2 = "[Desktop Entry]\nType=Application\nName=Reenable\nExec=/bin/echo v2\n";
        fs::write(&user_desktop, v1).unwrap();

        create_override(
            "mend-reenable-recover",
            "flag",
            vec![],
            vec!["--once".into()],
        )
        .unwrap();
        let id = "mend-reenable-recover/flag";
        set_enabled(id, false).unwrap();
        assert_eq!(fs::read_to_string(&user_desktop).unwrap(), v1);

        // User edits custom launcher while disabled -> re-enable must update baseline & commit.
        fs::write(&user_desktop, v2).unwrap();

        // 1. Force store::commit failure AFTER render_desktop_entry_inner writes the launcher.
        let git_dir = paths::patches_dir().join(".git");
        let git_backup = paths::patches_dir().join(".git.bak");
        fs::rename(&git_dir, &git_backup).unwrap();
        fs::write(&git_dir, "not a git repo").unwrap();

        let err = set_enabled(id, true).unwrap_err();
        assert!(!err.to_string().is_empty());
        assert_eq!(
            fs::read_to_string(&user_desktop).unwrap(),
            v2,
            "launcher must be restored to v2 after post-write commit failure"
        );

        // Restore git repo, retry enable, then disable and verify original v2 is restored!
        fs::remove_file(&git_dir).unwrap();
        fs::rename(&git_backup, &git_dir).unwrap();
        set_enabled(id, true).unwrap();
        assert_eq!(
            fs::read_to_string(&user_desktop).unwrap(),
            "[Desktop Entry]\nType=Application\nName=Reenable\nExec=/bin/echo v2 --once\n"
        );
        set_enabled(id, false).unwrap();
        assert_eq!(fs::read_to_string(&user_desktop).unwrap(), v2);

        // 2. Force DB event failure AFTER enable_desktop_override writes the launcher.
        let conn = db::open().unwrap();
        conn.execute(
            "CREATE TRIGGER fail_override_enable_event
             BEFORE INSERT ON patch_events
             WHEN NEW.action = 'enabled'
             BEGIN
                 SELECT RAISE(ABORT, 'injected enable event failure');
             END;",
            [],
        )
        .unwrap();
        let err = set_enabled(id, true).unwrap_err();
        assert!(
            err.to_string().contains("injected enable event failure"),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            fs::read_to_string(&user_desktop).unwrap(),
            v2,
            "launcher must be restored to v2 after post-write DB failure"
        );
        assert_eq!(
            db::get_patch(&conn, id).unwrap().unwrap().status,
            db::PatchStatus::Disabled
        );

        // Remove trigger, retry enable, then disable -> exact v2 restored without doubled flags!
        conn.execute("DROP TRIGGER fail_override_enable_event", [])
            .unwrap();
        set_enabled(id, true).unwrap();
        assert_eq!(
            fs::read_to_string(&user_desktop).unwrap(),
            "[Desktop Entry]\nType=Application\nName=Reenable\nExec=/bin/echo v2 --once\n"
        );
        set_enabled(id, false).unwrap();
        assert_eq!(fs::read_to_string(&user_desktop).unwrap(), v2);
    }

    #[test]
    fn legacy_capture_detection_only_matches_desktop_entry_section() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let system_data = root.path().join("system-share");
        let system_apps = system_data.join("applications");
        fs::create_dir_all(&system_apps).unwrap();
        let _xdg_dirs = EnvVarGuard::set("XDG_DATA_DIRS", &system_data);
        let apps = applications_dir();
        fs::create_dir_all(&apps).unwrap();

        let desktop_id = "mend-legacy-section.desktop";
        let system_desktop = system_apps.join(desktop_id);
        let user_desktop = apps.join(desktop_id);
        fs::write(
            &system_desktop,
            "[Desktop Entry]\nType=Application\nName=Upstream\nExec=/bin/echo upstream\n",
        )
        .unwrap();

        // Marker only inside [Desktop Action] MUST NOT be treated as a legacy capture.
        let action_marked = "\
[Desktop Entry]
Type=Application
Name=Custom
Exec=/bin/echo custom

[Desktop Action Extra]
Name=Extra
X-Mend-Capture=true
Exec=/bin/echo extra
";
        fs::write(&user_desktop, action_marked).unwrap();
        assert!(!has_legacy_capture_marker(&user_desktop));
        assert!(disable_desktop_capture(desktop_id).is_err());
        assert_eq!(fs::read_to_string(&user_desktop).unwrap(), action_marked);

        let (src, base) = capture_fresh_desktop_baseline(desktop_id, &user_desktop)
            .unwrap()
            .unwrap();
        assert_eq!(src.as_deref(), Some(user_desktop.as_path()));
        assert_eq!(base, action_marked);

        // Legacy marker inside [Desktop Entry] IS still recognized and can be disabled.
        let main_marked = "\
[Desktop Entry]
Type=Application
Name=Legacy
X-Mend-Capture=true
Exec=\"/usr/bin/mend\" launch -- /bin/echo legacy
";
        fs::write(&user_desktop, main_marked).unwrap();
        assert!(has_legacy_capture_marker(&user_desktop));
        let (src, base) = capture_fresh_desktop_baseline(desktop_id, &user_desktop)
            .unwrap()
            .unwrap();
        assert_eq!(src.as_deref(), Some(system_desktop.as_path()));
        assert!(base.contains("Exec=/bin/echo upstream"));
        disable_desktop_capture(desktop_id).unwrap();
        assert!(!user_desktop.exists());
    }

    #[test]
    fn create_override_rolls_back_db_transaction_when_event_insert_fails_leaving_retryable() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let apps = applications_dir();
        fs::create_dir_all(&apps).unwrap();

        let desktop_id = "mend-tx-retry.desktop";
        let user_desktop = apps.join(desktop_id);
        let original = "[Desktop Entry]\nType=Application\nName=Tx\nExec=/bin/echo orig\n";
        fs::write(&user_desktop, original).unwrap();

        let conn = db::open().unwrap();
        conn.execute(
            "CREATE TRIGGER fail_override_applied_event
             BEFORE INSERT ON patch_events
             WHEN NEW.action = 'applied'
             BEGIN
                 SELECT RAISE(ABORT, 'injected applied event failure');
             END;",
            [],
        )
        .unwrap();

        let err = create_override("mend-tx-retry", "retryable", vec![], vec!["--flag".into()])
            .unwrap_err();
        assert!(
            err.to_string().contains("injected applied event failure"),
            "unexpected error: {err:#}"
        );

        // Upsert and Created event must both have been rolled back atomically!
        let id = "mend-tx-retry/retryable";
        assert!(db::get_patch(&conn, id).unwrap().is_none());
        assert!(db::patch_events(&conn, id).unwrap().is_empty());
        assert!(!store::patch_dir(id).exists());
        assert_eq!(fs::read_to_string(&user_desktop).unwrap(), original);

        // Clearing the trigger allows retrying the exact same override cleanly.
        conn.execute("DROP TRIGGER fail_override_applied_event", [])
            .unwrap();
        create_override("mend-tx-retry", "retryable", vec![], vec!["--flag".into()]).unwrap();
        assert!(db::get_patch(&conn, id).unwrap().is_some());
        assert_eq!(db::patch_events(&conn, id).unwrap().len(), 2);
    }

    #[test]
    fn create_override_rollback_preserves_existing_launcher_symlink() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let apps = applications_dir();
        fs::create_dir_all(&apps).unwrap();

        let dotfiles_dir = root.path().join("dotfiles");
        fs::create_dir_all(&dotfiles_dir).unwrap();
        let real_desktop = dotfiles_dir.join("mend-link.desktop");
        let original = "[Desktop Entry]\nType=Application\nName=Linked\nExec=/bin/echo linked\n";
        fs::write(&real_desktop, original).unwrap();

        let user_desktop = apps.join("mend-link.desktop");
        std::os::unix::fs::symlink(&real_desktop, &user_desktop).unwrap();

        // Obstruct store::commit so create_override fails AFTER writing the launcher.
        let patches_dir = paths::patches_dir();
        fs::create_dir_all(&patches_dir).unwrap();
        fs::write(patches_dir.join(".git"), "not a git repo").unwrap();

        assert!(create_override("mend-link", "fail", vec![], vec!["--x".into()]).is_err());

        let meta = fs::symlink_metadata(&user_desktop).unwrap();
        assert!(
            meta.file_type().is_symlink(),
            "rollback must restore existing launcher symlink as a symlink"
        );
        assert_eq!(fs::read_link(&user_desktop).unwrap(), real_desktop);
        assert_eq!(fs::read_to_string(&real_desktop).unwrap(), original);
    }

    #[test]
    fn capture_only_refresh_rejects_upstream_dbus_activatable_while_override_rewrites() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let system_data = root.path().join("system-share");
        let system_apps = system_data.join("applications");
        fs::create_dir_all(&system_apps).unwrap();
        let _xdg_dirs = EnvVarGuard::set("XDG_DATA_DIRS", &system_data);

        let desktop_id = "mend-cap-dbus.desktop";
        let system_desktop = system_apps.join(desktop_id);
        let user_desktop = applications_dir().join(desktop_id);
        fs::write(
            &system_desktop,
            "[Desktop Entry]\nType=Application\nName=CapDbus\nExec=/bin/echo v1\n",
        )
        .unwrap();

        enable_desktop_capture(desktop_id).unwrap();
        let v1_rendered = fs::read_to_string(&user_desktop).unwrap();
        assert!(v1_rendered.contains("launch -- /bin/echo v1"));

        // Upstream switches to DBusActivatable=true -> capture-only refresh MUST reject it
        // and must NOT rewrite DBusActivatable=true to DBusActivatable=false!
        let dbus_v2 = "\
[Desktop Entry]
Type=Application
Name=CapDbus
DBusActivatable=true
Exec=/bin/echo v2
";
        fs::write(&system_desktop, dbus_v2).unwrap();
        let err = render_desktop_entry(desktop_id).unwrap_err();
        assert!(
            err.to_string().contains("DBusActivatable"),
            "unexpected error: {err:#}"
        );
        sync_all_captured_desktops().unwrap();
        let after_sync = fs::read_to_string(&user_desktop).unwrap();
        assert!(
            !after_sync.contains("DBusActivatable=false"),
            "{after_sync}"
        );
        assert_eq!(after_sync, v1_rendered);

        // Direct capture-only rewrite also rejects DBusActivatable=true.
        assert!(rewrite_desktop_content(dbus_v2, &[], &[], Some("/usr/bin/mend")).is_err());

        // Active desktop overrides STILL rewrite DBusActivatable=true -> false.
        create_override("mend-cap-dbus", "with-flag", vec![], vec!["--flag".into()]).unwrap();
        let with_override = fs::read_to_string(&user_desktop).unwrap();
        assert!(
            with_override.lines().any(|l| l == "DBusActivatable=false"),
            "active override should rewrite DBusActivatable=true to false:\n{with_override}"
        );
    }

    #[test]
    fn find_desktop_fallback_matches_parsed_executable_and_wrappers_not_substrings() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let apps = applications_dir();
        fs::create_dir_all(&apps).unwrap();

        // Entries that only contain "foo" or "/usr/bin/foo" as a substring/argument.
        let helper = apps.join("01-helper.desktop");
        fs::write(
            &helper,
            "[Desktop Entry]\nType=Application\nExec=/usr/bin/foo-helper %U\n",
        )
        .unwrap();
        let arg_only = apps.join("02-arg-only.desktop");
        fs::write(
            &arg_only,
            "[Desktop Entry]\nType=Application\nExec=/usr/bin/other --foo /usr/bin/foo\n",
        )
        .unwrap();

        // Exact executable wrapped with `env`.
        let exact = apps.join("03-exact.desktop");
        fs::write(
            &exact,
            "[Desktop Entry]\nType=Application\nExec=env -u BAD FOO=1 /usr/bin/foo --bar %U\n",
        )
        .unwrap();

        // Capture-wrapped + env-wrapped executable.
        let our_exe = std::env::current_exe().unwrap().canonicalize().unwrap();
        let captured = apps.join("04-captured.desktop");
        fs::write(
            &captured,
            format!(
                "[Desktop Entry]\nType=Application\nX-Mend-Capture=true\nExec=\"{}\" launch -- env A=1 /opt/bin/baz %U\n",
                our_exe.display()
            ),
        )
        .unwrap();

        // Flatpak-wrapped executable.
        let flatpak = apps.join("05-flatpak.desktop");
        fs::write(
            &flatpak,
            "[Desktop Entry]\nType=Application\nExec=/usr/bin/flatpak run --branch=stable --command=qux org.example.Qux %U\n",
        )
        .unwrap();

        assert_eq!(
            find_desktop("foo").unwrap(),
            ("03-exact.desktop".into(), exact.clone())
        );
        assert_eq!(
            find_desktop("/usr/bin/foo").unwrap(),
            ("03-exact.desktop".into(), exact)
        );
        assert!(find_desktop("/opt/bin/foo").is_err());
        assert!(find_desktop("fo").is_err());
        assert!(find_desktop("oth").is_err());
        assert_eq!(
            find_desktop("other").unwrap(),
            ("02-arg-only.desktop".into(), arg_only)
        );
        assert_eq!(
            find_desktop("baz").unwrap(),
            ("04-captured.desktop".into(), captured.clone())
        );
        assert_eq!(
            find_desktop("/opt/bin/baz").unwrap(),
            ("04-captured.desktop".into(), captured)
        );
        assert_eq!(
            find_desktop("qux").unwrap(),
            ("05-flatpak.desktop".into(), flatpak.clone())
        );
        assert_eq!(
            find_desktop("org.example.Qux").unwrap(),
            ("05-flatpak.desktop".into(), flatpak)
        );
        assert!(find_desktop("qu").is_err());
    }

    #[test]
    fn rewrite_inserts_flags_after_env_wrapper_and_before_app_terminator() {
        let mk_desktop = |exec: &str| format!("[Desktop Entry]\nType=Application\nExec={exec}\n");

        let env_term = rewrite_desktop_content(
            &mk_desktop("env -- /bin/echo hi %U"),
            &[],
            &["--flag".into()],
            None,
        )
        .unwrap();
        assert!(
            env_term.contains("Exec=env -- /bin/echo hi --flag %U\n"),
            "flags must not enter env options:\n{env_term}"
        );

        let env_opts_term = rewrite_desktop_content(
            &mk_desktop("env -i -u BAD FOO=1 -- /bin/echo"),
            &[],
            &["--flag".into()],
            None,
        )
        .unwrap();
        assert!(
            env_opts_term.contains("Exec=env -i -u BAD FOO=1 -- /bin/echo --flag\n"),
            "got:\n{env_opts_term}"
        );

        let app_term =
            rewrite_desktop_content(&mk_desktop("grep -- needle"), &[], &["-i".into()], None)
                .unwrap();
        assert!(
            app_term.contains("Exec=grep -i -- needle\n"),
            "flags must still precede app terminator:\n{app_term}"
        );

        let both_terms = rewrite_desktop_content(
            &mk_desktop("env -- grep -- needle %f"),
            &[],
            &["-i".into()],
            None,
        )
        .unwrap();
        assert!(
            both_terms.contains("Exec=env -- grep -i -- needle %f\n"),
            "got:\n{both_terms}"
        );

        let flatpak_terms = rewrite_desktop_content(
            &mk_desktop("flatpak run -- org.example.App -- arg %U"),
            &[],
            &["--flag".into()],
            None,
        )
        .unwrap();
        assert!(
            flatpak_terms.contains("Exec=flatpak run -- org.example.App --flag -- arg %U\n"),
            "got:\n{flatpak_terms}"
        );
    }

    #[test]
    fn enable_desktop_override_restores_meta_when_save_meta_fails_after_truncating() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let apps = applications_dir();
        fs::create_dir_all(&apps).unwrap();

        let user_desktop = apps.join("mend-meta-trunc.desktop");
        let v1 = "[Desktop Entry]\nType=Application\nName=Trunc\nExec=/bin/echo v1\n";
        let v2 = "[Desktop Entry]\nType=Application\nName=Trunc\nExec=/bin/echo v2\n";
        fs::write(&user_desktop, v1).unwrap();

        create_override("mend-meta-trunc", "flag", vec![], vec!["--once".into()]).unwrap();
        let id = "mend-meta-trunc/flag";
        set_enabled(id, false).unwrap();
        assert_eq!(fs::read_to_string(&user_desktop).unwrap(), v1);

        // Update user desktop so re-enable refreshes metadata (meta_changed == true).
        fs::write(&user_desktop, v2).unwrap();
        let meta = store::load_meta(id).unwrap();
        let meta_path = store::patch_dir(id).join("meta.toml");
        let old_meta_bytes = fs::read(&meta_path).unwrap();

        let err = enable_desktop_override_with(&meta, id, |dir, _| {
            fs::write(dir.join("meta.toml"), b"")?;
            bail!("injected save_meta failure after truncate")
        })
        .err()
        .expect("should fail when save_meta fails");
        assert!(
            format!("{err:#}").contains("injected save_meta failure after truncate"),
            "{err:#}"
        );
        assert_eq!(
            fs::read(&meta_path).unwrap(),
            old_meta_bytes,
            "rollback must restore saved meta.toml bytes even when save_meta failed after truncating"
        );
        assert_eq!(fs::read_to_string(&user_desktop).unwrap(), v2);
    }

    #[test]
    fn find_desktop_respects_xdg_shadowing_by_desktop_id_during_exec_fallback() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tempfile::tempdir().unwrap();
        let (_guard, _agent_temp) = configure_test_home(&root.path().join("mend"));
        let system_data = root.path().join("system-share");
        let system_apps = system_data.join("applications");
        fs::create_dir_all(&system_apps).unwrap();
        let _xdg_dirs = EnvVarGuard::set("XDG_DATA_DIRS", &system_data);
        let user_apps = applications_dir();
        fs::create_dir_all(&user_apps).unwrap();

        let system_shadowed = system_apps.join("shadowed.desktop");
        fs::write(
            &system_shadowed,
            "[Desktop Entry]\nType=Application\nExec=/usr/bin/target-app %U\n",
        )
        .unwrap();
        let user_shadowed = user_apps.join("shadowed.desktop");
        fs::write(
            &user_shadowed,
            "[Desktop Entry]\nType=Application\nExec=/usr/bin/different-app %U\n",
        )
        .unwrap();
        let system_only = system_apps.join("system-only.desktop");
        fs::write(
            &system_only,
            "[Desktop Entry]\nType=Application\nExec=/usr/bin/system-only-app %U\n",
        )
        .unwrap();

        // Higher-precedence user shadowed.desktop masks system shadowed.desktop.
        assert!(find_desktop("target-app").is_err());
        assert_eq!(
            find_desktop("different-app").unwrap(),
            ("shadowed.desktop".into(), user_shadowed)
        );
        // Unshadowed lower-precedence system entries continue to match.
        assert_eq!(
            find_desktop("system-only-app").unwrap(),
            ("system-only.desktop".into(), system_only)
        );
    }
}
