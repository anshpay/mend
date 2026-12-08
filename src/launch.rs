use anyhow::{Result, bail, ensure};
use std::path::{Path, PathBuf};

pub fn run(args: &[String], launch_failure_seconds: u64) -> Result<i32> {
    let argv = if args.first().is_some_and(|arg| arg == "--") {
        &args[1..]
    } else {
        args
    };
    ensure!(
        !argv.is_empty(),
        "mend launch requires a command or desktop id"
    );
    let command = if argv.len() == 1 {
        desktop_exec(&argv[0]).unwrap_or_else(|| argv.to_vec())
    } else {
        argv.to_vec()
    };
    crate::capture::run(
        &command,
        &crate::capture::Options {
            launch_failure: Some(std::time::Duration::from_secs(launch_failure_seconds)),
            runtime_reports: true,
            ignore_session_signals: true,
        },
    )
}

fn data_applications() -> PathBuf {
    crate::patch::overrides::applications_dir()
}

pub(crate) fn desktop_dirs(user_applications: PathBuf) -> Vec<PathBuf> {
    let data_dirs = std::env::var_os("XDG_DATA_DIRS")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
    std::iter::once(user_applications)
        .chain(
            std::env::split_paths(&data_dirs)
                .filter(|path| path.is_absolute())
                .map(|path| path.join("applications")),
        )
        .collect()
}

fn find_desktop_in(id: &str, dirs: &[PathBuf]) -> Result<(PathBuf, String)> {
    let id = crate::patch::overrides::normalize_desktop_id(id)?;
    for dir in dirs {
        let path = dir.join(&id);
        if let Ok(contents) = std::fs::read_to_string(&path) {
            return Ok((path, contents));
        }
    }
    bail!("desktop entry {id:?} not found")
}

#[cfg(test)]
fn find_desktop(id: &str) -> Result<(PathBuf, String)> {
    find_desktop_in(id, &desktop_dirs(data_applications()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DesktopSection {
    DesktopEntry,
    DesktopAction,
    Other,
}

/// If `raw_line` is a `[Group Header]` line, classify which desktop section it starts.
pub(crate) fn parse_desktop_section(raw_line: &str) -> Option<DesktopSection> {
    let line = raw_line.trim();
    if line.starts_with('[') && line.ends_with(']') {
        if line == "[Desktop Entry]" {
            Some(DesktopSection::DesktopEntry)
        } else if line.starts_with("[Desktop Action ") && line.len() > "[Desktop Action ]".len() {
            Some(DesktopSection::DesktopAction)
        } else {
            Some(DesktopSection::Other)
        }
    } else {
        None
    }
}

/// Parse an `Exec` key-value line, matching optional spaces around `=`.
pub(crate) fn parse_exec_line(raw_line: &str) -> Option<&str> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let (key, val) = raw_line.split_once('=')?;
    if key.trim() == "Exec" {
        Some(val.trim_start())
    } else {
        None
    }
}

/// Return the `Exec` value from the `[Desktop Entry]` section, ignoring other sections.
pub(crate) fn desktop_entry_exec(text: &str) -> Option<&str> {
    let mut section = None;
    for raw_line in text.lines() {
        if let Some(next) = parse_desktop_section(raw_line) {
            if section == Some(DesktopSection::DesktopEntry) {
                return None;
            }
            section = Some(next);
            continue;
        }
        if section == Some(DesktopSection::DesktopEntry)
            && let Some(exec) = parse_exec_line(raw_line)
        {
            return Some(exec);
        }
    }
    None
}

pub(crate) fn has_desktop_entry_capture_marker(text: &str) -> bool {
    let mut section = None;
    for raw_line in text.lines() {
        if let Some(next) = parse_desktop_section(raw_line) {
            if section == Some(DesktopSection::DesktopEntry) {
                return false;
            }
            section = Some(next);
            continue;
        }
        if section == Some(DesktopSection::DesktopEntry)
            && let Some((key, val)) = raw_line.split_once('=')
            && key.trim() == "X-Mend-Capture"
            && val.trim() == "true"
        {
            return true;
        }
    }
    false
}

pub(crate) fn unwrap_capture_wrapper(
    text: &str,
    args: Vec<String>,
    current_exe: Option<&Path>,
) -> Vec<String> {
    if args.len() > 3
        && args[1] == "launch"
        && args[2] == "--"
        && has_desktop_entry_capture_marker(text)
    {
        let arg0 = Path::new(&args[0]);
        let exe_matches = arg0.is_absolute()
            && current_exe
                .is_some_and(|exe| arg0 == exe || arg0.canonicalize().ok().as_deref() == Some(exe));
        if exe_matches {
            return args[3..].to_vec();
        }
    }
    args
}

fn desktop_exec_in(id: &str, dirs: &[PathBuf]) -> Option<Vec<String>> {
    let (_, text) = find_desktop_in(id, dirs).ok()?;
    let exec = desktop_entry_exec(&text)?;
    let args = exec_argv(exec).ok()?;
    // Avoid nesting `mend launch` inside `mend launch` when capture is enabled.
    let current_exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok());
    let args = unwrap_capture_wrapper(&text, args, current_exe.as_deref());
    (!args.is_empty()).then_some(args)
}

fn desktop_exec(id: &str) -> Option<Vec<String>> {
    desktop_exec_in(id, &desktop_dirs(data_applications()))
}

/// Decode a desktop Exec value into the argv `mend launch` runs, dropping
/// field codes and unescaping `%%`.
pub(crate) fn exec_argv(exec: &str) -> Result<Vec<String>> {
    Ok(split_exec(exec)?
        .into_iter()
        .filter(|arg| !is_field_code(arg))
        .map(|arg| arg.replace("%%", "%"))
        .collect())
}

/// Non-whitespace characters that force an Exec argument to be quoted
/// (Desktop Entry spec).
const EXEC_RESERVED: &str = "\"'\\><~|&;$*?#()`";

/// Undo desktop-entry string escapes (`\s`, `\n`, `\t`, `\r`, `\\`). Unknown
/// escapes are kept so the Exec quoting layer can still interpret them.
fn unescape_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('s') => out.push(' '),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// A bare `%x` argument expanded (or dropped) by the launcher.
pub(crate) fn is_field_code(arg: &str) -> bool {
    let mut chars = arg.chars();
    chars.next() == Some('%')
        && chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.next().is_none()
}

/// Encode one literal argument for a desktop Exec value, so that
/// `split_exec` followed by `%%` unescaping returns it unchanged.
pub(crate) fn quote_exec_arg(arg: &str) -> String {
    quote_exec_arg_raw(&arg.replace('%', "%%"))
}

/// Apply Desktop Entry Exec argument quoting and string escaping without
/// altering `%` sequences (caller is responsible for `%` vs `%%`).
pub(crate) fn quote_exec_arg_raw(arg: &str) -> String {
    let quoted = if arg.is_empty()
        || arg.contains(|c: char| c.is_whitespace() || EXEC_RESERVED.contains(c))
    {
        let mut out = String::from('"');
        for ch in arg.chars() {
            if matches!(ch, '"' | '`' | '$' | '\\') {
                out.push('\\');
            }
            out.push(ch);
        }
        out.push('"');
        out
    } else {
        arg.to_owned()
    };
    let mut out = String::with_capacity(quoted.len());
    for ch in quoted.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

/// Split a raw desktop Exec value into arguments. Field codes and `%%` are
/// left for the caller.
pub(crate) fn split_exec(text: &str) -> Result<Vec<String>> {
    let text = unescape_string(text);
    let mut args = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut escaped = false;
    let mut active = false;
    for ch in text.chars() {
        if escaped {
            word.push(ch);
            escaped = false;
            active = true;
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
                active = true;
            }
            '"' => {
                quoted = !quoted;
                active = true;
            }
            c if c.is_whitespace() && !quoted => {
                if active {
                    args.push(std::mem::take(&mut word));
                    active = false;
                }
            }
            c => {
                word.push(c);
                active = true;
            }
        }
    }
    ensure!(!quoted && !escaped, "malformed desktop Exec quoting");
    if active {
        args.push(word);
    }
    Ok(args)
}

pub fn capture_enable(id: &str) -> Result<()> {
    crate::patch::overrides::enable_desktop_capture(id)
}

pub fn capture_disable(id: &str) -> Result<()> {
    crate::patch::overrides::disable_desktop_capture(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_exec_keeps_quoted_arguments_and_field_codes() {
        assert_eq!(
            split_exec(r#"/usr/bin/example --profile "Work Space" %U"#).unwrap(),
            ["/usr/bin/example", "--profile", "Work Space", "%U"]
        );
    }

    #[test]
    fn desktop_exec_applies_string_escaping_before_argument_quoting() {
        assert_eq!(
            exec_argv(r#"example "a\\\\b" "say \\"hi\\"" "\\$HOME\\`" "" 100%% %U"#).unwrap(),
            ["example", r"a\b", "say \"hi\"", "$HOME`", "", "100%"]
        );
        assert_eq!(quote_exec_arg(r"a\b"), r#""a\\\\b""#);
        assert_eq!(quote_exec_arg("$HOME`"), r#""\\$HOME\\`""#);
        assert_eq!(quote_exec_arg("%U"), "%%U");
    }

    #[test]
    fn find_desktop_rejects_unsafe_and_empty_ids() {
        for bad in [
            "",
            "   ",
            "..",
            ".",
            "../etc/passwd",
            "/usr/share/applications/foo.desktop",
            "sub/dir",
            r"foo\bar",
            "a..b",
            ".desktop",
            "..desktop",
        ] {
            let err = find_desktop(bad).unwrap_err();
            assert!(
                err.to_string().contains("invalid desktop id")
                    || err.to_string().contains("must not be empty"),
                "expected validation error for {bad:?}, got: {err:#}"
            );
        }
    }

    #[test]
    fn desktop_entry_exec_matches_only_desktop_entry_section() {
        // Ignores Exec= in an earlier section and picks [Desktop Entry]'s Exec=.
        let before_section = "\
[Desktop Action First]
Exec=/bin/wrong

[Desktop Entry]
Type=Application
Exec=/bin/right %U

[Desktop Action Second]
Exec=/bin/also-wrong
";
        assert_eq!(desktop_entry_exec(before_section), Some("/bin/right %U"));

        // Stops when leaving [Desktop Entry]: does NOT fall through to [Desktop Action].
        let missing_main = "\
[Desktop Entry]
Type=Application
Name=NoExec

[Desktop Action Other]
Name=Other
Exec=/bin/action-only
";
        assert_eq!(desktop_entry_exec(missing_main), None);

        // Ignores Exec= outside any section and trims whitespace around '='.
        let top_level = "Exec=/bin/outside\n[Desktop Entry]\nExec = /bin/inside\n";
        assert_eq!(desktop_entry_exec(top_level), Some("/bin/inside"));
    }

    #[test]
    fn find_desktop_normalizes_whitespace_padded_ids_and_preserves_direct_fallback() {
        let root = tempfile::tempdir().unwrap();
        let apps = root.path().join("applications");
        std::fs::create_dir_all(&apps).unwrap();
        let entry_path = apps.join("padded-demo.desktop");
        std::fs::write(
            &entry_path,
            "[Desktop Entry]\nType=Application\nExec=/bin/echo ok\n",
        )
        .unwrap();
        let dirs = vec![apps];

        let (found_plain, _) = find_desktop_in("  padded-demo  ", &dirs).unwrap();
        assert_eq!(found_plain, entry_path);
        let (found_suffixed, _) = find_desktop_in(" padded-demo.desktop\t", &dirs).unwrap();
        assert_eq!(found_suffixed, entry_path);
        assert_eq!(
            desktop_exec_in("  padded-demo  ", &dirs),
            Some(vec!["/bin/echo".into(), "ok".into()])
        );

        // Unmatched direct command falls back to the original untouched argument.
        let raw_cmd = " /bin/nonexistent-cmd ".to_owned();
        let fallback = desktop_exec_in(&raw_cmd, &dirs).unwrap_or_else(|| vec![raw_cmd.clone()]);
        assert_eq!(fallback, vec![raw_cmd]);
    }

    #[test]
    fn unwrap_capture_wrapper_requires_marker_and_matching_executable() {
        let dir = tempfile::tempdir().unwrap();
        let our_bin = dir.path().join("mend");
        let vendor_dir = dir.path().join("vendor");
        std::fs::create_dir_all(&vendor_dir).unwrap();
        let vendor_bin = vendor_dir.join("mend");
        std::fs::write(&our_bin, "#!/bin/sh\n").unwrap();
        std::fs::write(&vendor_bin, "#!/bin/sh\n").unwrap();
        let our_canon = our_bin.canonicalize().unwrap();

        let captured_entry = format!(
            "[Desktop Entry]\nType=Application\nX-Mend-Capture=true\nExec=\"{}\" launch -- /bin/app --flag\n",
            our_canon.display()
        );
        let captured_args = vec![
            our_canon.to_string_lossy().into_owned(),
            "launch".into(),
            "--".into(),
            "/bin/app".into(),
            "--flag".into(),
        ];
        assert_eq!(
            unwrap_capture_wrapper(&captured_entry, captured_args.clone(), Some(&our_canon)),
            vec!["/bin/app", "--flag"]
        );

        // Missing X-Mend-Capture=true in [Desktop Entry] must NOT unwrap.
        let unmarked_entry = format!(
            "[Desktop Entry]\nType=Application\nExec=\"{}\" launch -- /bin/app --flag\n\n[Desktop Action Extra]\nX-Mend-Capture=true\nExec=/bin/other\n",
            our_canon.display()
        );
        assert_eq!(
            unwrap_capture_wrapper(&unmarked_entry, captured_args.clone(), Some(&our_canon)),
            captured_args
        );

        // Different executable whose basename happens to be "mend" must NOT unwrap,
        // even if X-Mend-Capture=true is present.
        let vendor_args = vec![
            vendor_bin.to_string_lossy().into_owned(),
            "launch".into(),
            "--".into(),
            "/bin/vendor-app".into(),
        ];
        let vendor_entry = format!(
            "[Desktop Entry]\nType=Application\nX-Mend-Capture=true\nExec=\"{}\" launch -- /bin/vendor-app\n",
            vendor_bin.display()
        );
        assert_eq!(
            unwrap_capture_wrapper(&vendor_entry, vendor_args.clone(), Some(&our_canon)),
            vendor_args
        );

        // Bare "mend" without canonical path match must NOT unwrap.
        let bare_args = vec![
            "mend".into(),
            "launch".into(),
            "--".into(),
            "/bin/vendor-app".into(),
        ];
        assert_eq!(
            unwrap_capture_wrapper(&vendor_entry, bare_args.clone(), Some(&our_canon)),
            bare_args
        );

        // Bare or relative executable name that exists in CWD and canonicalizes to
        // current_exe must STILL NOT unwrap (never resolve bare names against CWD).
        let cwd_existing = Path::new("Cargo.toml");
        assert!(
            cwd_existing.is_file(),
            "sanity check: Cargo.toml exists in project root CWD"
        );
        let cwd_canon = cwd_existing.canonicalize().unwrap();
        let cwd_entry = "[Desktop Entry]\nType=Application\nX-Mend-Capture=true\nExec=Cargo.toml launch -- /bin/app\n";
        let bare_cwd_args = vec![
            "Cargo.toml".into(),
            "launch".into(),
            "--".into(),
            "/bin/app".into(),
        ];
        assert_eq!(
            unwrap_capture_wrapper(cwd_entry, bare_cwd_args.clone(), Some(&cwd_canon)),
            bare_cwd_args
        );
        let rel_cwd_args = vec![
            "./Cargo.toml".into(),
            "launch".into(),
            "--".into(),
            "/bin/app".into(),
        ];
        assert_eq!(
            unwrap_capture_wrapper(cwd_entry, rel_cwd_args.clone(), Some(&cwd_canon)),
            rel_cwd_args
        );

        // Absolute symlink pointing to current_exe MUST still unwrap.
        let abs_link = dir.path().join("mend-link");
        std::os::unix::fs::symlink(&our_canon, &abs_link).unwrap();
        let link_args = vec![
            abs_link.to_string_lossy().into_owned(),
            "launch".into(),
            "--".into(),
            "/bin/app".into(),
            "--flag".into(),
        ];
        assert_eq!(
            unwrap_capture_wrapper(&captured_entry, link_args, Some(&our_canon)),
            vec!["/bin/app", "--flag"]
        );
    }
}
