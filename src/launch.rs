use anyhow::{Context, Result, bail, ensure};
use std::io;
use std::path::PathBuf;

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
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|p| p.join("applications"))
        .unwrap_or_else(|| {
            if let Some(root) = std::env::var_os("MEND_HOME") {
                return PathBuf::from(root).join("applications");
            }
            crate::paths::home_dir().join(".local/share/applications")
        })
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

fn find_desktop(id: &str) -> Result<(PathBuf, String)> {
    let id = if id.ends_with(".desktop") {
        id.to_owned()
    } else {
        format!("{id}.desktop")
    };
    for dir in desktop_dirs(data_applications()) {
        let path = dir.join(&id);
        if let Ok(contents) = std::fs::read_to_string(&path) {
            return Ok((path, contents));
        }
    }
    bail!("desktop entry {id:?} not found")
}

fn desktop_exec(id: &str) -> Option<Vec<String>> {
    let (_, text) = find_desktop(id).ok()?;
    let exec = text.lines().find_map(|line| line.strip_prefix("Exec="))?;
    let args = exec_argv(exec).ok()?;
    (!args.is_empty()).then_some(args)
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
    let arg = arg.replace('%', "%%");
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
        arg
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
    let (source, contents) = find_desktop(id)?;
    let desktop_id = source
        .file_name()
        .context("desktop entry has no filename")?
        .to_string_lossy();
    let output = data_applications().join(desktop_id.as_ref());
    if output.exists() {
        bail!(
            "user desktop override already exists: {}; remove it before enabling capture",
            output.display()
        );
    }
    // TODO: move this prefix into src/patch override machinery so package reapply can refresh it.
    let binary = std::env::current_exe()?
        .canonicalize()
        .context("canonicalize mend executable")?;
    let binary = binary.to_string_lossy();
    let mut lines = Vec::new();
    let mut replaced = false;
    for line in contents.lines() {
        if line == "DBusActivatable=true" {
            println!("Skipping DBusActivatable desktop entry: Exec is not used");
            bail!("cannot enable capture for DBusActivatable entry {id:?}");
        }
        if let Some(exec) = line.strip_prefix("Exec=") {
            split_exec(exec)?;
            if !replaced {
                lines.push("X-Mend-Capture=true".to_owned());
                replaced = true;
            }
            lines.push(format!("Exec=\"{binary}\" launch -- {exec}"));
        } else {
            lines.push(line.to_owned());
        }
    }
    ensure!(replaced, "desktop entry has no Exec field");
    std::fs::create_dir_all(output.parent().context("applications path has no parent")?)?;
    std::fs::write(&output, format!("{}\n", lines.join("\n")))
        .with_context(|| format!("write {}", output.display()))?;
    println!(
        "Enabled capture: {}\nThis is a copy of the desktop entry and will not track upstream .desktop changes.",
        output.display()
    );
    Ok(())
}

pub fn capture_disable(id: &str) -> Result<()> {
    let desktop_id = if id.ends_with(".desktop") {
        id.to_owned()
    } else {
        format!("{id}.desktop")
    };
    let output = data_applications().join(desktop_id);
    let contents = std::fs::read_to_string(&output)
        .with_context(|| format!("read capture override {}", output.display()))?;
    ensure!(
        contents.lines().any(|line| line == "X-Mend-Capture=true"),
        "desktop entry is not a mend capture override: {}",
        output.display()
    );
    match std::fs::remove_file(&output) {
        Ok(()) => {
            println!("Disabled capture: {}", output.display());
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            bail!("no capture override found at {}", output.display())
        }
        Err(error) => Err(error).with_context(|| format!("remove {}", output.display())),
    }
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
}
