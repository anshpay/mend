//! Crash signatures: stable keys for grouping repeated failures.

use crate::db::Source;

/// One stack frame, innermost first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Frame {
    pub module: Option<String>,
    pub function: Option<String>,
    pub module_offset: Option<u64>,
    pub address: Option<u64>,
    pub source_file: Option<String>,
    pub line: Option<u32>,
    pub build_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quality {
    Symbolized,
    Addresses,
    Coarse,
}

#[derive(Debug, Clone, Default)]
pub struct Input<'a> {
    pub source: Source,
    pub target: &'a str,
    pub reason: Option<&'a str>,
    pub frames: &'a [Frame],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub key: String,
    pub summary: String,
    pub quality: Quality,
}

// Keep this list as data: platform-specific runtime noise can be added without
// changing the selection algorithm below.
const SKIP_EXACT: &[&str] = &[
    "raise",
    "abort",
    "__assert_fail",
    "__GI___assert_fail",
    "__GI_abort",
    "__GI_raise",
    "__GI___sigaction",
    "__pthread_kill_implementation",
    "pthread_kill",
    "__pthread_kill",
    "__restore_rt",
    "__kernel_rt_sigreturn",
    "CrashpadSignalHandler",
    "google_breakpad::ExceptionHandler::SignalHandler",
];
const SKIP_PREFIX: &[&str] = &[
    "__GI_",
    "__libc_",
    "std::panicking::",
    "std::sys::",
    "std::rt::",
    "__gnu_cxx::__verbose_terminate_handler",
    "__cxxabiv1::__terminate",
    "__cxa_throw",
    "__cxa_begin_catch",
    "__cxa_rethrow",
    "std::terminate",
    "std::__terminate",
    "__gxx_personality_v0",
    "crashpad::",
    "google_breakpad::",
    "__restore",
    "__kernel_",
];
const SKIP_MODULES: &[&str] = &["linux-vdso.so", "linux-gate.so", "libcrashpad_handler"];

fn meaningful(frame: &Frame) -> bool {
    if frame
        .module
        .as_deref()
        .is_some_and(|m| SKIP_MODULES.iter().any(|s| m.starts_with(s)))
    {
        return false;
    }
    if let Some(function) = frame.function.as_deref() {
        if function == "??"
            || SKIP_EXACT.contains(&function)
            || SKIP_PREFIX.iter().any(|p| function.starts_with(p))
        {
            return false;
        }
        if function.contains("signal_trampoline")
            || function.contains("_start") && frame.module.is_none()
        {
            return false;
        }
    }
    frame.function.is_some() || frame.module_offset.is_some()
}

/// Desktop/launcher prefixes whose systemd units carry ephemeral per-launch
/// PID, timestamp, or random hex suffixes.
const EPHEMERAL_UNIT_PREFIXES: &[&str] = &["app-", "app@", "flatpak-", "snap.", "omarchy-browser-"];

/// Parses an AppImage FUSE mount path (`<tmpdir>/.mount_<prefix><6chars>/<relpath>`)
/// into `(mount_root, app_prefix, relpath)`.
///
/// AppImage type2-runtime creates mount dirs via `mkdtemp(".mount_<prefix>XXXXXX")`.
/// Returns `None` when the mount name is too short or does not end in a 6-byte
/// ASCII mkdtemp suffix, preserving the original target instead of colliding.
pub(crate) fn parse_appimage_path(path: &str) -> Option<(&str, &str, &str)> {
    if !path.starts_with('/') {
        return None;
    }
    let marker = "/.mount_";
    let marker_idx = path.find(marker)?;
    let after_marker = &path[marker_idx + marker.len()..];
    let (raw_name, relpath) = after_marker.split_once('/')?;
    if relpath.is_empty() || raw_name.len() <= 6 {
        return None;
    }
    let suffix = raw_name.as_bytes().get(raw_name.len() - 6..)?;
    if !suffix
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return None;
    }
    let app_prefix = &raw_name[..raw_name.len() - 6];
    let mount_root = &path[..marker_idx + marker.len() + raw_name.len()];
    Some((mount_root, app_prefix, relpath))
}

/// Normalizes ephemeral per-launch suffixes so repeated failures of the same
/// app or desktop unit collapse into one crash group:
/// - AppImage FUSE mounts (`/tmp/.mount_T3-CodEFPELk/t3code` -> `appimage:T3-Cod/t3code`)
/// - Ephemeral desktop/launcher unit suffixes (`app-org.chromium.Chromium-3054729.scope`
///   -> `app-org.chromium.Chromium.scope`, `app-firefox@<hex-uuid>.service` -> `app-firefox.service`)
pub fn normalize_target(source: Source, target: &str) -> String {
    match source {
        Source::Coredump => {
            if let Some((_, app_prefix, relpath)) = parse_appimage_path(target) {
                return format!("appimage:{app_prefix}/{relpath}");
            }
            target.to_owned()
        }
        Source::Unit | Source::Oomd => normalize_unit_name(target),
        _ => target.to_owned(),
    }
}

fn is_hex_instance_token(token: &str) -> bool {
    token.len() >= 8
        && token.bytes().all(|b| b.is_ascii_hexdigit())
        && token.bytes().any(|b| b.is_ascii_digit())
}

fn normalize_unit_name(unit: &str) -> String {
    if !EPHEMERAL_UNIT_PREFIXES.iter().any(|p| unit.starts_with(p)) {
        return unit.to_owned();
    }
    if let Some(stem) = unit.strip_suffix(".scope") {
        if let Some((prefix, suffix)) = stem.rsplit_once('-')
            && !prefix.is_empty()
            && ((!suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
                || is_hex_instance_token(suffix))
        {
            return format!("{prefix}.scope");
        }
        return unit.to_owned();
    }
    if let Some(stem) = unit.strip_suffix(".service") {
        if let Some((prefix, suffix)) = stem.rsplit_once('@')
            && !prefix.is_empty()
            && is_hex_instance_token(suffix)
        {
            return format!("{prefix}.service");
        }
        if let Some((prefix, suffix)) = stem.rsplit_once('-')
            && !prefix.is_empty()
            && is_hex_instance_token(suffix)
        {
            return format!("{prefix}.service");
        }
    }
    unit.to_owned()
}

pub fn compute(input: &Input<'_>) -> Signature {
    let target = normalize_target(input.source, input.target);
    let reason = input.reason.unwrap_or("-");
    let picked: Vec<_> = input
        .frames
        .iter()
        .filter(|f| meaningful(f))
        .take(5)
        .collect();
    if picked.is_empty() {
        // Preserve Phase 1's exact coarse key and summary behavior.
        let material = format!("v1\0{}\0{target}\0{reason}", input.source);
        return Signature {
            key: crate::util::sha256_bytes(material.as_bytes()),
            summary: format!("{reason} in {}", basename(&target)),
            quality: Quality::Coarse,
        };
    }
    let symbolized = picked.iter().any(|f| f.function.is_some());
    let mut material = format!("v2\0{}\0{target}\0{reason}", input.source);
    for frame in &picked {
        material.push('\0');
        if let Some(function) = frame.function.as_deref() {
            material.push_str(frame.module.as_deref().unwrap_or("?"));
            material.push('\0');
            material.push_str(function);
        } else {
            material.push_str(frame.module.as_deref().unwrap_or("?"));
            material.push('@');
            material.push_str(&frame.module_offset.unwrap_or_default().to_string());
        }
    }
    let head = picked
        .iter()
        .find_map(|f| f.function.as_deref())
        .unwrap_or_else(|| picked[0].module.as_deref().unwrap_or("unknown module"));
    Signature {
        key: crate::util::sha256_bytes(material.as_bytes()),
        summary: format!("{reason} in {head}"),
        quality: if symbolized {
            Quality::Symbolized
        } else {
            Quality::Addresses
        },
    }
}

fn basename(target: &str) -> &str {
    target.rsplit('/').next().unwrap_or(target)
}

/// Parse Python tracebacks and Node/V8 error stacks into innermost-first frames.
pub fn parse_text_stack(text: &str) -> (Vec<Frame>, Option<String>) {
    let mut frames = Vec::new();
    let mut reason = None;
    let lines: Vec<_> = text.lines().collect();
    let is_python = text.contains("Traceback (most recent call last):");
    for line in &lines {
        let trimmed = line.trim();
        if trimmed.starts_with("File \"")
            && let Some((file, line_no)) = parse_python_location(trimmed)
        {
            let function = trimmed
                .rsplit_once(" in ")
                .map(|(_, f)| f.trim_end_matches('"').to_owned());
            frames.push(Frame {
                module: Some(base_name(&file)),
                function,
                source_file: Some(file),
                line: Some(line_no),
                ..Frame::default()
            });
        } else if let Some(rest) = trimmed.strip_prefix("at ")
            && let Some((function, location)) = rest
                .rsplit_once(" (")
                .and_then(|(f, l)| l.strip_suffix(')').map(|l| (f, l)))
                .or_else(|| rest.rsplit_once('@'))
                .or(Some(("", rest)))
            && let Some((file, line_no)) = parse_js_location(location)
        {
            frames.push(Frame {
                module: Some(base_name(&file)),
                function: (!function.is_empty() && function != "<anonymous>")
                    .then(|| function.to_owned()),
                source_file: Some(file),
                line: Some(line_no),
                ..Frame::default()
            });
        }
    }
    for line in &lines {
        let s = line.trim();
        if s.is_empty()
            || s.starts_with("Traceback (most recent call last):")
            || s.starts_with("File \"")
            || s.starts_with("at ")
        {
            continue;
        }
        if let Some((kind, _)) = s.split_once(':')
            && (kind.ends_with("Error")
                || kind.ends_with("Exception")
                || kind.ends_with("Fault")
                || kind == "SystemExit"
                || kind == "KeyboardInterrupt")
        {
            reason = Some(kind.to_owned());
            break;
        }
    }
    if is_python {
        frames.reverse();
    }
    (frames, reason)
}

fn parse_python_location(line: &str) -> Option<(String, u32)> {
    let rest = line.strip_prefix("File \"")?;
    let (file, tail) = rest.split_once("\", line ")?;
    let number = tail
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    Some((file.to_owned(), number))
}
fn base_name(path: &str) -> String {
    path.rsplit(['/', '\\']).next().unwrap_or(path).to_owned()
}
fn parse_js_location(location: &str) -> Option<(String, u32)> {
    let (before_column, column_or_line) = location.rsplit_once(':')?;
    if column_or_line.parse::<u32>().is_ok()
        && let Some((file, line)) = before_column.rsplit_once(':')
        && let Ok(line) = line.parse::<u32>()
    {
        return Some((file.to_owned(), line));
    }
    Some((before_column.to_owned(), column_or_line.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn coarse_signature_is_unchanged_without_frames() {
        let a = Input {
            source: Source::Coredump,
            target: "/usr/bin/foo",
            reason: Some("SIGSEGV"),
            frames: &[],
        };
        let b = Input {
            reason: Some("SIGABRT"),
            ..a.clone()
        };
        assert_eq!(compute(&a), compute(&a));
        assert_ne!(compute(&a).key, compute(&b).key);
        assert_eq!(compute(&a).summary, "SIGSEGV in foo");
        assert_eq!(compute(&a).quality, Quality::Coarse);
    }
    #[test]
    fn skips_runtime_frames_and_uses_five_symbols() {
        let frames = [
            Frame {
                function: Some("raise".into()),
                ..Frame::default()
            },
            Frame {
                module: Some("libgtk.so".into()),
                function: Some("gtk_widget_snapshot".into()),
                ..Frame::default()
            },
        ];
        let sig = compute(&Input {
            source: Source::Coredump,
            target: "gtk",
            reason: Some("SIGSEGV"),
            frames: &frames,
        });
        assert_eq!(sig.summary, "SIGSEGV in gtk_widget_snapshot");
        assert_eq!(sig.quality, Quality::Symbolized);
    }
    #[test]
    fn address_signatures_use_module_offsets_not_aslr_addresses() {
        let first = [Frame {
            module: Some("libfoo.so".into()),
            module_offset: Some(0x123),
            address: Some(0x7f00123),
            ..Frame::default()
        }];
        let second = [Frame {
            address: Some(0x7f99123),
            ..first[0].clone()
        }];
        let a = Input {
            source: Source::Crashpad,
            target: "foo",
            reason: Some("SIGSEGV"),
            frames: &first,
        };
        let b = Input {
            frames: &second,
            ..a.clone()
        };
        assert_eq!(compute(&a).quality, Quality::Addresses);
        assert_eq!(compute(&a).key, compute(&b).key);
    }
    #[test]
    fn parses_python_and_node_stacks() {
        let python = "Traceback (most recent call last):\n  File \"/tmp/app.py\", line 8, in render\n    crash()\nSegmentationFault: broken";
        let (frames, reason) = parse_text_stack(python);
        assert_eq!(frames[0].function.as_deref(), Some("render"));
        assert_eq!(reason.as_deref(), Some("SegmentationFault"));
        let node = "TypeError: bad\n    at draw (/app/main.js:12:4)\n    at Object.<anonymous> (/app/main.js:20:1)";
        let (frames, reason) = parse_text_stack(node);
        assert_eq!(frames[0].function.as_deref(), Some("draw"));
        assert_eq!(frames[0].source_file.as_deref(), Some("/app/main.js"));
        assert_eq!(frames[0].line, Some(12));
        assert_eq!(reason.as_deref(), Some("TypeError"));
    }

    #[test]
    fn normalizes_appimage_mounts_and_instance_suffixed_units() {
        let a = compute(&Input {
            source: Source::Coredump,
            target: "/tmp/.mount_T3-CodEFPELk/t3code",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let b = compute(&Input {
            source: Source::Coredump,
            target: "/tmp/.mount_T3-CodcHBach/t3code",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let other = compute(&Input {
            source: Source::Coredump,
            target: "/tmp/.mount_Cursor123456/t3code",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        assert_eq!(a.key, b.key);
        assert_eq!(a.summary, "SIGSEGV in t3code");
        assert_ne!(a.key, other.key);

        assert_eq!(
            normalize_target(Source::Oomd, "app-org.chromium.Chromium-3054729.scope"),
            "app-org.chromium.Chromium.scope"
        );
        assert_eq!(
            normalize_target(Source::Oomd, "app-Hyprland-gtk\\x2dlaunch-6c42b6a3.scope"),
            "app-Hyprland-gtk\\x2dlaunch.scope"
        );
        assert_eq!(
            normalize_target(Source::Unit, "app-firefox@1a2b3c4d5e6f7890.service"),
            "app-firefox.service"
        );
        assert_eq!(
            normalize_target(Source::Unit, "omarchy-browser-1797999325012929068.service"),
            "omarchy-browser.service"
        );
        // Persistent non-ephemeral names and short/malformed mount dirs stay intact.
        assert_eq!(
            normalize_target(Source::Unit, "app-plank\\x2dreloaded@autostart.service"),
            "app-plank\\x2dreloaded@autostart.service"
        );
        assert_eq!(
            normalize_target(Source::Unit, "worker@12345678.service"),
            "worker@12345678.service"
        );
        assert_eq!(
            normalize_target(Source::Unit, "worker-2.service"),
            "worker-2.service"
        );
        assert_eq!(
            normalize_target(Source::Coredump, "/tmp/.mount_short/AppRun"),
            "/tmp/.mount_short/AppRun"
        );
        assert_eq!(
            normalize_target(Source::Coredump, "/custom/tmp/.mount_Obsidi1a2b3c/AppRun"),
            "appimage:Obsidi/AppRun"
        );
    }
}
