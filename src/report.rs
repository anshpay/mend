//! Generate redacted, self-contained upstream issue reports in Markdown.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::Connection;
use serde_json::Value;

use crate::agent::redact::redact;
use crate::db::{Crash, DiagnosisRow, PatchRow, Source};

const MAX_BACKTRACE_LINES: usize = 120;

pub fn run(crash_id: i64, output_path: Option<&Path>) -> Result<()> {
    let markdown = generate_markdown(crash_id)?;
    if let Some(path) = output_path {
        fs::write(path, &markdown)
            .with_context(|| format!("write report to {}", path.display()))?;
    } else {
        print!("{markdown}");
    }
    Ok(())
}

pub fn generate_markdown(crash_id: i64) -> Result<String> {
    let conn = crate::db::open()?;
    generate_markdown_from(
        &conn,
        &crate::paths::bundles_dir(),
        &crate::paths::patches_dir(),
        crash_id,
    )
}

fn generate_markdown_from(
    conn: &Connection,
    bundles_dir: &Path,
    patches_dir: &Path,
    crash_id: i64,
) -> Result<String> {
    let crash = crate::db::get_crash(conn, crash_id)?
        .with_context(|| format!("crash #{crash_id} not found"))?;
    let bundle_dir = bundles_dir.join(crash_id.to_string());
    let mut diagnosis = crate::db::get_diagnosis(conn, crash_id)?;
    if let Some(row) = diagnosis.as_ref()
        && row.outcome.as_deref() == Some("launched")
        && row.status.is_none()
        && row.json.is_none()
        && crate::agent::try_import_valid_diagnosis(conn, crash_id, &row.agent, &bundle_dir)?
    {
        diagnosis = crate::db::get_diagnosis(conn, crash_id)?;
    }
    let patches = crate::db::patches_for_crash(conn, crash_id)?;

    let crash_md = fs::read_to_string(bundle_dir.join("crash.md")).ok();
    let (diagnosis, diagnosis_json) = crate::db::resolve_diagnosis(diagnosis, &bundle_dir);

    let mut out = String::new();
    let reason = crash_reason(&crash);
    let _ = writeln!(
        out,
        "# Bug report: {} ({})\n",
        single_line(&redact(&crash.program)),
        single_line(&redact(&reason))
    );

    write_environment_table(&mut out, &crash, &reason);
    write_diagnosis_section(&mut out, diagnosis.as_ref(), diagnosis_json.as_ref());
    write_backtrace_section(&mut out, &crash, crash_md.as_deref());
    write_fix_section(&mut out, &patches, patches_dir, diagnosis_json.as_ref());

    if out.ends_with('\n') {
        Ok(out)
    } else {
        out.push('\n');
        Ok(out)
    }
}

fn crash_reason(crash: &Crash) -> String {
    if let Some(signal) = crash.signal.as_deref().filter(|s| !s.is_empty()) {
        signal.to_owned()
    } else if let Some(code) = crash.exit_code {
        format!("exit {code}")
    } else {
        crash.source.to_string()
    }
}

fn write_environment_table(out: &mut String, crash: &Crash, reason: &str) {
    out.push_str("## Environment\n\n");
    out.push_str("| Field | Value |\n|---|---|\n");
    let rows = [
        ("Crash ID", format!("#{}", crash.id)),
        ("Program", crash.program.clone()),
        (
            "Executable",
            crash.exe.clone().unwrap_or_else(|| "unknown".into()),
        ),
        (
            "Package",
            crash.package.clone().unwrap_or_else(|| "unknown".into()),
        ),
        (
            "Version",
            crash.version.clone().unwrap_or_else(|| "unknown".into()),
        ),
        ("Source", crash.source.to_string()),
        ("Signal / Exit", reason.to_owned()),
        ("Time", crate::util::format_unix(crash.time)),
        ("OS", detect_os()),
        ("Kernel / Arch", detect_kernel_arch()),
    ];
    for (field, value) in rows {
        let redacted = redact(&value);
        let _ = writeln!(
            out,
            "| {} | {} |",
            markdown_cell(field),
            markdown_cell(&redacted)
        );
    }
    out.push('\n');
}

fn write_diagnosis_section(out: &mut String, row: Option<&DiagnosisRow>, json: Option<&Value>) {
    out.push_str("## Diagnosis\n\n");
    if row.is_none() && json.is_none() {
        out.push_str("No diagnosis recorded for this crash.\n\n");
        return;
    }

    let summary = row
        .and_then(|r| r.summary.as_deref())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| json_str(json, "/summary"));
    let status = row
        .and_then(|r| r.status.as_deref().or(r.outcome.as_deref()))
        .filter(|s| !s.trim().is_empty())
        .or_else(|| json_str(json, "/status"));
    let classification = row
        .and_then(|r| r.classification.as_deref())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| json_str(json, "/classification"));
    let confidence = row.and_then(|r| r.confidence).or_else(|| {
        json.and_then(|v| v.pointer("/root_cause/confidence"))
            .and_then(Value::as_f64)
    });
    let fix_level = row
        .and_then(|r| r.fix_level.as_deref())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| json_str(json, "/fix/ladder_level"));

    if let Some(summary) = summary {
        let _ = writeln!(out, "- **Summary**: {}", redact(summary.trim()));
    }
    if let Some(status) = status {
        let _ = writeln!(out, "- **Status**: `{}`", redact(status));
    }
    if let Some(classification) = classification {
        let _ = writeln!(out, "- **Classification**: `{}`", redact(classification));
    }
    if let Some(confidence) = confidence {
        let _ = writeln!(out, "- **Confidence**: {confidence:.2}");
    }
    if let Some(fix_level) = fix_level {
        let _ = writeln!(out, "- **Suggested fix level**: `{}`", redact(fix_level));
    }

    if let Some(statement) = json_str(json, "/root_cause/statement") {
        out.push_str("\n### Root Cause\n\n");
        let _ = writeln!(out, "{}", redact(statement));
    }

    if let Some(evidence) = json
        .and_then(|v| v.pointer("/root_cause/evidence_for"))
        .and_then(Value::as_array)
    {
        let items: Vec<&str> = evidence
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !items.is_empty() {
            out.push_str("\n**Supporting evidence:**\n\n");
            for item in items {
                let _ = writeln!(out, "- {}", redact(item));
            }
        }
    }

    if let Some(repro_details) = json_str(json, "/reproduction/details") {
        let repro_status = redact(json_str(json, "/reproduction/status").unwrap_or("unknown"));
        let _ = writeln!(
            out,
            "\n**Reproduction ({repro_status}):** {}",
            redact(repro_details)
        );
    }

    out.push('\n');
}

fn write_backtrace_section(out: &mut String, crash: &Crash, crash_md: Option<&str>) {
    out.push_str("## Backtrace / Traceback\n\n");
    if let Some(md) = crash_md
        && let Some((excerpt, is_stderr)) = extract_backtrace_excerpt(md)
    {
        let bounded = bound_lines(&excerpt, MAX_BACKTRACE_LINES, is_stderr);
        let redacted = redact(&bounded);
        out.push_str(&crate::util::fenced(&redacted, "text"));
        out.push('\n');
        return;
    }

    if crash.source == Source::Wrapper
        && let Some(path) = crash.bundle_path.as_deref()
        && let Ok(text) = fs::read_to_string(path)
    {
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            let bounded = bound_lines(trimmed, MAX_BACKTRACE_LINES, true);
            let redacted = redact(&bounded);
            out.push_str(&crate::util::fenced(&redacted, "text"));
            out.push('\n');
            return;
        }
    }

    out.push_str("No backtrace or traceback available in the crash bundle.\n\n");
}

fn write_fix_section(
    out: &mut String,
    patches: &[PatchRow],
    patches_dir: &Path,
    diagnosis_json: Option<&Value>,
) {
    out.push_str("## Proposed / Applied Fix\n\n");
    if !patches.is_empty() {
        for patch in patches {
            let _ = writeln!(
                out,
                "### Patch `{}` ({}, {})\n",
                redact(&patch.id),
                patch.kind,
                patch.status
            );
            if is_safe_patch_id(&patch.id) {
                let dir = patches_dir.join(&patch.id);
                if let Ok(solve) = fs::read_to_string(dir.join("solve.md")) {
                    let solve = solve.trim();
                    if !solve.is_empty() {
                        out.push_str(&redact(solve));
                        out.push_str("\n\n");
                    }
                }
                if let Ok(diff) = fs::read_to_string(dir.join("diff")) {
                    let diff = diff.trim();
                    if !diff.is_empty() {
                        out.push_str("#### Diff\n\n");
                        out.push_str(&crate::util::fenced(&redact(diff), "diff"));
                        out.push('\n');
                    }
                }
            }
        }
        return;
    }

    if let Some(intent) = json_str(diagnosis_json, "/fix/intent") {
        let level = redact(json_str(diagnosis_json, "/fix/ladder_level").unwrap_or("unspecified"));
        let target = json_str(diagnosis_json, "/fix/target");
        let _ = writeln!(out, "- **Planned fix level**: `{level}`");
        let _ = writeln!(out, "- **Intent**: {}", redact(intent));
        if let Some(target) = target {
            let _ = writeln!(out, "- **Target**: `{}`", redact(target));
        }
        if let Some(steps) = diagnosis_json
            .and_then(|v| v.pointer("/fix/verification"))
            .and_then(Value::as_array)
        {
            let items: Vec<&str> = steps
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !items.is_empty() {
                out.push_str("\n**Verification:**\n\n");
                for step in items {
                    let _ = writeln!(out, "- {}", redact(step));
                }
            }
        }
        out.push('\n');
        return;
    }

    out.push_str("No patch or fix plan is currently linked to this crash.\n");
}

/// Extract the best backtrace/traceback (or stderr fallback) section from `crash.md`.
/// Returns `(unwrapped_text, is_stderr_tail)`.
fn extract_backtrace_excerpt(crash_md: &str) -> Option<(String, bool)> {
    let mut sections: Vec<(String, String)> = Vec::new();
    let mut current_heading: Option<String> = None;
    let mut current_lines: Vec<&str> = Vec::new();
    let mut open_fence: Option<usize> = None;

    for line in crash_md.lines() {
        if let Some(fence_len) = open_fence {
            if is_closing_fence(line, fence_len) {
                open_fence = None;
            }
            if current_heading.is_some() {
                current_lines.push(line);
            }
            continue;
        }
        if let Some(fence_len) = opening_fence_len(line) {
            open_fence = Some(fence_len);
            if current_heading.is_some() {
                current_lines.push(line);
            }
            continue;
        }
        if let Some(heading) = line.strip_prefix("## ") {
            if let Some(prev) = current_heading.take() {
                sections.push((prev, current_lines.join("\n")));
                current_lines.clear();
            }
            current_heading = Some(heading.trim().to_owned());
        } else if current_heading.is_some() {
            current_lines.push(line);
        }
    }
    if let Some(prev) = current_heading {
        sections.push((prev, current_lines.join("\n")));
    }

    let find_matching = |needle: &str| -> Option<String> {
        sections.iter().find_map(|(heading, body)| {
            if heading.to_ascii_lowercase().contains(needle) {
                let unwrapped = unwrap_fences(body);
                let trimmed = unwrapped.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            }
            None
        })
    };

    if let Some(text) = find_matching("backtrace") {
        return Some((text, false));
    }
    if let Some(text) = find_matching("traceback") {
        return Some((text, false));
    }
    if let Some(text) = find_matching("captured stderr") {
        return Some((text, true));
    }
    None
}

/// Remove outer markdown fence markers while keeping inner content verbatim so
/// the caller can safely re-fence everything once with `crate::util::fenced`.
fn unwrap_fences(section_body: &str) -> String {
    let mut out = Vec::new();
    let mut open_fence: Option<usize> = None;
    for line in section_body.lines() {
        if let Some(fence_len) = open_fence {
            if is_closing_fence(line, fence_len) {
                open_fence = None;
            } else {
                out.push(line);
            }
        } else if let Some(fence_len) = opening_fence_len(line) {
            open_fence = Some(fence_len);
        } else {
            out.push(line);
        }
    }
    out.join("\n")
}

fn opening_fence_len(line: &str) -> Option<usize> {
    let trimmed = line.trim_start();
    let ticks = trimmed.bytes().take_while(|&b| b == b'`').count();
    if ticks >= 3 && !trimmed[ticks..].contains('`') {
        Some(ticks)
    } else {
        None
    }
}

fn is_closing_fence(line: &str, open_len: usize) -> bool {
    let trimmed = line.trim();
    trimmed.len() >= open_len && trimmed.bytes().all(|b| b == b'`')
}

fn bound_lines(text: &str, max_lines: usize, keep_tail: bool) -> String {
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() <= max_lines {
        return text.to_owned();
    }
    let omitted = lines.len() - max_lines;
    if keep_tail {
        format!(
            "[truncated: first {omitted} lines omitted]\n{}",
            lines[omitted..].join("\n")
        )
    } else {
        format!(
            "{}\n[truncated: {omitted} more lines omitted]",
            lines[..max_lines].join("\n")
        )
    }
}

fn json_str<'a>(value: Option<&'a Value>, pointer: &str) -> Option<&'a str> {
    value
        .and_then(|v| v.pointer(pointer))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn is_safe_patch_id(id: &str) -> bool {
    let mut parts = id.split('/');
    let valid = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    parts.next().is_some_and(valid) && parts.next().is_some_and(valid) && parts.next().is_none()
}

fn single_line(value: &str) -> String {
    value
        .chars()
        .map(|c| if matches!(c, '\n' | '\r') { ' ' } else { c })
        .collect()
}

fn markdown_cell(value: &str) -> String {
    value
        .replace('`', "&#96;")
        .replace('|', "\\|")
        .replace('\r', "&#13;")
        .replace('\n', "&#10;")
}

fn detect_os() -> String {
    if let Ok(content) = fs::read_to_string("/etc/os-release") {
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                let cleaned = rest.trim().trim_matches('"').trim_matches('\'');
                if !cleaned.is_empty() {
                    return cleaned.to_owned();
                }
            }
        }
    }
    std::env::consts::OS.to_owned()
}

fn detect_kernel_arch() -> String {
    let arch = std::env::consts::ARCH;
    if let Ok(release) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        let release = release.trim();
        if !release.is_empty() {
            return format!("Linux {release} ({arch})");
        }
    }
    format!("{} ({arch})", std::env::consts::OS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{DiagnosisResult, PatchKind, PatchStatus};

    #[test]
    fn generates_complete_redacted_upstream_report() {
        let tmp = tempfile::tempdir().unwrap();
        let conn = crate::db::open_at(&tmp.path().join("mend.db")).unwrap();
        let bundles_dir = tmp.path().join("bundles");
        let patches_dir = tmp.path().join("patches");

        let crash_id = crate::db::insert_crash(
            &conn,
            &Crash {
                time: 1_700_000_000,
                source: Source::Coredump,
                program: "viewer".into(),
                exe: Some("/usr/bin/viewer".into()),
                pid: Some(4242),
                signal: Some("SIGSEGV".into()),
                package: Some("viewer-pkg".into()),
                version: Some("2.1.0-1".into()),
                ..Default::default()
            },
        )
        .unwrap();

        let diag_json = serde_json::json!({
            "schema_version": 1,
            "classification": "null_deref",
            "status": "diagnosed",
            "summary": "Null pointer dereference when parsing empty config with API_KEY=supersecretvalue123",
            "root_cause": {
                "statement": "parse_header() dereferences ctx->header without checking for NULL after token=ghp_1234567890abcdef1234",
                "confidence": 0.92,
                "evidence_for": ["Frame #0 crashes at header.c:42", "Authorization: Bearer leak-me-now"],
                "evidence_against": [],
                "unknowns": []
            },
            "reproduction": {
                "status": "reproduced",
                "details": "Run viewer --empty-config"
            },
            "recurrence": {"status": "recurring", "count": 3, "first_seen": 1, "last_seen": 2},
            "data_loss": {"status": "none", "details": ""},
            "checks": [],
            "fix": {
                "ladder_level": "file_patch",
                "intent": "Guard against NULL header",
                "target": "/usr/share/viewer/init.js",
                "verification": ["viewer --empty-config"]
            },
            "limitations": []
        })
        .to_string();

        crate::db::store_diagnosis(
            &conn,
            &DiagnosisResult {
                crash_id,
                agent: "claude",
                summary: "Null pointer dereference when parsing empty config with API_KEY=supersecretvalue123",
                status: "diagnosed",
                confidence: 0.92,
                classification: "null_deref",
                fix_level: "file_patch",
                json: &diag_json,
            },
        )
        .unwrap();

        let bundle = bundles_dir.join(crash_id.to_string());
        fs::create_dir_all(&bundle).unwrap();
        fs::write(bundle.join("diagnosis.json"), &diag_json).unwrap();
        fs::write(
            bundle.join("crash.md"),
            "# Crash #1\n\n\
             ## Journal (untrusted evidence)\n\n\
             some journal\n\n\
             ## Backtrace (untrusted evidence)\n\n\
             ````text\n\
             Reason: SIGSEGV\n\
             crashing thread:\n\
               #0 parse_header [viewer+0x10] (header.c:42)\n\
               arg password=hunter2 secret=sk-1234567890abcdef1234\n\
               tricky ``` backticks inside trace\n\
             ````\n\n\
             ## Recurrence\n\n\
             count: 3\n",
        )
        .unwrap();

        crate::db::upsert_patch(
            &conn,
            &PatchRow {
                id: "viewer-pkg/null-guard".into(),
                package: "viewer-pkg".into(),
                kind: PatchKind::File,
                status: PatchStatus::Active,
                created: 1_700_000_050,
                order: 1_700_000_050,
                crash_id: Some(crash_id),
            },
        )
        .unwrap();
        let patch_dir = patches_dir.join("viewer-pkg/null-guard");
        fs::create_dir_all(&patch_dir).unwrap();
        fs::write(
            patch_dir.join("solve.md"),
            "Check `ctx.header` before reading fields (tested without Cookie: session-secret-999).\n",
        )
        .unwrap();
        fs::write(
            patch_dir.join("diff"),
            "--- a/usr/share/viewer/init.js\n\
             +++ b/usr/share/viewer/init.js\n\
             @@ -1,2 +1,3 @@\n\
             +if (!ctx.header) return;\n\
              use(ctx.header);\n",
        )
        .unwrap();

        let md = generate_markdown_from(&conn, &bundles_dir, &patches_dir, crash_id).unwrap();

        // Title & Environment table
        assert!(md.starts_with("# Bug report: viewer (SIGSEGV)\n"));
        assert!(md.contains("| Package | viewer-pkg |"));
        assert!(md.contains("| Version | 2.1.0-1 |"));
        assert!(md.contains("| Source | coredump |"));
        assert!(md.contains("| Time | 2023-11-14 22:13:20Z |"));

        // Diagnosis section
        assert!(md.contains("## Diagnosis"));
        assert!(md.contains("`null_deref`"));
        assert!(md.contains("0.92"));
        assert!(md.contains("### Root Cause"));
        assert!(md.contains("parse_header() dereferences ctx->header"));
        assert!(md.contains("Run viewer --empty-config"));

        // Backtrace section safely fenced despite embedded triple backticks
        assert!(md.contains("## Backtrace / Traceback"));
        assert!(md.contains("#0 parse_header [viewer+0x10] (header.c:42)"));
        assert!(md.contains("````text\n"));
        assert!(md.contains("tricky ``` backticks inside trace"));

        // Linked patch section
        assert!(md.contains("## Proposed / Applied Fix"));
        assert!(md.contains("### Patch `viewer-pkg/null-guard` (file, active)"));
        assert!(md.contains("Check `ctx.header` before reading fields"));
        assert!(md.contains("```diff\n"));
        assert!(md.contains("+if (!ctx.header) return;"));

        // Redaction verified across diagnosis, backtrace, and patch solve.md
        for secret in [
            "supersecretvalue123",
            "ghp_1234567890abcdef1234",
            "leak-me-now",
            "hunter2",
            "sk-1234567890abcdef1234",
            "session-secret-999",
        ] {
            assert!(!md.contains(secret), "secret {secret:?} leaked in:\n{md}");
        }
        assert!(md.contains("[REDACTED]"));
    }

    #[test]
    fn generates_minimal_report_without_bundle_or_diagnosis_and_errors_on_missing_crash() {
        let tmp = tempfile::tempdir().unwrap();
        let conn = crate::db::open_at(&tmp.path().join("mend.db")).unwrap();
        let bundles_dir = tmp.path().join("bundles");
        let patches_dir = tmp.path().join("patches");

        assert!(generate_markdown_from(&conn, &bundles_dir, &patches_dir, 999).is_err());

        let crash_id = crate::db::insert_crash(
            &conn,
            &Crash {
                time: 100,
                source: Source::Wrapper,
                program: "mytool".into(),
                exit_code: Some(2),
                ..Default::default()
            },
        )
        .unwrap();

        let md = generate_markdown_from(&conn, &bundles_dir, &patches_dir, crash_id).unwrap();
        assert!(md.starts_with("# Bug report: mytool (exit 2)\n"));
        assert!(md.contains("No diagnosis recorded for this crash."));
        assert!(md.contains("No backtrace or traceback available"));
        assert!(md.contains("No patch or fix plan is currently linked"));
    }

    #[test]
    fn redacting_before_markdown_formatting_preserves_table_pipes() {
        let tmp = tempfile::tempdir().unwrap();
        let conn = crate::db::open_at(&tmp.path().join("mend.db")).unwrap();
        let bundles_dir = tmp.path().join("bundles");
        let patches_dir = tmp.path().join("patches");

        let crash_id = crate::db::insert_crash(
            &conn,
            &Crash {
                time: 1_700_000_000,
                source: Source::Coredump,
                program: "mytool password:".into(),
                exe: Some("/usr/bin/app cookie:".into()),
                package: Some("pkg token=".into()),
                version: Some("1.0 secret=hunter2".into()),
                signal: Some("SIGSEGV".into()),
                ..Default::default()
            },
        )
        .unwrap();

        let md = generate_markdown_from(&conn, &bundles_dir, &patches_dir, crash_id).unwrap();

        assert!(
            md.contains("| Program | mytool password: |\n"),
            "program cell pipe corrupted:\n{md}"
        );
        assert!(
            md.contains("| Executable | /usr/bin/app cookie: |\n"),
            "executable cell pipe corrupted:\n{md}"
        );
        assert!(
            md.contains("| Package | pkg token= |\n"),
            "package cell pipe corrupted:\n{md}"
        );
        assert!(
            md.contains("| Version | 1.0 secret=[REDACTED] |\n"),
            "version cell should redact secret without breaking pipe:\n{md}"
        );
        assert!(!md.contains("hunter2"), "secret leaked:\n{md}");
    }

    #[test]
    fn retains_stored_diagnosis_when_bundle_json_is_corrupt_or_mismatched() {
        let tmp = tempfile::tempdir().unwrap();
        let conn = crate::db::open_at(&tmp.path().join("mend.db")).unwrap();
        let bundles_dir = tmp.path().join("bundles");
        let patches_dir = tmp.path().join("patches");

        let crash_id = crate::db::insert_crash(
            &conn,
            &Crash {
                time: 1_700_000_000,
                source: Source::Coredump,
                program: "viewer".into(),
                signal: Some("SIGSEGV".into()),
                ..Default::default()
            },
        )
        .unwrap();

        let stored_json = serde_json::json!({
            "schema_version": 1,
            "classification": "use_after_free",
            "status": "diagnosed",
            "summary": "Stored revision 2 summary",
            "root_cause": {
                "statement": "Stored revision 2 root cause",
                "confidence": 0.91,
                "evidence_for": ["Stored evidence"],
                "evidence_against": [],
                "unknowns": []
            },
            "reproduction": {"status": "reproduced", "details": "Stored repro"},
            "recurrence": {"status": "first", "count": 1, "first_seen": 1, "last_seen": 1},
            "data_loss": {"status": "none", "details": ""},
            "checks": [],
            "fix": {
                "ladder_level": "file_patch",
                "intent": "Stored fix intent",
                "target": "/usr/share/viewer/main.js",
                "verification": []
            },
            "limitations": []
        })
        .to_string();

        crate::db::store_diagnosis(
            &conn,
            &DiagnosisResult {
                crash_id,
                agent: "claude",
                summary: "Stored revision 2 summary",
                status: "diagnosed",
                confidence: 0.91,
                classification: "use_after_free",
                fix_level: "file_patch",
                json: &stored_json,
            },
        )
        .unwrap();

        let bundle = bundles_dir.join(crash_id.to_string());
        fs::create_dir_all(&bundle).unwrap();

        // 1. Corrupt bundle diagnosis.json must NOT discard valid stored DB JSON.
        fs::write(bundle.join("diagnosis.json"), "{not valid json").unwrap();
        let md = generate_markdown_from(&conn, &bundles_dir, &patches_dir, crash_id).unwrap();
        assert!(md.contains("Stored revision 2 summary"), "{md}");
        assert!(md.contains("Stored revision 2 root cause"), "{md}");
        assert!(md.contains("Stored fix intent"), "{md}");

        // 2. Older/rewritten bundle diagnosis.json must NOT override or mix with DB row.
        fs::write(
            bundle.join("diagnosis.json"),
            serde_json::json!({
                "schema_version": 1,
                "classification": "stale_classification",
                "status": "diagnosed",
                "summary": "Stale bundle summary",
                "root_cause": {"statement": "Stale root cause", "confidence": 0.12},
                "fix": {"ladder_level": "override", "intent": "Stale fix intent"}
            })
            .to_string(),
        )
        .unwrap();
        let md = generate_markdown_from(&conn, &bundles_dir, &patches_dir, crash_id).unwrap();
        assert!(md.contains("Stored revision 2 summary"), "{md}");
        assert!(md.contains("Stored revision 2 root cause"), "{md}");
        assert!(md.contains("`use_after_free`"), "{md}");
        assert!(!md.contains("Stale bundle summary"), "{md}");
        assert!(!md.contains("Stale root cause"), "{md}");
        assert!(!md.contains("Stale fix intent"), "{md}");
    }

    #[test]
    fn launched_diagnosis_row_does_not_inherit_older_or_unimported_bundle_diagnosis() {
        let tmp = tempfile::tempdir().unwrap();
        let conn = crate::db::open_at(&tmp.path().join("mend.db")).unwrap();
        let bundles_dir = tmp.path().join("bundles");
        let patches_dir = tmp.path().join("patches");

        let crash_id = crate::db::insert_crash(
            &conn,
            &Crash {
                time: 1_700_000_000,
                source: Source::Coredump,
                program: "viewer".into(),
                signal: Some("SIGSEGV".into()),
                ..Default::default()
            },
        )
        .unwrap();

        // Older bundle file exists (or was rewritten without importing a result).
        let bundle = bundles_dir.join(crash_id.to_string());
        fs::create_dir_all(&bundle).unwrap();
        fs::write(
            bundle.join("diagnosis.json"),
            serde_json::json!({
                "schema_version": 1,
                "classification": "old_bug",
                "status": "diagnosed",
                "summary": "Old bundle summary",
                "root_cause": {"statement": "Old root cause", "confidence": 0.88},
                "fix": {"ladder_level": "file_patch", "intent": "Old fix plan"}
            })
            .to_string(),
        )
        .unwrap();

        // Newest DB row is a launched row without a completed result.
        crate::db::insert_diagnosis(&conn, crash_id, "claude", "launched").unwrap();

        let md = generate_markdown_from(&conn, &bundles_dir, &patches_dir, crash_id).unwrap();
        assert!(md.contains("- **Status**: `launched`"), "{md}");
        for stale in [
            "Old bundle summary",
            "old_bug",
            "0.88",
            "Old root cause",
            "Old fix plan",
        ] {
            assert!(
                !md.contains(stale),
                "launched row inherited stale bundle field {stale:?}:\n{md}"
            );
        }
        // Invalid/partial bundle must not flip the launched row to `invalid-result`.
        let row = crate::db::get_diagnosis(&conn, crash_id).unwrap().unwrap();
        assert_eq!(row.outcome.as_deref(), Some("launched"));
        assert!(row.status.is_none());
    }

    #[test]
    fn launched_diagnosis_row_imports_valid_completed_bundle_diagnosis() {
        let tmp = tempfile::tempdir().unwrap();
        let conn = crate::db::open_at(&tmp.path().join("mend.db")).unwrap();
        let bundles_dir = tmp.path().join("bundles");
        let patches_dir = tmp.path().join("patches");

        let crash_id = crate::db::insert_crash(
            &conn,
            &Crash {
                time: 1_700_000_000,
                source: Source::Coredump,
                program: "viewer".into(),
                signal: Some("SIGSEGV".into()),
                ..Default::default()
            },
        )
        .unwrap();

        // Simulate `mend debug <id>` without `--wait`: launched row with no diagnosis.json yet.
        crate::db::insert_diagnosis(&conn, crash_id, "claude", "launched").unwrap();
        let md_running =
            generate_markdown_from(&conn, &bundles_dir, &patches_dir, crash_id).unwrap();
        assert!(
            md_running.contains("- **Status**: `launched`"),
            "{md_running}"
        );

        // Background agent finishes and writes a valid schema-v1 diagnosis.json.
        let bundle = bundles_dir.join(crash_id.to_string());
        fs::create_dir_all(&bundle).unwrap();
        fs::write(
            bundle.join("diagnosis.json"),
            serde_json::json!({
                "schema_version": 1,
                "classification": "null_deref",
                "status": "diagnosed",
                "summary": "Background agent finished diagnosing crash",
                "root_cause": {
                    "statement": "Null pointer dereference in background diagnosis",
                    "confidence": 0.95,
                    "evidence_for": ["Frame #0"],
                    "evidence_against": [],
                    "unknowns": []
                },
                "reproduction": {"status": "reproduced", "details": "Run viewer"},
                "recurrence": {"status": "first", "count": 1, "first_seen": 1, "last_seen": 1},
                "data_loss": {"status": "none", "details": ""},
                "checks": [],
                "fix": {
                    "ladder_level": "file_patch",
                    "intent": "Add null check",
                    "target": "/usr/share/viewer/main.js",
                    "verification": ["viewer --check"]
                },
                "limitations": []
            })
            .to_string(),
        )
        .unwrap();

        let md = generate_markdown_from(&conn, &bundles_dir, &patches_dir, crash_id).unwrap();
        assert!(md.contains("- **Status**: `diagnosed`"), "{md}");
        assert!(
            md.contains("Background agent finished diagnosing crash"),
            "{md}"
        );
        assert!(
            md.contains("Null pointer dereference in background diagnosis"),
            "{md}"
        );
        assert!(md.contains("Add null check"), "{md}");

        let stored = crate::db::get_diagnosis(&conn, crash_id).unwrap().unwrap();
        assert_eq!(stored.status.as_deref(), Some("diagnosed"));
        assert_eq!(stored.outcome.as_deref(), Some("diagnosed"));
        assert_eq!(stored.classification.as_deref(), Some("null_deref"));
    }
}
