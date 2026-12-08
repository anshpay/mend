//! Lightweight read-only MCP (Model Context Protocol) server over stdio.
//!
//! Speaks newline-delimited JSON-RPC 2.0 on stdin/stdout using protocol version
//! `2024-11-05`.

use std::fs;
use std::io::{self, BufRead, Read as _, Write};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use serde_json::{Value, json};

use crate::db::{Crash, CrashFilter, DiagnosisRow, PatchEvent, Source};

const PROTOCOL_VERSION: &str = "2024-11-05";
const DEFAULT_LIMIT: u32 = 20;
const MAX_LIMIT: u32 = 500;
const MAX_LINE_BYTES: usize = 1024 * 1024;
const MAX_DIFF_BYTES: usize = 256 * 1024;

const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;

pub fn serve() -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve_io(stdin.lock(), stdout.lock())
}

enum BoundedLine {
    Eof,
    Line(String),
    TooLarge,
    InvalidUtf8(std::string::FromUtf8Error),
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut exceeded = false;
    let mut saw_any = false;
    loop {
        let (consume, done) = {
            let available = match reader.fill_buf() {
                Ok(bytes) => bytes,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            };
            if available.is_empty() {
                if !saw_any {
                    return Ok(BoundedLine::Eof);
                }
                break;
            }
            saw_any = true;
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let chunk = &available[..pos];
                if !exceeded {
                    if buf.len().saturating_add(chunk.len()) > max_bytes {
                        exceeded = true;
                        buf.clear();
                        buf.shrink_to_fit();
                    } else {
                        buf.extend_from_slice(chunk);
                    }
                }
                (pos + 1, true)
            } else {
                let len = available.len();
                if !exceeded {
                    if buf.len().saturating_add(len) > max_bytes {
                        exceeded = true;
                        buf.clear();
                        buf.shrink_to_fit();
                    } else {
                        buf.extend_from_slice(available);
                    }
                }
                (len, false)
            }
        };
        reader.consume(consume);
        if done {
            break;
        }
    }
    if exceeded {
        return Ok(BoundedLine::TooLarge);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    match String::from_utf8(buf) {
        Ok(line) => Ok(BoundedLine::Line(line)),
        Err(err) => Ok(BoundedLine::InvalidUtf8(err)),
    }
}

fn write_response<W: Write>(writer: &mut W, resp: &Value) -> Result<bool> {
    let encoded = serde_json::to_string(resp)?;
    match writeln!(writer, "{encoded}").and_then(|()| writer.flush()) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn serve_io<R: BufRead, W: Write>(mut reader: R, mut writer: W) -> Result<()> {
    loop {
        let line = match read_bounded_line(&mut reader, MAX_LINE_BYTES) {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::Line(line)) => line,
            Ok(BoundedLine::TooLarge) => {
                let resp = jsonrpc_error(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: line too large",
                );
                if !write_response(&mut writer, &resp)? {
                    break;
                }
                continue;
            }
            Ok(BoundedLine::InvalidUtf8(err)) => {
                let resp = jsonrpc_error(
                    Value::Null,
                    ERR_PARSE,
                    &format!("Parse error: invalid UTF-8: {err}"),
                );
                if !write_response(&mut writer, &resp)? {
                    break;
                }
                continue;
            }
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => break,
            Err(err) => return Err(err.into()),
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => handle_request(&req),
            Err(err) => Some(jsonrpc_error(
                Value::Null,
                ERR_PARSE,
                &format!("Parse error: {err}"),
            )),
        };
        if let Some(resp) = response
            && !write_response(&mut writer, &resp)?
        {
            break;
        }
    }
    Ok(())
}

pub fn handle_request(req: &Value) -> Option<Value> {
    handle_request_with(
        req,
        &crate::paths::db_path(),
        &crate::paths::bundles_dir(),
        &crate::paths::patches_dir(),
    )
}

fn is_valid_request_id(id: &Value) -> bool {
    matches!(id, Value::String(_) | Value::Number(_))
}

fn is_known_tool(name: &str) -> bool {
    matches!(
        name,
        "list_crashes"
            | "get_crash"
            | "list_groups"
            | "get_diagnosis"
            | "list_patches"
            | "show_patch"
            | "doctor"
    )
}

fn handle_request_with(
    req: &Value,
    db_path: &Path,
    bundles_dir: &Path,
    patches_dir: &Path,
) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            ERR_INVALID_REQUEST,
            "Invalid Request: expected JSON object",
        ));
    };

    let error_id = obj
        .get("id")
        .filter(|id| is_valid_request_id(id))
        .cloned()
        .unwrap_or(Value::Null);

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(jsonrpc_error(
            error_id,
            ERR_INVALID_REQUEST,
            "Invalid Request: jsonrpc must be \"2.0\"",
        ));
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(jsonrpc_error(
            error_id,
            ERR_INVALID_REQUEST,
            "Invalid Request: missing method",
        ));
    };

    // Per JSON-RPC 2.0 and MCP, messages without an `id` member are
    // notifications and omit a response; messages with `id` must carry a string
    // or number request ID.
    let id = match obj.get("id") {
        None => return None,
        Some(id) if is_valid_request_id(id) => id.clone(),
        Some(_) => {
            return Some(jsonrpc_error(
                Value::Null,
                ERR_INVALID_REQUEST,
                "Invalid Request: id must be a string or number",
            ));
        }
    };

    match method {
        "initialize" => Some(jsonrpc_ok(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "mend",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        )),
        "ping" => Some(jsonrpc_ok(id, json!({}))),
        "tools/list" => Some(jsonrpc_ok(id, json!({ "tools": tool_definitions() }))),
        "tools/call" => {
            let params = obj.get("params");
            let Some(name) = params
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                return Some(jsonrpc_error(
                    id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: missing tool name",
                ));
            };
            if !is_known_tool(name) {
                return Some(jsonrpc_error(
                    id,
                    ERR_INVALID_PARAMS,
                    &format!("Unknown tool: {name}"),
                ));
            }
            let empty_args = json!({});
            let arguments = match params.and_then(|p| p.get("arguments")) {
                None | Some(Value::Null) => &empty_args,
                Some(v @ Value::Object(_)) => v,
                Some(_) => {
                    return Some(jsonrpc_ok(
                        id,
                        tool_result("tool arguments must be a JSON object", true),
                    ));
                }
            };
            match call_tool(name, arguments, db_path, bundles_dir, patches_dir) {
                Ok(text) => Some(jsonrpc_ok(id, tool_result(&text, false))),
                Err(err) => Some(jsonrpc_ok(id, tool_result(&format!("{err:#}"), true))),
            }
        }
        other => Some(jsonrpc_error(
            id,
            ERR_METHOD_NOT_FOUND,
            &format!("Method not found: {other}"),
        )),
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "list_crashes",
            "description": "List recorded crashes with optional limit, program, and source filters.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_LIMIT,
                        "description": "Maximum number of crashes to return (default 20)"
                    },
                    "program": {
                        "type": "string",
                        "description": "Filter by exact program name"
                    },
                    "source": {
                        "type": "string",
                        "enum": ["coredump", "crashpad", "oom", "oomd", "gpu", "unit", "wrapper"],
                        "description": "Filter by crash source"
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "get_crash",
            "description": "Fetch full details and linked patches for a single crash by ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Crash ID"
                    }
                },
                "required": ["id"],
                "additionalProperties": false
            }
        },
        {
            "name": "list_groups",
            "description": "List deduplicated crash groups with optional limit, status, and program filters.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_LIMIT,
                        "description": "Maximum number of crash groups to return (default 20)"
                    },
                    "status": {
                        "type": "string",
                        "enum": ["open", "muted", "resolved"],
                        "description": "Filter by group status"
                    },
                    "program": {
                        "type": "string",
                        "description": "Filter by exact program name"
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "get_diagnosis",
            "description": "Fetch the latest saved diagnosis for a crash ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Crash ID"
                    }
                },
                "required": ["id"],
                "additionalProperties": false
            }
        },
        {
            "name": "list_patches",
            "description": "List all recorded patches and their current statuses.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "show_patch",
            "description": "Show metadata, solve.md, diff, and event history for a patch ID (<package>/<name>).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": {
                        "type": "string",
                        "description": "Patch ID in <package>/<name> format"
                    }
                },
                "required": ["id"],
                "additionalProperties": false
            }
        },
        {
            "name": "doctor",
            "description": "Run system health checks for mend and return structured check results.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }
    ])
}

fn call_tool(
    name: &str,
    args: &Value,
    db_path: &Path,
    bundles_dir: &Path,
    patches_dir: &Path,
) -> Result<String> {
    match name {
        "list_crashes" => {
            reject_unknown_keys(args, &["limit", "program", "source"])?;
            let limit = parse_limit(args)?;
            let program = parse_opt_str(args, "program")?;
            let source = match parse_opt_str(args, "source")? {
                Some(raw) => Some(Source::parse(raw).with_context(|| {
                    format!(
                        "unknown source {raw:?} (expected coredump, crashpad, oom, oomd, gpu, unit, or wrapper)"
                    )
                })?),
                None => None,
            };
            let Some(conn) = crate::db::open_readonly_at(db_path)? else {
                return Ok("[]".to_owned());
            };
            let crashes: Vec<Crash> = crate::db::query_crashes(
                &conn,
                &CrashFilter {
                    limit,
                    program,
                    source,
                },
            )?
            .into_iter()
            .map(redact_crash)
            .collect();
            Ok(serde_json::to_string_pretty(&crashes)?)
        }
        "get_crash" => {
            reject_unknown_keys(args, &["id"])?;
            let id = parse_required_non_negative_i64(args, "id")?;
            let Some(conn) = crate::db::open_readonly_at(db_path)? else {
                bail!("crash #{id} not found");
            };
            let crash = crate::db::get_crash(&conn, id)?
                .map(redact_crash)
                .with_context(|| format!("crash #{id} not found"))?;
            let patches = crate::db::patches_for_crash(&conn, id)?;
            let bundle_dir = bundles_dir.join(id.to_string());
            let payload = json!({
                "crash": crash,
                "patches": patches,
                "bundle_dir": bundle_dir,
                "has_bundle": bundle_dir.is_dir(),
            });
            Ok(serde_json::to_string_pretty(&payload)?)
        }
        "list_groups" => {
            reject_unknown_keys(args, &["limit", "status", "program"])?;
            let limit = parse_limit(args)?;
            let status = parse_opt_str(args, "status")?;
            if let Some(status) = status {
                ensure!(
                    matches!(status, "open" | "muted" | "resolved"),
                    "invalid group status {status:?} (expected open, muted, or resolved)"
                );
            }
            let program = parse_opt_str(args, "program")?;
            let Some(conn) = crate::db::open_readonly_at(db_path)? else {
                return Ok("[]".to_owned());
            };
            let groups = crate::db::list_groups(&conn, limit, status, program, None)?;
            Ok(serde_json::to_string_pretty(&groups)?)
        }
        "get_diagnosis" => {
            reject_unknown_keys(args, &["id"])?;
            let id = parse_required_non_negative_i64(args, "id")?;
            let Some(conn) = crate::db::open_readonly_at(db_path)? else {
                bail!("crash #{id} not found");
            };
            crate::db::get_crash(&conn, id)?.with_context(|| format!("crash #{id} not found"))?;
            let diagnosis = crate::db::get_diagnosis(&conn, id)?;
            let (diagnosis_row, parsed) =
                crate::db::resolve_diagnosis(diagnosis, &bundles_dir.join(id.to_string()));
            let sanitized_diagnosis = diagnosis_row.map(sanitize_diagnosis_row);
            let sanitized_parsed = parsed.map(sanitize_json_value);
            let payload = json!({
                "crash_id": id,
                "diagnosis": sanitized_diagnosis,
                "parsed": sanitized_parsed,
            });
            Ok(serde_json::to_string_pretty(&payload)?)
        }
        "list_patches" => {
            reject_unknown_keys(args, &[])?;
            let Some(conn) = crate::db::open_readonly_at(db_path)? else {
                return Ok("[]".to_owned());
            };
            let patches = crate::db::list_patches(&conn)?;
            Ok(serde_json::to_string_pretty(&patches)?)
        }
        "show_patch" => {
            reject_unknown_keys(args, &["id"])?;
            let id = parse_required_str(args, "id")?;
            crate::patch::validate_id(id)?;
            let Some(conn) = crate::db::open_readonly_at(db_path)? else {
                bail!("unknown patch {id}");
            };
            let patch =
                crate::db::get_patch(&conn, id)?.with_context(|| format!("unknown patch {id}"))?;
            let events: Vec<PatchEvent> = crate::db::patch_events(&conn, id)?
                .into_iter()
                .map(sanitize_patch_event)
                .collect();
            let dir = patches_dir.join(id);
            let meta_toml = read_sanitized_text_capped(&dir.join("meta.toml"), MAX_DIFF_BYTES);
            let solve_md = read_sanitized_text_capped(&dir.join("solve.md"), MAX_DIFF_BYTES);
            let diff = read_sanitized_text_capped(&dir.join("diff"), MAX_DIFF_BYTES);
            let payload = json!({
                "patch": patch,
                "meta_toml": meta_toml,
                "solve_md": solve_md,
                "diff": diff,
                "events": events,
            });
            Ok(serde_json::to_string_pretty(&payload)?)
        }
        "doctor" => {
            reject_unknown_keys(args, &[])?;
            let checks = sanitize_doctor_checks(crate::doctor::collect_checks());
            Ok(serde_json::to_string_pretty(&checks)?)
        }
        unknown => bail!("unknown tool: {unknown}"),
    }
}

#[derive(Debug, Serialize)]
struct SanitizedDiagnosisRow {
    agent: String,
    summary: Option<String>,
    outcome: Option<String>,
    status: Option<String>,
    confidence: Option<f64>,
    classification: Option<String>,
    fix_level: Option<String>,
}

fn sanitize_diagnosis_row(row: DiagnosisRow) -> SanitizedDiagnosisRow {
    use crate::agent::redact::redact;
    SanitizedDiagnosisRow {
        agent: redact(&row.agent),
        summary: row.summary.map(|s| redact(&s)),
        outcome: row.outcome.map(|s| redact(&s)),
        status: row.status.map(|s| redact(&s)),
        confidence: row.confidence,
        classification: row.classification.map(|s| redact(&s)),
        fix_level: row.fix_level.map(|s| redact(&s)),
    }
}

fn is_sensitive_json_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .map(|c| {
            if c == '-' {
                '_'
            } else {
                c.to_ascii_uppercase()
            }
        })
        .collect();
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PASSPHRASE",
        "API_KEY",
        "APIKEY",
        "CREDENTIAL",
        "AUTH",
        "COOKIE",
        "SESSION",
        "PRIVATE",
    ]
    .iter()
    .any(|word| normalized.contains(word))
        || normalized.split('_').any(|part| part == "PASS")
}

fn sanitize_json_value(value: Value) -> Value {
    match value {
        Value::String(s) => Value::String(crate::agent::redact::redact(&s)),
        Value::Array(items) => Value::Array(items.into_iter().map(sanitize_json_value).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let sanitized = if is_sensitive_json_key(&k) {
                    Value::String("[REDACTED]".to_owned())
                } else {
                    sanitize_json_value(v)
                };
                out.insert(k, sanitized);
            }
            Value::Object(out)
        }
        other => other,
    }
}

fn sanitize_patch_event(mut event: PatchEvent) -> PatchEvent {
    event.version = event.version.map(|v| crate::agent::redact::redact(&v));
    event.detail = event.detail.map(|d| crate::agent::redact::redact(&d));
    event
}

fn sanitize_doctor_checks(checks: Vec<crate::doctor::Check>) -> Vec<crate::doctor::Check> {
    checks
        .into_iter()
        .map(|mut check| {
            if check.name == "debuginfod" {
                check.detail = sanitize_debuginfod_detail(&check.detail);
            }
            check.detail = crate::agent::redact::redact(&check.detail);
            check
        })
        .collect()
}

fn sanitize_debuginfod_detail(detail: &str) -> String {
    if let Some(rest) = detail.strip_prefix("DEBUGINFOD_URLS=") {
        let sanitized: Vec<String> = rest
            .split_whitespace()
            .map(crate::doctor::sanitize_debuginfod_url)
            .collect();
        return format!("DEBUGINFOD_URLS={}", sanitized.join(" "));
    }
    if let Some((prefix, rest)) = detail.split_once(": ")
        && prefix.starts_with("configured via ")
    {
        let sanitized: Vec<String> = rest
            .split(", ")
            .map(crate::doctor::sanitize_debuginfod_url)
            .collect();
        return format!("{prefix}: {}", sanitized.join(", "));
    }
    detail.to_owned()
}

fn redact_crash(mut crash: Crash) -> Crash {
    use crate::agent::redact::redact;
    crash.program = redact(&crash.program);
    crash.exe = crash.exe.map(|s| redact(&s));
    crash.signal = crash.signal.map(|s| redact(&s));
    crash.package = crash.package.map(|s| redact(&s));
    crash.version = crash.version.map(|s| redact(&s));
    crash.bundle_path = crash.bundle_path.map(|s| redact(&s));
    crash.details = crash.details.map(|d| redact(&d));
    crash
}

/// Read up to `max_bytes` of UTF-8 text from `path` and sanitize credentials.
/// Returns `None` if the file cannot be read or contains binary / invalid UTF-8
/// content that cannot be sanitized reliably.
fn read_sanitized_text_capped(path: &Path, max_bytes: usize) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    let truncated = buf.len() > max_bytes;
    if truncated {
        buf.truncate(max_bytes);
        let trim_to = match std::str::from_utf8(&buf) {
            Err(err) if err.error_len().is_none() => Some(err.valid_up_to()),
            _ => None,
        };
        if let Some(len) = trim_to {
            buf.truncate(len);
        }
    }
    if buf.contains(&0) {
        return None;
    }
    let raw = std::str::from_utf8(&buf).ok()?;
    let mut text = crate::agent::redact::redact(raw);
    if truncated {
        text.push_str("\n[truncated]");
    }
    Some(text)
}

fn reject_unknown_keys(args: &Value, allowed: &[&str]) -> Result<()> {
    let obj = args
        .as_object()
        .context("tool arguments must be a JSON object")?;
    for key in obj.keys() {
        ensure!(allowed.contains(&key.as_str()), "unknown argument {key:?}");
    }
    Ok(())
}

fn parse_limit(args: &Value) -> Result<u32> {
    match args.get("limit") {
        None | Some(Value::Null) => Ok(DEFAULT_LIMIT),
        Some(value) => {
            let raw = value
                .as_i64()
                .with_context(|| format!("limit must be an integer between 1 and {MAX_LIMIT}"))?;
            ensure!(
                (1..=MAX_LIMIT as i64).contains(&raw),
                "limit {raw} out of range (must be between 1 and {MAX_LIMIT})"
            );
            Ok(raw as u32)
        }
    }
}

fn parse_opt_str<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let s = value
                .as_str()
                .with_context(|| format!("{key} must be a string"))?;
            Ok(Some(s))
        }
    }
}

fn parse_required_non_negative_i64(args: &Value, key: &str) -> Result<i64> {
    let raw = args
        .get(key)
        .and_then(Value::as_i64)
        .with_context(|| format!("missing or invalid integer parameter {key:?}"))?;
    ensure!(
        raw >= 0,
        "parameter {key:?} must not be negative (got {raw})"
    );
    Ok(raw)
}

fn parse_required_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .with_context(|| format!("missing or invalid string parameter {key:?}"))
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn tool_result(text: &str, is_error: bool) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": text,
        }],
        "isError": is_error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Crash, DiagnosisResult, PatchAction, PatchKind, PatchRow, PatchStatus};

    #[test]
    fn initialize_ping_and_notification_handling() {
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0.1"}
            }
        });
        let resp = handle_request(&init_req).unwrap();
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["result"]["protocolVersion"], "2024-11-05");
        assert!(resp["result"]["capabilities"]["tools"].is_object());
        assert_eq!(resp["result"]["serverInfo"]["name"], "mend");
        assert_eq!(
            resp["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );

        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        assert!(handle_request(&notif).is_none());

        // Any JSON-RPC notification (no id) returns None.
        let bare_notif = json!({
            "jsonrpc": "2.0",
            "method": "ping"
        });
        assert!(handle_request(&bare_notif).is_none());

        let ping = json!({
            "jsonrpc": "2.0",
            "id": "ping-1",
            "method": "ping"
        });
        let ping_resp = handle_request(&ping).unwrap();
        assert_eq!(ping_resp["id"], "ping-1");
        assert_eq!(ping_resp["result"], json!({}));
    }

    #[test]
    fn tools_list_exposes_all_seven_read_only_tools() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        });
        let resp = handle_request(&req).unwrap();
        let tools = resp["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec![
                "list_crashes",
                "get_crash",
                "list_groups",
                "get_diagnosis",
                "list_patches",
                "show_patch",
                "doctor",
            ]
        );
        for tool in tools {
            assert!(tool["description"].is_string());
            assert_eq!(tool["inputSchema"]["type"], "object");
        }
    }

    #[test]
    fn tools_call_queries_db_bundles_patches_and_doctor() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("mend.db");
        let bundles_dir = tmp.path().join("bundles");
        let patches_dir = tmp.path().join("patches");
        let mut conn = crate::db::open_at(&db_path).unwrap();

        let sig = crate::signature::compute(&crate::signature::Input {
            source: Source::Coredump,
            target: "/usr/bin/editor",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let crash = Crash {
            time: 1_700_000_000,
            source: Source::Coredump,
            program: "editor".into(),
            exe: Some("/usr/bin/editor".into()),
            signal: Some("SIGSEGV".into()),
            package: Some("editor".into()),
            version: Some("1.2.3".into()),
            ..Default::default()
        };
        let (crash_id, _) = crate::db::record_crash(&mut conn, &crash, &sig).unwrap();

        crate::db::store_diagnosis(
            &conn,
            &DiagnosisResult {
                crash_id,
                agent: "claude",
                summary: "Null deref in buffer open",
                status: "diagnosed",
                confidence: 0.9,
                classification: "null_deref",
                fix_level: "file_patch",
                json: r#"{"schema_version":1,"summary":"Null deref in buffer open"}"#,
            },
        )
        .unwrap();

        crate::db::upsert_patch(
            &conn,
            &PatchRow {
                id: "editor/null-check".into(),
                package: "editor".into(),
                kind: PatchKind::File,
                status: PatchStatus::Active,
                created: 1_700_000_010,
                order: 1_700_000_010,
                crash_id: Some(crash_id),
            },
        )
        .unwrap();
        crate::db::add_patch_event(
            &conn,
            "editor/null-check",
            Some("1.2.3"),
            PatchAction::Applied,
            None,
        )
        .unwrap();
        let patch_dir = patches_dir.join("editor/null-check");
        fs::create_dir_all(&patch_dir).unwrap();
        fs::write(patch_dir.join("meta.toml"), "package = \"editor\"\n").unwrap();
        fs::write(patch_dir.join("solve.md"), "Add null check.\n").unwrap();
        fs::write(patch_dir.join("diff"), "--- a/f\n+++ b/f\n").unwrap();

        // list_crashes
        let resp = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "list_crashes",
                    "arguments": { "limit": 5, "program": "editor", "source": "coredump" }
                }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let crashes: Value = serde_json::from_str(text).unwrap();
        assert_eq!(crashes.as_array().unwrap().len(), 1);
        assert_eq!(crashes[0]["program"], "editor");

        // get_crash
        let resp = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "get_crash",
                    "arguments": { "id": crash_id }
                }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let parsed: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(parsed["crash"]["id"], crash_id);
        assert_eq!(parsed["patches"].as_array().unwrap().len(), 1);

        // list_groups
        let resp = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "list_groups",
                    "arguments": { "status": "open", "program": "editor" }
                }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let groups: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(groups.as_array().unwrap().len(), 1);
        assert_eq!(groups[0]["program"], "editor");
        assert_eq!(groups[0]["status"], "open");

        // get_diagnosis
        let resp = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "get_diagnosis",
                    "arguments": { "id": crash_id }
                }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let diag: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(diag["diagnosis"]["classification"], "null_deref");

        // list_patches
        let resp = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": { "name": "list_patches", "arguments": {} }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let patches: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(patches.as_array().unwrap().len(), 1);
        assert_eq!(patches[0]["id"], "editor/null-check");

        // show_patch
        let resp = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 15,
                "method": "tools/call",
                "params": {
                    "name": "show_patch",
                    "arguments": { "id": "editor/null-check" }
                }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let shown: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(shown["solve_md"], "Add null check.\n");
        assert_eq!(shown["events"].as_array().unwrap().len(), 1);

        // doctor
        let resp = handle_request(&json!({
            "jsonrpc": "2.0",
            "id": 16,
            "method": "tools/call",
            "params": { "name": "doctor" }
        }))
        .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let checks: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(checks.as_array().unwrap().len(), 12);
    }

    #[test]
    fn handles_unknown_tools_bad_params_path_traversal_and_parse_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("mend.db");
        let bundles_dir = tmp.path().join("bundles");
        let patches_dir = tmp.path().join("patches");

        // Unknown tool -> JSON-RPC -32602 Invalid params
        let resp = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": { "name": "delete_everything", "arguments": {} }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(resp["id"], 20);
        assert_eq!(resp["error"]["code"], ERR_INVALID_PARAMS);
        assert!(
            resp["error"]["message"]
                .as_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("unknown tool")
        );

        // Path traversal rejected in show_patch -> isError: true
        let resp = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": { "name": "show_patch", "arguments": { "id": "../etc/passwd" } }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(resp["result"]["isError"], true);
        assert!(
            resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("invalid patch id")
        );

        // Unknown JSON-RPC method -> -32601 error
        let resp = handle_request(&json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "resources/list"
        }))
        .unwrap();
        assert_eq!(resp["error"]["code"], ERR_METHOD_NOT_FOUND);

        // Full newline-delimited stdio loop handles parse error, notification, and ping cleanly.
        let input = b"not-json\n\
                      {\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n\
                      {\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"ping\"}\n";
        let mut output = Vec::new();
        serve_io(&input[..], &mut output).unwrap();
        let lines: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["error"]["code"], ERR_PARSE);
        assert_eq!(lines[1]["id"], 99);
        assert_eq!(lines[1]["result"], json!({}));
    }

    #[test]
    fn oversized_line_returns_invalid_request_and_stream_recovers() {
        let mut input = vec![b'x'; MAX_LINE_BYTES + 128];
        input.push(b'\n');
        input.extend_from_slice(br#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#);
        input.push(b'\n');

        let mut output = Vec::new();
        serve_io(&input[..], &mut output).unwrap();
        let responses: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0]["id"], Value::Null);
        assert_eq!(responses[0]["error"]["code"], ERR_INVALID_REQUEST);
        assert!(
            responses[0]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("too large")
        );
        assert_eq!(responses[1]["id"], 7);
        assert_eq!(responses[1]["result"], json!({}));
    }

    #[test]
    fn readonly_tools_do_not_create_db_or_directories_when_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let mend_home = tmp.path().join("nonexistent-mend-home");
        let db_path = mend_home.join("data/mend.db");
        let bundles_dir = mend_home.join("data/bundles");
        let patches_dir = mend_home.join("data/patches");

        for tool in ["list_crashes", "list_groups", "list_patches"] {
            let resp = handle_request_with(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": { "name": tool, "arguments": {} }
                }),
                &db_path,
                &bundles_dir,
                &patches_dir,
            )
            .unwrap();
            assert_eq!(resp["result"]["isError"], false, "tool {tool}: {resp}");
            let parsed: Value =
                serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(parsed, json!([]));
        }

        for (tool, args, expected_msg) in [
            ("get_crash", json!({ "id": 1 }), "crash #1 not found"),
            ("get_diagnosis", json!({ "id": 1 }), "crash #1 not found"),
            (
                "show_patch",
                json!({ "id": "pkg/fix" }),
                "unknown patch pkg/fix",
            ),
        ] {
            let resp = handle_request_with(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": { "name": tool, "arguments": args }
                }),
                &db_path,
                &bundles_dir,
                &patches_dir,
            )
            .unwrap();
            assert_eq!(resp["result"]["isError"], true, "tool {tool}: {resp}");
            assert!(
                resp["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains(expected_msg)
            );
        }

        assert!(
            !mend_home.exists(),
            "read-only MCP calls must never create MEND_HOME"
        );
        assert!(!db_path.exists());
    }

    #[test]
    fn redacts_secrets_in_crash_details_and_override_meta_and_caps_diff() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("mend.db");
        let bundles_dir = tmp.path().join("bundles");
        let patches_dir = tmp.path().join("patches");
        let mut conn = crate::db::open_at(&db_path).unwrap();

        let sig = crate::signature::compute(&crate::signature::Input {
            source: Source::Wrapper,
            target: "/usr/bin/secret-app",
            reason: Some("exit 1"),
            frames: &[],
        });
        let crash = Crash {
            time: 1_700_000_000,
            source: Source::Wrapper,
            program: "secret-app".into(),
            details: Some(
                r#"{"env":"API_KEY=supersecret999","token":"ghp_1234567890abcdef1234"}"#.into(),
            ),
            ..Default::default()
        };
        let (crash_id, _) = crate::db::record_crash(&mut conn, &crash, &sig).unwrap();

        crate::db::upsert_patch(
            &conn,
            &PatchRow {
                id: "secret-app/env-override".into(),
                package: "secret-app".into(),
                kind: PatchKind::Override,
                status: PatchStatus::Active,
                created: 1_700_000_010,
                order: 1_700_000_010,
                crash_id: Some(crash_id),
            },
        )
        .unwrap();
        let patch_dir = patches_dir.join("secret-app/env-override");
        fs::create_dir_all(&patch_dir).unwrap();
        fs::write(
            patch_dir.join("meta.toml"),
            "package = \"secret-app\"\n\
             kind = \"override\"\n\
             env = [\"API_KEY=override_secret_123\", \"SAFE_VAR=hello\"]\n\
             flags = [\"--password=hunter2\"]\n",
        )
        .unwrap();
        let oversized_diff = "a".repeat(MAX_DIFF_BYTES + 512);
        fs::write(patch_dir.join("diff"), &oversized_diff).unwrap();

        // get_crash redacts crash.details
        let get_resp = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 30,
                "method": "tools/call",
                "params": { "name": "get_crash", "arguments": { "id": crash_id } }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(get_resp["result"]["isError"], false);
        let get_text = get_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!get_text.contains("supersecret999"));
        assert!(!get_text.contains("ghp_1234567890abcdef1234"));
        assert!(get_text.contains("[REDACTED]"));

        // list_crashes also redacts crash.details
        let list_resp = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 31,
                "method": "tools/call",
                "params": { "name": "list_crashes", "arguments": {} }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(list_resp["result"]["isError"], false);
        let list_text = list_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!list_text.contains("supersecret999"));
        assert!(!list_text.contains("ghp_1234567890abcdef1234"));

        // show_patch redacts override meta.toml and caps diff at 256 KiB + "\n[truncated]"
        let patch_resp = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 32,
                "method": "tools/call",
                "params": {
                    "name": "show_patch",
                    "arguments": { "id": "secret-app/env-override" }
                }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(patch_resp["result"]["isError"], false);
        let shown: Value =
            serde_json::from_str(patch_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        let meta_toml = shown["meta_toml"].as_str().unwrap();
        assert!(!meta_toml.contains("override_secret_123"));
        assert!(!meta_toml.contains("hunter2"));
        assert!(meta_toml.contains("[REDACTED]"));
        assert!(meta_toml.contains("SAFE_VAR=hello"));

        let diff = shown["diff"].as_str().unwrap();
        assert!(diff.ends_with("\n[truncated]"));
        let prefix = diff.strip_suffix("\n[truncated]").unwrap();
        assert_eq!(prefix.len(), MAX_DIFF_BYTES);
    }

    #[test]
    fn enforces_strict_jsonrpc_and_tool_argument_validation() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("mend.db");
        let bundles_dir = tmp.path().join("bundles");
        let patches_dir = tmp.path().join("patches");

        // Missing "jsonrpc" is rejected with -32600.
        let missing_ver = handle_request(&json!({
            "id": 1,
            "method": "ping"
        }))
        .unwrap();
        assert_eq!(missing_ver["id"], 1);
        assert_eq!(missing_ver["error"]["code"], ERR_INVALID_REQUEST);

        // Wrong "jsonrpc" version is rejected with -32600.
        let bad_ver = handle_request(&json!({
            "jsonrpc": "1.0",
            "id": 2,
            "method": "ping"
        }))
        .unwrap();
        assert_eq!(bad_ver["error"]["code"], ERR_INVALID_REQUEST);

        // notifications/* WITH an "id" is a request and MUST return a response.
        let notif_with_id = handle_request(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "notifications/initialized"
        }))
        .unwrap();
        assert_eq!(notif_with_id["id"], 3);
        assert_eq!(notif_with_id["error"]["code"], ERR_METHOD_NOT_FOUND);

        // Unknown argument keys rejected for tools with and without properties.
        for (tool, args) in [
            ("list_crashes", json!({ "limit": 5, "bogus": true })),
            ("get_crash", json!({ "id": 1, "extra": "nope" })),
            ("list_groups", json!({ "unknown": 1 })),
            ("get_diagnosis", json!({ "id": 1, "extra": 2 })),
            ("list_patches", json!({ "filter": "all" })),
            ("show_patch", json!({ "id": "a/b", "raw": true })),
            ("doctor", json!({ "verbose": true })),
        ] {
            let resp = handle_request_with(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": { "name": tool, "arguments": args }
                }),
                &db_path,
                &bundles_dir,
                &patches_dir,
            )
            .unwrap();
            assert_eq!(resp["result"]["isError"], true, "tool {tool}: {resp}");
            assert!(
                resp["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("unknown argument"),
                "tool {tool}: {resp}"
            );
        }

        // Negative id rejected.
        for tool in ["get_crash", "get_diagnosis"] {
            let resp = handle_request_with(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": { "name": tool, "arguments": { "id": -1 } }
                }),
                &db_path,
                &bundles_dir,
                &patches_dir,
            )
            .unwrap();
            assert_eq!(resp["result"]["isError"], true, "tool {tool}: {resp}");
            assert!(
                resp["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("negative"),
                "tool {tool}: {resp}"
            );
        }

        // Out-of-range limit (< 1 or > 500) rejected instead of silently clamping.
        for tool in ["list_crashes", "list_groups"] {
            for bad_limit in [0, -5, 501, 10_000] {
                let resp = handle_request_with(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 12,
                        "method": "tools/call",
                        "params": { "name": tool, "arguments": { "limit": bad_limit } }
                    }),
                    &db_path,
                    &bundles_dir,
                    &patches_dir,
                )
                .unwrap();
                assert_eq!(
                    resp["result"]["isError"], true,
                    "tool {tool} limit {bad_limit}: {resp}"
                );
                assert!(
                    resp["result"]["content"][0]["text"]
                        .as_str()
                        .unwrap()
                        .contains("out of range"),
                    "tool {tool} limit {bad_limit}: {resp}"
                );
            }
        }
    }

    #[test]
    fn rejects_invalid_request_ids_and_preserves_notifications() {
        for bad_id in [Value::Null, json!(true), json!([1, 2]), json!({"a": 1})] {
            let resp = handle_request(&json!({
                "jsonrpc": "2.0",
                "id": bad_id,
                "method": "ping"
            }))
            .expect("invalid id must produce an error response");
            assert_eq!(resp["id"], Value::Null);
            assert_eq!(resp["error"]["code"], ERR_INVALID_REQUEST);
        }

        // Absent id is a notification -> no response.
        assert!(
            handle_request(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }))
            .is_none()
        );

        // String and numeric ids are accepted and echoed.
        let num_resp = handle_request(&json!({
            "jsonrpc": "2.0",
            "id": 77,
            "method": "ping"
        }))
        .unwrap();
        assert_eq!(num_resp["id"], 77);
        assert_eq!(num_resp["result"], json!({}));

        let str_resp = handle_request(&json!({
            "jsonrpc": "2.0",
            "id": "req-abc",
            "method": "ping"
        }))
        .unwrap();
        assert_eq!(str_resp["id"], "req-abc");
        assert_eq!(str_resp["result"], json!({}));
    }

    #[test]
    fn recovers_from_malformed_utf8_frames_and_terminates_on_io_errors() {
        let mut input = Vec::new();
        input.extend_from_slice(b"\xff\xfe\x80invalid-utf8\n");
        input.extend_from_slice(br#"{"jsonrpc":"2.0","id":42,"method":"ping"}"#);
        input.push(b'\n');

        let mut output = Vec::new();
        serve_io(&input[..], &mut output).unwrap();
        let responses: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0]["id"], Value::Null);
        assert_eq!(responses[0]["error"]["code"], ERR_PARSE);
        assert!(
            responses[0]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("UTF-8")
        );
        assert_eq!(responses[1]["id"], 42);
        assert_eq!(responses[1]["result"], json!({}));

        struct FailingReader(io::ErrorKind);
        impl io::Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(self.0, "simulated stream error"))
            }
        }
        impl BufRead for FailingReader {
            fn fill_buf(&mut self) -> io::Result<&[u8]> {
                Err(io::Error::new(self.0, "simulated stream error"))
            }
            fn consume(&mut self, _amt: usize) {}
        }

        let mut out = Vec::new();
        assert!(serve_io(FailingReader(io::ErrorKind::Other), &mut out).is_err());
        assert!(serve_io(FailingReader(io::ErrorKind::BrokenPipe), &mut out).is_ok());
    }

    #[test]
    fn rejects_empty_enum_filters_in_list_crashes_and_list_groups() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("mend.db");
        let bundles_dir = tmp.path().join("bundles");
        let patches_dir = tmp.path().join("patches");
        let mut conn = crate::db::open_at(&db_path).unwrap();
        let sig = crate::signature::compute(&crate::signature::Input {
            source: Source::Coredump,
            target: "/usr/bin/app",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let crash = Crash {
            time: 100,
            source: Source::Coredump,
            program: "app".into(),
            ..Default::default()
        };
        crate::db::record_crash(&mut conn, &crash, &sig).unwrap();

        // Explicit empty enum filters must be rejected.
        let empty_source = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "list_crashes", "arguments": { "source": "" } }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(empty_source["result"]["isError"], true);
        assert!(
            empty_source["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("unknown source")
        );

        let empty_status = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "list_groups", "arguments": { "status": "" } }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(empty_status["result"]["isError"], true);
        assert!(
            empty_status["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("invalid group status")
        );

        // Omitted filters preserve unfiltered behavior.
        let unfiltered_crashes = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "list_crashes", "arguments": {} }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(unfiltered_crashes["result"]["isError"], false);
        let arr: Value = serde_json::from_str(
            unfiltered_crashes["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(arr.as_array().unwrap().len(), 1);
    }

    #[test]
    fn get_diagnosis_sanitizes_both_representations_omits_raw_json_and_matches_report_precedence() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("mend.db");
        let bundles_dir = tmp.path().join("bundles");
        let patches_dir = tmp.path().join("patches");
        let mut conn = crate::db::open_at(&db_path).unwrap();

        let sig = crate::signature::compute(&crate::signature::Input {
            source: Source::Coredump,
            target: "/usr/bin/app",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let crash = Crash {
            time: 100,
            source: Source::Coredump,
            program: "app".into(),
            ..Default::default()
        };
        let (crash_id, _) = crate::db::record_crash(&mut conn, &crash, &sig).unwrap();

        let diag_json = json!({
            "schema_version": 1,
            "summary": "Crash with API_KEY=supersecret_diag_1",
            "status": "diagnosed",
            "classification": "config_error",
            "api_token": "short_secret_key_val",
            "root_cause": {
                "statement": "Authorization: Bearer bearer_secret_xyz",
                "confidence": 0.9,
                "evidence_for": ["https://bob:hunter2@corp.example/api"]
            }
        })
        .to_string();

        crate::db::store_diagnosis(
            &conn,
            &DiagnosisResult {
                crash_id,
                agent: "claude",
                summary: "Crash with API_KEY=supersecret_diag_1",
                status: "diagnosed",
                confidence: 0.9,
                classification: "config_error",
                fix_level: "file_patch",
                json: &diag_json,
            },
        )
        .unwrap();

        let resp = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 50,
                "method": "tools/call",
                "params": { "name": "get_diagnosis", "arguments": { "id": crash_id } }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        for secret in [
            "supersecret_diag_1",
            "short_secret_key_val",
            "bearer_secret_xyz",
            "hunter2",
        ] {
            assert!(!text.contains(secret), "secret {secret:?} leaked:\n{text}");
        }
        let body: Value = serde_json::from_str(text).unwrap();
        assert!(
            body["diagnosis"].get("json").is_none(),
            "redundant raw json field must be omitted from diagnosis row: {body}"
        );
        assert!(
            body["diagnosis"]["summary"]
                .as_str()
                .unwrap()
                .contains("[REDACTED]")
        );
        assert_eq!(body["parsed"]["api_token"], "[REDACTED]");

        // A newer launched row must NOT inherit an older/rewritten bundle diagnosis.
        let bundle = bundles_dir.join(crash_id.to_string());
        fs::create_dir_all(&bundle).unwrap();
        fs::write(
            bundle.join("diagnosis.json"),
            r#"{"schema_version":1,"summary":"Older bundle summary","classification":"old"}"#,
        )
        .unwrap();
        crate::db::insert_diagnosis(&conn, crash_id, "claude", "launched").unwrap();

        let launched_resp = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 51,
                "method": "tools/call",
                "params": { "name": "get_diagnosis", "arguments": { "id": crash_id } }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(launched_resp["result"]["isError"], false);
        let launched_body: Value = serde_json::from_str(
            launched_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(launched_body["diagnosis"]["outcome"], "launched");
        assert_eq!(launched_body["parsed"], Value::Null);
    }

    #[test]
    fn show_patch_sanitizes_file_patch_artifacts_events_and_omits_binary_diff() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("mend.db");
        let bundles_dir = tmp.path().join("bundles");
        let patches_dir = tmp.path().join("patches");
        let conn = crate::db::open_at(&db_path).unwrap();

        crate::db::upsert_patch(
            &conn,
            &PatchRow {
                id: "demo/file-fix".into(),
                package: "demo".into(),
                kind: PatchKind::File,
                status: PatchStatus::Active,
                created: 100,
                order: 100,
                crash_id: None,
            },
        )
        .unwrap();
        crate::db::add_patch_event(
            &conn,
            "demo/file-fix",
            Some("1.0"),
            PatchAction::Failed,
            Some("verify_cmd failed: curl -H 'Authorization: Bearer evt_secret_123'"),
        )
        .unwrap();

        let dir = patches_dir.join("demo/file-fix");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("meta.toml"),
            "package = \"demo\"\nkind = \"file\"\nverify_cmd = \"API_KEY=meta_secret_456 check\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("solve.md"),
            "# Fix\nTested with password=solve_secret_789\n",
        )
        .unwrap();
        fs::write(
            dir.join("diff"),
            "--- a/app.conf\n+++ b/app.conf\n+token=ghp_1234567890abcdef1234\n+safe_line=1\n",
        )
        .unwrap();

        let resp = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 60,
                "method": "tools/call",
                "params": { "name": "show_patch", "arguments": { "id": "demo/file-fix" } }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        for secret in [
            "evt_secret_123",
            "meta_secret_456",
            "solve_secret_789",
            "ghp_1234567890abcdef1234",
        ] {
            assert!(!text.contains(secret), "secret {secret:?} leaked:\n{text}");
        }
        let body: Value = serde_json::from_str(text).unwrap();
        assert!(body["meta_toml"].as_str().unwrap().contains("[REDACTED]"));
        assert!(body["solve_md"].as_str().unwrap().contains("[REDACTED]"));
        assert!(body["diff"].as_str().unwrap().contains("[REDACTED]"));
        assert!(body["diff"].as_str().unwrap().contains("+safe_line=1"));
        assert!(
            body["events"][0]["detail"]
                .as_str()
                .unwrap()
                .contains("[REDACTED]")
        );

        // Non-UTF-8 / binary diff cannot be sanitized reliably -> omitted (null).
        fs::write(dir.join("diff"), b"\x00\xff\xfeAPI_KEY=raw_binary_secret").unwrap();
        let bin_resp = handle_request_with(
            &json!({
                "jsonrpc": "2.0",
                "id": 61,
                "method": "tools/call",
                "params": { "name": "show_patch", "arguments": { "id": "demo/file-fix" } }
            }),
            &db_path,
            &bundles_dir,
            &patches_dir,
        )
        .unwrap();
        assert_eq!(bin_resp["result"]["isError"], false);
        let bin_text = bin_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!bin_text.contains("raw_binary_secret"));
        let bin_body: Value = serde_json::from_str(bin_text).unwrap();
        assert_eq!(bin_body["diff"], Value::Null);
    }

    #[test]
    fn sanitize_doctor_checks_omits_debuginfod_credentials_and_preserves_shape() {
        let checks = vec![
            crate::doctor::Check {
                name: "debuginfod".into(),
                status: "ok".into(),
                detail: "DEBUGINFOD_URLS=https://alice:hunter2@debug.corp.example/?token=abc"
                    .into(),
            },
            crate::doctor::Check {
                name: "daemon".into(),
                status: "warn".into(),
                detail: "systemctl --user unavailable: Authorization: Bearer sec_123456".into(),
            },
        ];
        let sanitized = sanitize_doctor_checks(checks);
        assert_eq!(sanitized.len(), 2);
        assert_eq!(sanitized[0].name, "debuginfod");
        assert_eq!(sanitized[0].status, "ok");
        assert_eq!(
            sanitized[0].detail,
            "DEBUGINFOD_URLS=https://debug.corp.example/"
        );
        assert!(!sanitized[0].detail.contains("alice"));
        assert!(!sanitized[0].detail.contains("hunter2"));
        assert!(!sanitized[0].detail.contains("abc"));
        assert_eq!(sanitized[1].name, "daemon");
        assert_eq!(sanitized[1].status, "warn");
        assert!(!sanitized[1].detail.contains("sec_123456"));
    }

    #[test]
    fn sanitize_json_value_redacts_all_value_types_under_sensitive_keys_and_preserves_confidence() {
        let input = json!({
            "schema_version": 1,
            "confidence": 0.87,
            "api_token": 123456,
            "password": "",
            "auth": { "user": "alice", "pin": 9876 },
            "credentials": ["tok1", 555123],
            "session_valid": true,
            "private_key": null,
            "root_cause": {
                "confidence": 0.9,
                "statement": "Authorization: Bearer leak_token_999",
                "secret_payload": { "nested": 42 }
            }
        });

        let sanitized = sanitize_json_value(input);
        assert_eq!(sanitized["schema_version"], 1);
        assert_eq!(sanitized["confidence"], 0.87);
        assert_eq!(sanitized["api_token"], "[REDACTED]");
        assert_eq!(sanitized["password"], "[REDACTED]");
        assert_eq!(sanitized["auth"], "[REDACTED]");
        assert_eq!(sanitized["credentials"], "[REDACTED]");
        assert_eq!(sanitized["session_valid"], "[REDACTED]");
        assert_eq!(sanitized["private_key"], "[REDACTED]");
        assert_eq!(sanitized["root_cause"]["confidence"], 0.9);
        assert_eq!(sanitized["root_cause"]["secret_payload"], "[REDACTED]");
        assert!(
            sanitized["root_cause"]["statement"]
                .as_str()
                .unwrap()
                .contains("[REDACTED]")
        );

        let serialized = sanitized.to_string();
        for leaked in [
            "123456",
            "alice",
            "9876",
            "tok1",
            "555123",
            "leak_token_999",
            "42",
        ] {
            assert!(
                !serialized.contains(leaked),
                "leaked {leaked:?} in {serialized}"
            );
        }
    }
}
