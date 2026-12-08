//! Best-effort removal of common credentials from text sent to an agent.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UrlScanMode {
    /// Unstructured log or text scanning: stop at whitespace/delimiters and
    /// apply the comma/semicolon log-field splitting heuristic.
    Unstructured,
    /// Already-tokenized CLI argument: the argument boundary is known, so
    /// authority scanning stops only at `/`, `?`, `#`, or end of argument.
    Argv,
}

pub fn redact(input: &str) -> String {
    redact_with_url_mode(input, UrlScanMode::Unstructured)
}

fn redact_with_url_mode(input: &str, url_mode: UrlScanMode) -> String {
    let bytes = input.as_bytes();
    let mut spans = Vec::<(usize, usize)>::new();
    let mut i = 0;
    while i < bytes.len() {
        if let Some((start, end)) = pem_private_key_span(bytes, i) {
            spans.push((start, end));
            i = end;
            continue;
        }
        if let Some((start, end, next_i)) = auth_header_end(bytes, i) {
            spans.push((start, end));
            i = next_i;
            continue;
        }
        if let Some((start, end, next_i)) = url_credential_span(bytes, i, url_mode) {
            spans.push((start, end));
            i = next_i;
            continue;
        }
        if let Some((start, end)) = standalone_bearer_span(bytes, i) {
            spans.push((start, end));
            i = end;
            continue;
        }
        if let Some((start, end)) = token_span(bytes, i) {
            spans.push((start, end));
            i = end;
            continue;
        }
        if let Some(assign) = assignment(bytes, i) {
            let key = normalize_key(&bytes[assign.key_start..assign.key_end]);
            if assign.is_option && is_secret_option_key(&key) {
                let span = inline_option_value_span(bytes, &assign, key.contains("AUTH"));
                if let Some((start, end, next_i)) = span {
                    spans.push((start, end));
                    i = next_i;
                    continue;
                }
            } else if is_secret_key(&key) {
                let span = if assign.separator == b':' && key.contains("COOKIE") {
                    cookie_value_span(bytes, assign.value_start)
                } else {
                    secret_value_span(bytes, assign.value_start, key.contains("AUTH"))
                };
                if let Some((start, end, next_i)) = span {
                    spans.push((start, end));
                    i = next_i;
                    continue;
                }
            } else if !is_metadata_key(&key)
                && let Some((start, end, next_i)) = long_value_span(bytes, assign.value_start)
            {
                spans.push((start, end));
                i = next_i;
                continue;
            }
            if assign.value_start > i {
                i = assign.value_start;
                continue;
            }
        }
        i += 1;
    }
    if spans.is_empty() {
        return input.to_owned();
    }
    spans.sort_unstable();
    let mut merged = Vec::<(usize, usize)>::new();
    for (start, end) in spans {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end));
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut cursor = 0;
    for (start, end) in merged {
        out.extend_from_slice(&bytes[cursor..start]);
        out.extend_from_slice(b"[REDACTED]");
        cursor = end;
    }
    out.extend_from_slice(&bytes[cursor..]);
    String::from_utf8_lossy(&out).into_owned()
}

/// Scrubs an already-tokenized CLI argument vector, redacting both separate
/// credential option/value pairs (such as `--user <cred>`) and individual
/// arguments while preserving argv layout.
pub(crate) fn redact_argv(argv: &[String]) -> Vec<String> {
    let program_is_curl = is_curl_command(argv);
    let mut out = Vec::with_capacity(argv.len());
    let mut redact_next: Option<SeparateOptionKind> = None;
    for arg in argv {
        if let Some(kind) = redact_next.take()
            && kind.should_redact_value(arg, program_is_curl)
        {
            out.push("[REDACTED]".into());
            continue;
        }
        redact_next = separate_credential_option(arg);
        out.push(redact_arg(arg));
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeparateOptionKind {
    /// Option that unconditionally consumes the following argument as a secret.
    Always,
    /// `--user`: takes a credential value unless the next arg looks like a flag without `:`.
    LongUser,
    /// `-u` / `-U`: takes a credential value for curl or whenever the value contains `:`.
    ShortUser,
}

impl SeparateOptionKind {
    fn should_redact_value(self, value: &str, program_is_curl: bool) -> bool {
        match self {
            Self::Always => true,
            Self::LongUser => !value.starts_with('-') || value.contains(':'),
            Self::ShortUser => value.contains(':') || (program_is_curl && !value.starts_with('-')),
        }
    }
}

fn is_curl_command(argv: &[String]) -> bool {
    let mut index = usize::from(argv.first().is_some_and(|arg| {
        std::path::Path::new(arg)
            .file_name()
            .is_some_and(|name| name == "env")
    }));
    while argv
        .get(index)
        .is_some_and(|arg| arg == "--" || (arg.contains('=') && !arg.starts_with('-')))
    {
        index += 1;
    }
    argv.get(index)
        .and_then(|arg| std::path::Path::new(arg).file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == "curl")
}

fn separate_credential_option(arg: &str) -> Option<SeparateOptionKind> {
    if arg.contains('=') {
        return None;
    }
    if let Some(name) = arg.strip_prefix("--") {
        if name.is_empty() {
            return None;
        }
        let normalized = normalize_key(name.as_bytes());
        if normalized == "USER" {
            return Some(SeparateOptionKind::LongUser);
        }
        if is_secret_option_key(&normalized) {
            return Some(SeparateOptionKind::Always);
        }
        return None;
    }
    if matches!(arg, "-u" | "-U") {
        return Some(SeparateOptionKind::ShortUser);
    }
    if let Some(name) = arg.strip_prefix('-')
        && name.len() > 1
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        let normalized = normalize_key(name.as_bytes());
        if is_secret_key(&normalized) {
            return Some(SeparateOptionKind::Always);
        }
    }
    None
}

/// Redacts a single already-tokenized CLI argument, using the argument or
/// quoting boundary for inline secret options, env assignments, and headers.
pub(crate) fn redact_arg(arg: &str) -> String {
    let bytes = arg.as_bytes();
    // Attached short credential option, e.g. `-ualice:hunter2` or `-Uproxy:pass`.
    if (arg.starts_with("-u") || arg.starts_with("-U"))
        && arg.len() > 2
        && !arg[2..].starts_with('-')
        && arg[2..].contains(':')
    {
        return format!("{}[REDACTED]", &arg[..2]);
    }
    // Inline header flags (`--header=Authorization: Bearer ...` / `-HAuthorization: ...`).
    if let Some(rest) = arg.strip_prefix("--header=") {
        return format!("--header={}", redact_arg(rest));
    }
    if let Some(rest) = arg.strip_prefix("-H")
        && !rest.is_empty()
        && rest.contains(':')
    {
        return format!("-H{}", redact_arg(rest));
    }
    // Inline option (`--key=value`, `-key=value`) or env assignment (`KEY=value`).
    if let Some(eq) = bytes.iter().position(|&b| b == b'=') {
        let lhs = &bytes[..eq];
        let (is_opt, raw_key) = if let Some(rest) = lhs.strip_prefix(b"--") {
            (true, rest)
        } else if let Some(rest) = lhs.strip_prefix(b"-") {
            (true, rest)
        } else {
            (false, lhs)
        };
        if !raw_key.is_empty()
            && raw_key
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            let key = normalize_key(raw_key);
            if (is_opt && is_secret_option_key(&key)) || (!is_opt && is_secret_key(&key)) {
                let value_start = eq + 1;
                if let Some((start, end)) = tokenized_value_bounds(bytes, value_start, false) {
                    return format!("{}[REDACTED]{}", &arg[..start], &arg[end..]);
                }
                return arg.to_owned();
            }
        }
    }
    // Single-argument HTTP header (e.g. after `-H`/`--header`).
    if let Some(colon) = bytes.iter().position(|&b| b == b':')
        && colon > 0
        && bytes.get(colon + 1) != Some(&b':')
        && bytes.get(colon + 1..colon + 3) != Some(b"//")
        && bytes[..colon]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        let key = normalize_key(&bytes[..colon]);
        if is_secret_key(&key) {
            let mut value_start = colon + 1;
            while value_start < bytes.len() && matches!(bytes[value_start], b' ' | b'\t') {
                value_start += 1;
            }
            if let Some((start, end)) =
                tokenized_value_bounds(bytes, value_start, key.contains("AUTH"))
            {
                return format!("{}[REDACTED]{}", &arg[..start], &arg[end..]);
            }
            return arg.to_owned();
        }
    }
    redact_with_url_mode(arg, UrlScanMode::Argv)
}

fn tokenized_value_bounds(
    bytes: &[u8],
    value_start: usize,
    allow_auth_scheme: bool,
) -> Option<(usize, usize)> {
    let first = *bytes.get(value_start)?;
    if matches!(first, b'"' | b'\'') {
        let inner = value_start + 1;
        if let Some((start, end)) = quoted_value_end(bytes, first, inner)
            && end + 1 == bytes.len()
        {
            let start = if allow_auth_scheme {
                strip_auth_scheme_in(bytes, start, end).unwrap_or(start)
            } else {
                start
            };
            return (end > start).then_some((start, end));
        }
        return (bytes.len() > value_start).then_some((value_start, bytes.len()));
    }
    let start = if allow_auth_scheme {
        strip_auth_scheme_in(bytes, value_start, bytes.len()).unwrap_or(value_start)
    } else {
        value_start
    };
    (bytes.len() > start).then_some((start, bytes.len()))
}

fn strip_auth_scheme_in(bytes: &[u8], start: usize, limit: usize) -> Option<usize> {
    let scheme_len = [
        b"bearer".as_slice(),
        b"basic".as_slice(),
        b"token".as_slice(),
    ]
    .into_iter()
    .find_map(|scheme| {
        bytes
            .get(start..start + scheme.len())
            .filter(|_| start + scheme.len() <= limit)
            .is_some_and(|s| s.eq_ignore_ascii_case(scheme))
            .then_some(scheme.len())
    })?;
    let mut p = start + scheme_len;
    let ws_start = p;
    while p < limit && matches!(bytes[p], b' ' | b'\t') {
        p += 1;
    }
    (p > ws_start && p < limit).then_some(p)
}

struct Assignment {
    option_start: usize,
    is_option: bool,
    enclosing_quote: Option<u8>,
    key_start: usize,
    key_end: usize,
    separator: u8,
    value_start: usize,
}

fn assignment(bytes: &[u8], i: usize) -> Option<Assignment> {
    let key_quote = match bytes.get(i) {
        Some(&q @ (b'"' | b'\'')) => Some(q),
        _ => None,
    };
    let (key_start, key_end, mut pos) = if let Some(q) = key_quote {
        let start = i + 1;
        let mut end = start;
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'))
        {
            end += 1;
        }
        if end == start || bytes.get(end) != Some(&q) {
            return None;
        }
        (start, end, end + 1)
    } else {
        if i > 0 {
            let prev = bytes[i - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                return None;
            }
            if prev == b'-'
                && i >= 2
                && (bytes[i - 2].is_ascii_alphanumeric() || bytes[i - 2] == b'_')
            {
                return None;
            }
        }
        if !bytes
            .get(i)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            return None;
        }
        let mut end = i;
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'))
        {
            end += 1;
        }
        if end == i {
            return None;
        }
        (i, end, end)
    };

    let ws_before_sep = pos;
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    let separator = *bytes.get(pos)?;
    if separator == b':' {
        // Require `:` directly after an unquoted key and never treat `::`
        // (Rust/C++ scope resolution) or `://` (URL scheme) as a key-value separator.
        if key_quote.is_none() && pos != ws_before_sep {
            return None;
        }
        if bytes.get(pos + 1) == Some(&b':') || bytes.get(pos + 1..pos + 3) == Some(b"//") {
            return None;
        }
    } else if separator != b'=' {
        return None;
    }

    let mut value_start = pos + 1;
    while value_start < bytes.len() && matches!(bytes[value_start], b' ' | b'\t') {
        value_start += 1;
    }
    let (option_start, is_option) = if key_quote.is_none() && separator == b'=' {
        if key_start >= 2
            && bytes[key_start - 1] == b'-'
            && bytes[key_start - 2] == b'-'
            && (key_start == 2
                || !(bytes[key_start - 3].is_ascii_alphanumeric()
                    || matches!(bytes[key_start - 3], b'_' | b'-')))
        {
            (key_start - 2, true)
        } else if key_start >= 1
            && bytes[key_start - 1] == b'-'
            && (key_start == 1
                || !(bytes[key_start - 2].is_ascii_alphanumeric()
                    || matches!(bytes[key_start - 2], b'_' | b'-')))
        {
            (key_start - 1, true)
        } else {
            (key_start, false)
        }
    } else {
        (key_start, false)
    };
    let enclosing_quote = (is_option && option_start > 0)
        .then(|| bytes[option_start - 1])
        .filter(|b| matches!(b, b'"' | b'\''));
    Some(Assignment {
        option_start,
        is_option,
        enclosing_quote,
        key_start,
        key_end,
        separator,
        value_start,
    })
}

fn normalize_key(raw: &[u8]) -> String {
    raw.iter()
        .map(|&b| {
            if b == b'-' {
                '_'
            } else {
                (b as char).to_ascii_uppercase()
            }
        })
        .collect()
}

fn is_secret_key(key: &str) -> bool {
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
    .any(|word| key.contains(word))
        || key.split('_').any(|part| part == "PASS")
}

fn is_metadata_key(key: &str) -> bool {
    const METADATA_KEYS: &[&str] = &[
        "EXECUTABLE",
        "PATH",
        "COREDUMP_FILENAME",
        "BUILD_ID",
        "FILE",
        "MODULE",
        "SOURCE",
        "UNIT",
        "CGROUP",
        "PACKAGE",
        "VERSION",
    ];
    METADATA_KEYS.iter().any(|meta| {
        key == *meta
            || (key.len() > meta.len()
                && key.ends_with(meta)
                && key.as_bytes()[key.len() - meta.len() - 1] == b'_')
    })
}

fn is_secret_option_key(key: &str) -> bool {
    is_secret_key(key) || matches!(key, "USER" | "PROXY_USER" | "OAUTH2_BEARER")
}

fn inline_option_value_span(
    bytes: &[u8],
    assign: &Assignment,
    allow_auth_scheme: bool,
) -> Option<(usize, usize, usize)> {
    let value_start = assign.value_start;
    let first = *bytes.get(value_start)?;
    // Already-tokenized standalone inline option (e.g. `--api-key=secret[1],2`).
    if assign.option_start == 0 && !bytes[value_start..].iter().any(u8::is_ascii_whitespace) {
        return tokenized_value_bounds(bytes, value_start, allow_auth_scheme)
            .map(|(start, end)| (start, end, bytes.len()));
    }
    // Quoted inline option inside serialized arrays/logs (e.g. `["--api-key=secret[1],2"]`).
    if let Some(q) = assign.enclosing_quote
        && let Some((start, quote_end)) = quoted_value_end(bytes, q, value_start)
    {
        return (quote_end > start).then_some((start, quote_end, quote_end + 1));
    }
    // Embedded in unquoted log text or structured output: keep delimiter boundaries.
    if matches!(first, b'"' | b'\'') {
        return secret_value_span(bytes, value_start, allow_auth_scheme);
    }
    secret_value_span(bytes, value_start, allow_auth_scheme)
}

fn value_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !b",;\"'{}[]".contains(&bytes[i]) {
        i += 1;
    }
    i
}

fn quoted_value_end(bytes: &[u8], quote: u8, start: usize) -> Option<(usize, usize)> {
    let mut p = start;
    while p < bytes.len() {
        if bytes[p] == b'\\' && p + 1 < bytes.len() {
            p += 2;
            continue;
        }
        if bytes[p] == quote {
            return Some((start, p));
        }
        if matches!(bytes[p], b'\n' | b'\r') {
            break;
        }
        p += 1;
    }
    None
}

fn strip_auth_scheme(bytes: &[u8], start: usize) -> Option<usize> {
    let scheme_len = [
        b"bearer".as_slice(),
        b"basic".as_slice(),
        b"token".as_slice(),
    ]
    .into_iter()
    .find_map(|scheme| {
        bytes
            .get(start..start + scheme.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(scheme))
            .then_some(scheme.len())
    })?;
    let mut p = start + scheme_len;
    let ws_start = p;
    while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
        p += 1;
    }
    (p > ws_start && value_end(bytes, p) > p).then_some(p)
}

fn cookie_value_span(bytes: &[u8], value_start: usize) -> Option<(usize, usize, usize)> {
    let first = *bytes.get(value_start)?;
    if matches!(first, b'"' | b'\'') {
        let inner_start = value_start + 1;
        if let Some((start, end)) = quoted_value_end(bytes, first, inner_start) {
            return (end > start).then_some((start, end, end + 1));
        }
        let end = line_end(bytes, inner_start);
        return (end > inner_start).then_some((inner_start, end, end));
    }
    let end = line_end(bytes, value_start);
    (end > value_start).then_some((value_start, end, end))
}

fn line_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') {
        i += 1;
    }
    i
}

fn secret_value_span(
    bytes: &[u8],
    value_start: usize,
    allow_auth_scheme: bool,
) -> Option<(usize, usize, usize)> {
    let first = *bytes.get(value_start)?;
    if matches!(first, b'"' | b'\'') {
        let inner_start = value_start + 1;
        if let Some((start, end)) = pem_private_key_span(bytes, inner_start) {
            let next_i = if bytes.get(end) == Some(&first) {
                end + 1
            } else {
                end
            };
            return Some((start, end, next_i));
        }
        if let Some((start, end)) = quoted_value_end(bytes, first, inner_start) {
            return (end > start).then_some((start, end, end + 1));
        }
        let end = value_end(bytes, inner_start);
        return (end > inner_start).then_some((inner_start, end, end));
    }
    if let Some((start, end)) = pem_private_key_span(bytes, value_start) {
        return Some((start, end, end));
    }
    let val_start = if allow_auth_scheme {
        strip_auth_scheme(bytes, value_start).unwrap_or(value_start)
    } else {
        value_start
    };
    let end = value_end(bytes, val_start);
    (end > val_start).then_some((val_start, end, end))
}

fn looks_like_path(value: &[u8]) -> bool {
    if value.is_empty() || value.iter().any(|&b| b == b'+' || b == b'=') {
        return false;
    }
    if value.starts_with(b"./") || value.starts_with(b"../") {
        return true;
    }
    const PATH_ROOTS: &[&[u8]] = &[
        b"/usr/", b"/var/", b"/home/", b"/etc/", b"/opt/", b"/tmp/", b"/lib/", b"/bin/", b"/sbin/",
        b"/run/", b"/proc/", b"/sys/",
    ];
    if PATH_ROOTS
        .iter()
        .any(|marker| value.windows(marker.len()).any(|window| window == *marker))
    {
        return true;
    }
    // Require a clear path shape (at least 2 slashes, non-empty lowercase/dotted segments,
    // and a filename with an extension) so high-entropy base64 blobs are never exempted.
    let trimmed = value.strip_prefix(b"/").unwrap_or(value);
    let mut segment_count = 0usize;
    let mut last: &[u8] = b"";
    for seg in trimmed.split(|&b| b == b'/') {
        if seg.is_empty() {
            return false;
        }
        if !seg
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(b))
        {
            return false;
        }
        segment_count += 1;
        last = seg;
    }
    if segment_count < 3 {
        return false;
    }
    let Some(dot) = last.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    let stem = &last[..dot];
    let ext = &last[dot + 1..];
    !stem.is_empty() && (1..=8).contains(&ext.len()) && ext.iter().all(u8::is_ascii_alphanumeric)
}

fn long_value_span(bytes: &[u8], value_start: usize) -> Option<(usize, usize, usize)> {
    let first = *bytes.get(value_start)?;
    if matches!(first, b'"' | b'\'') {
        let inner_start = value_start + 1;
        let end = long_value_end(bytes, inner_start)?;
        let next_i = if bytes.get(end) == Some(&first) {
            end + 1
        } else {
            end
        };
        Some((inner_start, end, next_i))
    } else {
        let end = long_value_end(bytes, value_start)?;
        Some((value_start, end, end))
    }
}

fn long_value_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut end = start;
    while end < bytes.len()
        && !bytes[end].is_ascii_whitespace()
        && !b",;\"'{}[]".contains(&bytes[end])
    {
        end += 1;
    }
    let slice = &bytes[start..end];
    if slice.len() >= 40
        && !looks_like_path(slice)
        && slice
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(b))
    {
        Some(end)
    } else {
        None
    }
}

fn auth_header_end(bytes: &[u8], i: usize) -> Option<(usize, usize, usize)> {
    let key_quote = bytes.get(i).copied().filter(|b| matches!(b, b'"' | b'\''));
    let name_start = if key_quote.is_some() { i + 1 } else { i };
    if key_quote.is_none()
        && i > 0
        && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_')
    {
        return None;
    }
    let remaining = bytes.get(name_start..)?;
    if remaining.len() < 13 || !remaining[..13].eq_ignore_ascii_case(b"authorization") {
        return None;
    }
    let mut p = name_start + 13;
    if let Some(q) = key_quote {
        if bytes.get(p) != Some(&q) {
            return None;
        }
        p += 1;
    }
    let mut saw_colon = false;
    while p < bytes.len() && matches!(bytes[p], b' ' | b'\t' | b':') {
        if bytes[p] == b':' {
            saw_colon = true;
        }
        p += 1;
    }
    if !saw_colon {
        return None;
    }
    let value_quote = bytes.get(p).copied().filter(|b| matches!(b, b'"' | b'\''));
    if value_quote.is_some() {
        p += 1;
    }
    let scheme_len = [
        b"bearer".as_slice(),
        b"basic".as_slice(),
        b"token".as_slice(),
    ]
    .into_iter()
    .find_map(|scheme| {
        bytes
            .get(p..p + scheme.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(scheme))
            .then_some(scheme.len())
    })?;
    p += scheme_len;
    let ws_start = p;
    while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
        p += 1;
    }
    if p == ws_start {
        return None;
    }
    if let Some(q) = value_quote {
        if let Some((start, end)) = quoted_value_end(bytes, q, p) {
            return (end > start).then_some((start, end, end + 1));
        }
        let end = value_end(bytes, p);
        return (end > p).then_some((p, end, end));
    }
    if let Some(&q @ (b'"' | b'\'')) = bytes.get(p) {
        let inner = p + 1;
        if let Some((start, end)) = quoted_value_end(bytes, q, inner) {
            return (end > start).then_some((start, end, end + 1));
        }
        let end = value_end(bytes, inner);
        return (end > inner).then_some((inner, end, end));
    }
    let end = value_end(bytes, p);
    (end > p).then_some((p, end, end))
}

fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

fn trim_ascii_whitespace(mut slice: &[u8]) -> &[u8] {
    while let Some(&first) = slice.first() {
        if first.is_ascii_whitespace() {
            slice = &slice[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = slice.last() {
        if last.is_ascii_whitespace() {
            slice = &slice[..slice.len() - 1];
        } else {
            break;
        }
    }
    slice
}

fn pem_private_key_span(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    const BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
    const END_PREFIX: &[u8] = b"-----END ";
    const DASHES: &[u8] = b"-----";

    if !bytes.get(i..)?.starts_with(BEGIN_PREFIX) {
        return None;
    }
    let label_start = i + BEGIN_PREFIX.len();
    let header_limit = (label_start + 64).min(bytes.len());
    let header_rel = bytes[label_start..header_limit]
        .windows(DASHES.len())
        .position(|w| w == DASHES)?;
    let label = &bytes[label_start..label_start + header_rel];
    if label.iter().any(|&b| matches!(b, b'\n' | b'\r'))
        || !contains_ascii_ignore_case(label, b"PRIVATE KEY")
    {
        return None;
    }
    let body_start = label_start + header_rel + DASHES.len();

    let search_limit = bytes[body_start..]
        .windows(BEGIN_PREFIX.len())
        .position(|w| w == BEGIN_PREFIX)
        .map_or(bytes.len(), |rel| body_start + rel);

    let mut scan = body_start;
    while scan + END_PREFIX.len() <= search_limit {
        let Some(rel) = bytes[scan..search_limit]
            .windows(END_PREFIX.len())
            .position(|w| w == END_PREFIX)
        else {
            break;
        };
        let end_label_start = scan + rel + END_PREFIX.len();
        let end_limit = (end_label_start + 64).min(search_limit);
        if let Some(end_rel) = bytes[end_label_start..end_limit]
            .windows(DASHES.len())
            .position(|w| w == DASHES)
        {
            let end_label = &bytes[end_label_start..end_label_start + end_rel];
            if !end_label.iter().any(|&b| matches!(b, b'\n' | b'\r'))
                && end_label.eq_ignore_ascii_case(label)
            {
                return Some((i, end_label_start + end_rel + DASHES.len()));
            }
        }
        scan = end_label_start;
    }

    // Truncated PEM block without a closing END line: redact through contiguous PEM body lines.
    let mut end = body_start;
    while end < bytes.len() {
        let next_line = bytes[end..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |p| end + p + 1);
        let line = trim_ascii_whitespace(&bytes[end..next_line]);
        if line.is_empty()
            || line
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(b))
            || line.starts_with(b"Proc-Type:")
            || line.starts_with(b"DEK-Info:")
        {
            end = next_line;
        } else {
            break;
        }
    }
    while end > body_start && matches!(bytes[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    Some((i, end))
}

fn is_ipv4_host(host: &[u8]) -> bool {
    let mut count = 0usize;
    for part in host.split(|&b| b == b'.') {
        if part.is_empty()
            || part.len() > 3
            || !part.iter().all(u8::is_ascii_digit)
            || std::str::from_utf8(part)
                .ok()
                .and_then(|s| s.parse::<u8>().ok())
                .is_none()
        {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn is_url_host_port(bytes: &[u8], allow_bare_with_port: bool) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let (host, has_port) = if let Some(colon) = bytes.iter().rposition(|&b| b == b':') {
        let port = &bytes[colon + 1..];
        if port.is_empty()
            || port.len() > 5
            || !port.iter().all(u8::is_ascii_digit)
            || std::str::from_utf8(port)
                .ok()
                .and_then(|s| s.parse::<u16>().ok())
                .is_none()
        {
            return false;
        }
        (&bytes[..colon], true)
    } else {
        (bytes, false)
    };
    if host.is_empty()
        || !host[0].is_ascii_alphanumeric()
        || !host[host.len() - 1].is_ascii_alphanumeric()
        || !host
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || host.windows(2).any(|w| w == b"..")
    {
        return false;
    }
    if host.eq_ignore_ascii_case(b"localhost") || is_ipv4_host(host) {
        return true;
    }
    if let Some(dot) = host.iter().rposition(|&b| b == b'.') {
        let tld = &host[dot + 1..];
        return tld.len() >= 2 && tld.iter().any(u8::is_ascii_alphabetic);
    }
    allow_bare_with_port && has_port
}

fn url_credential_span(bytes: &[u8], i: usize, mode: UrlScanMode) -> Option<(usize, usize, usize)> {
    if bytes.get(i..i + 3) != Some(b"://") || i == 0 {
        return None;
    }
    let mut scheme_start = i;
    while scheme_start > 0 {
        let b = bytes[scheme_start - 1];
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
            scheme_start -= 1;
        } else {
            break;
        }
    }
    if scheme_start == i || !bytes[scheme_start].is_ascii_alphabetic() {
        return None;
    }
    let auth_start = i + 3;
    let authority = match mode {
        UrlScanMode::Argv => {
            let mut auth_end = auth_start;
            while auth_end < bytes.len() && !matches!(bytes[auth_end], b'/' | b'?' | b'#') {
                auth_end += 1;
            }
            &bytes[auth_start..auth_end]
        }
        UrlScanMode::Unstructured => {
            let mut hard_end = auth_start;
            while hard_end < bytes.len()
                && !bytes[hard_end].is_ascii_whitespace()
                && !b"/?#\"'<>)]}".contains(&bytes[hard_end])
            {
                hard_end += 1;
            }
            let raw = &bytes[auth_start..hard_end];
            if !raw.contains(&b'@') {
                return None;
            }
            let continues_with_url_part = matches!(bytes.get(hard_end), Some(b'/' | b'?' | b'#'));
            let mut auth_len = raw.len();
            for (idx, &b) in raw.iter().enumerate() {
                if !matches!(b, b',' | b';') {
                    continue;
                }
                let rest = &raw[idx + 1..];
                let Some(next_at) = rest.iter().position(|&c| c == b'@') else {
                    break;
                };
                let rest_looks_like_field = rest[..next_at].contains(&b'=');
                if continues_with_url_part && !rest_looks_like_field {
                    continue;
                }
                let prefix = &raw[..idx];
                let is_complete_authority =
                    if let Some(prev_at) = prefix.iter().rposition(|&c| c == b'@') {
                        is_url_host_port(&prefix[prev_at + 1..], true)
                    } else {
                        prefix.contains(&b':') && is_url_host_port(prefix, false)
                    };
                if is_complete_authority {
                    auth_len = idx;
                    break;
                }
            }
            &raw[..auth_len]
        }
    };
    let at_rel = authority.iter().rposition(|&b| b == b'@')?;
    let userinfo = &authority[..at_rel];
    let colon_rel = userinfo.iter().position(|&b| b == b':')?;
    let pass_start = auth_start + colon_rel + 1;
    let pass_end = auth_start + at_rel;
    (pass_end > pass_start).then_some((pass_start, pass_end, pass_end + 1))
}

fn standalone_bearer_span(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        return None;
    }
    if !bytes
        .get(i..i + 6)
        .is_some_and(|s| s.eq_ignore_ascii_case(b"bearer"))
    {
        return None;
    }
    let mut p = i + 6;
    let ws_start = p;
    while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
        p += 1;
    }
    if p == ws_start {
        return None;
    }
    let tok_start = p;
    while p < bytes.len() && (bytes[p].is_ascii_alphanumeric() || b"-._~+/=".contains(&bytes[p])) {
        p += 1;
    }
    let token = &bytes[tok_start..p];
    if token.len() >= 16 || (token.starts_with(b"eyJ") && token.len() >= 10) {
        Some((tok_start, p))
    } else {
        None
    }
}

fn token_span(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    // `(prefix, min_total_len, case_sensitive)`
    const PATTERNS: &[(&[u8], usize, bool)] = &[
        (b"ghp_", 12, false),
        (b"gho_", 12, false),
        (b"ghu_", 12, false),
        (b"ghs_", 12, false),
        (b"ghr_", 12, false),
        (b"github_pat_", 19, false),
        (b"glpat-", 14, false),
        (b"sk-", 11, false),
        (b"xoxb-", 13, false),
        (b"xoxp-", 13, false),
        (b"AKIA", 20, true),
        (b"ASIA", 20, true),
        (b"AIza", 20, true),
    ];
    for &(pattern, min_len, case_sensitive) in PATTERNS {
        let matched = bytes.get(i..i + pattern.len()).is_some_and(|s| {
            if case_sensitive {
                s == pattern
            } else {
                s.eq_ignore_ascii_case(pattern)
            }
        });
        if matched {
            if i > 0
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || (case_sensitive && bytes[i - 1] == b'_'))
            {
                continue;
            }
            let mut end = i + pattern.len();
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || b"_-".contains(&bytes[end]))
            {
                end += 1;
            }
            if end - i >= min_len {
                return Some((i, end));
            }
        }
    }
    if bytes.get(i..i + 3) == Some(b"eyJ") && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
        let mut end = i;
        let mut parts = 0;
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || b"_-.".contains(&bytes[end]))
        {
            if bytes[end] == b'.' {
                parts += 1;
            }
            end += 1;
        }
        if parts >= 2 {
            return Some((i, end));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn redacts_secret_env_keys_case_insensitively() {
        for text in [
            "TOKEN=abc",
            "db_password=abc",
            "MY_API_KEY=abc",
            "AUTH_HEADER=abc",
            "PRIVATE_KEY=abc",
            "COOKIE=abc",
            "SESSION_ID=abc",
        ] {
            let safe = redact(text);
            assert!(!safe.contains("abc"), "{safe}");
            assert!(safe.contains("[REDACTED]"), "{safe}");
        }
    }

    #[test]
    fn redacts_bearer_and_recognized_token_shapes() {
        let text = "Authorization: Bearer opaque-secret ghp_1234567890abcdef github_pat_1234567890abcdef sk-1234567890abcdef xoxb-1234567890abcdef AKIA1234567890ABCDEF12 eyJhbGci.eyJzdWIi.signature";
        let safe = redact(text);
        for secret in [
            "opaque-secret",
            "ghp_",
            "github_pat_",
            "sk-",
            "xoxb-",
            "AKIA",
            "eyJ",
        ] {
            assert!(!safe.contains(secret), "{safe}");
        }
    }

    #[test]
    fn redacts_long_blobs_after_assignment_and_colon() {
        let secret = "a".repeat(48);
        let text = format!("hash={secret} fingerprint:{secret} password=safe\nnext");
        let safe = redact(&text);
        assert!(!safe.contains(&secret));
        assert!(safe.contains("password=[REDACTED]"));
        assert!(safe.contains("next"));
    }

    #[test]
    fn leaves_ordinary_text_and_unicode_intact() {
        let text = "普通 text, value=short, TOKEN appears but no assignment";
        assert_eq!(redact(text), text);
    }

    #[test]
    fn jwt_redaction_does_not_swallow_trailing_prose() {
        let text = "Received eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature and then crashed in gtk_main";
        assert_eq!(
            redact(text),
            "Received [REDACTED] and then crashed in gtk_main"
        );
    }

    #[test]
    fn preserves_long_filesystem_paths_and_metadata_keys() {
        let long_path = "/home/developer/projects/package-manager/target/debug/mend_binary";
        let relative_path = "var/lib/systemd/coredump/core_very_long_filename_without_dots_12345";
        let marker_path = "prefix/usr/share/very_long_asset_directory_name_without_dots_12345";
        let build_id = "0123456789abcdef0123456789abcdef01234567";
        let long_meta = "x".repeat(48);
        let text = format!(
            "exe={long_path}\n\
             target={relative_path}\n\
             asset:{marker_path}\n\
             BUILD_ID={build_id}\n\
             EXECUTABLE={long_meta}\n\
             PATH={long_meta}\n\
             COREDUMP_FILENAME={long_meta}\n\
             FILE={long_meta}\n\
             MODULE={long_meta}\n\
             SOURCE={long_meta}\n\
             UNIT={long_meta}\n\
             CGROUP={long_meta}\n\
             PACKAGE={long_meta}\n\
             VERSION={long_meta}"
        );
        assert_eq!(redact(&text), text);
    }

    #[test]
    fn redacts_colon_delimited_yaml_http_and_quoted_json_secrets() {
        assert_eq!(redact("Cookie: session123"), "Cookie: [REDACTED]");
        assert_eq!(redact("X-Api-Key: secret"), "X-Api-Key: [REDACTED]");
        assert_eq!(redact("password: mypass"), "password: [REDACTED]");
        assert_eq!(
            redact(r#"{"api_key": "secret", "token": "abc", "name": "mend"}"#),
            r#"{"api_key": "[REDACTED]", "token": "[REDACTED]", "name": "mend"}"#
        );
        assert_eq!(
            redact("{'api_key': 'secret', 'password': 'my pass'}"),
            "{'api_key': '[REDACTED]', 'password': '[REDACTED]'}"
        );
        // Rust/C++ scope operators must not be treated as colon key-value pairs.
        assert_eq!(
            redact("Auth::login -> Session::validate -> Token::parse"),
            "Auth::login -> Session::validate -> Token::parse"
        );
    }

    #[test]
    fn redacts_authorization_bearer_basic_and_token_case_insensitively() {
        assert_eq!(
            redact("Authorization: Basic dXNlcjpwYXNz=="),
            "Authorization: Basic [REDACTED]"
        );
        assert_eq!(
            redact("authorization: basic dXNlcjpwYXNz"),
            "authorization: basic [REDACTED]"
        );
        assert_eq!(
            redact("AUTHORIZATION: TOKEN my-secret-token-123"),
            "AUTHORIZATION: TOKEN [REDACTED]"
        );
        assert_eq!(
            redact("authorization: bearer opaque-jwt-like-token trailing"),
            "authorization: bearer [REDACTED] trailing"
        );
        assert_eq!(
            redact(r#"{"Authorization": "Basic dXNlcjpwYXNz", "ok": true}"#),
            r#"{"Authorization": "Basic [REDACTED]", "ok": true}"#
        );
        assert_eq!(
            redact("Proxy-Authorization: Basic cHJveHk6cGFzcw=="),
            "Proxy-Authorization: Basic [REDACTED]"
        );
    }

    #[test]
    fn authorization_prose_without_colon_is_not_redacted() {
        let prose = "Authorization token expired while refreshing session";
        assert_eq!(redact(prose), prose);
        let prose2 = "Authorization bearer failed";
        assert_eq!(redact(prose2), prose2);
    }

    #[test]
    fn looks_like_path_rejects_base64_and_preserves_real_paths() {
        use super::looks_like_path;

        // Base64 strings with leading `/`, `+`, `=`, or random mixed-case slashes must be redacted.
        let b64_leading_slash = "/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd";
        let b64_with_plus = "/usr/share/AbCdEfGh+IjKlMnOpQrStUvWxYz0123456789";
        let b64_with_eq = "/usr/share/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789==";
        let b64_random_slashes = "AbCdEfGh/IjKlMnOp/QrStUvWxYz0123456789abcd";
        for blob in [
            b64_leading_slash,
            b64_with_plus,
            b64_with_eq,
            b64_random_slashes,
        ] {
            assert!(!looks_like_path(blob.as_bytes()), "should reject {blob}");
            let line = format!("blob={blob}");
            assert_eq!(redact(&line), "blob=[REDACTED]", "should redact {blob}");
        }

        // Known path roots and clear dotted relative paths are preserved.
        for path in [
            "/usr/lib/very_long_library_directory_name_without_dots_123",
            "/run/user/1000/very_long_socket_directory_name_1234567890",
            "./relative/path/very_long_filename_without_dots_123456789",
            "../parent/path/very_long_filename_without_dots_1234567890",
            "srv/app/config/very_long_filename_with_extension_1234.toml",
        ] {
            assert!(looks_like_path(path.as_bytes()), "should accept {path}");
        }
    }

    #[test]
    fn cookie_and_set_cookie_headers_redact_full_line_or_quoted_value() {
        assert_eq!(
            redact("Cookie: session=abc; csrf=xyz; theme=dark\nHost: example.com"),
            "Cookie: [REDACTED]\nHost: example.com"
        );
        assert_eq!(
            redact("Set-Cookie: sid=secret123; HttpOnly; Secure; Path=/, other=val\r\nOK: 1"),
            "Set-Cookie: [REDACTED]\r\nOK: 1"
        );
        assert_eq!(
            redact(r#"{"Set-Cookie": "sid=abc; HttpOnly; Path=/", "ok": true}"#),
            r#"{"Set-Cookie": "[REDACTED]", "ok": true}"#
        );
    }

    #[test]
    fn redacts_url_credentials_pem_keys_standalone_bearer_and_extra_tokens() {
        // URL credentials
        assert_eq!(
            redact("Connecting to https://alice:hunter2@api.example.com:8443/v1?ok=1"),
            "Connecting to https://alice:[REDACTED]@api.example.com:8443/v1?ok=1"
        );
        assert_eq!(
            redact("DATABASE_URL=postgres://admin:s3cr3t@db.local:5432/app?token=t1"),
            "DATABASE_URL=postgres://admin:[REDACTED]@db.local:5432/app?token=[REDACTED]"
        );
        assert_eq!(
            redact("redis://:onlypass@localhost:6379/0"),
            "redis://:[REDACTED]@localhost:6379/0"
        );
        let clean_url = "https://example.com/path/foo:bar@baz";
        assert_eq!(redact(clean_url), clean_url);

        // PEM private key blocks (and NOT public certs)
        let pem = "prefix\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA12345\nabcdef==\n-----END RSA PRIVATE KEY-----\nsuffix";
        assert_eq!(redact(pem), "prefix\n[REDACTED]\nsuffix");
        let env_pem =
            "PRIVATE_KEY=-----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\n-----END PRIVATE KEY-----\nok";
        assert_eq!(redact(env_pem), "PRIVATE_KEY=[REDACTED]\nok");
        let cert = "-----BEGIN CERTIFICATE-----\nMIIDXTCCAkWg\n-----END CERTIFICATE-----";
        assert_eq!(redact(cert), cert);

        // Standalone Bearer tokens (and NOT short prose)
        assert_eq!(
            redact("Using Bearer eyJhbGciOiJIUzI1NiJ9 for auth"),
            "Using Bearer [REDACTED] for auth"
        );
        assert_eq!(
            redact("Failed with Bearer abcdef0123456789xyz in header"),
            "Failed with Bearer [REDACTED] in header"
        );
        assert_eq!(redact("Bearer expired"), "Bearer expired");

        // Additional token prefixes
        let tokens = "gho_1234567890abcdef ghu_1234567890abcdef ghs_1234567890abcdef ghr_1234567890abcdef glpat-1234567890abcdef ASIAIOSFODNN7EXAMPLE AIzaSyD1234567890abcdef1234567890abcd";
        let safe = redact(tokens);
        for tok in ["gho_", "ghu_", "ghs_", "ghr_", "glpat-", "ASIA", "AIza"] {
            assert!(!safe.contains(tok), "{tok} leaked in: {safe}");
        }
        // Case-sensitive AWS/Google prefixes must not hit ordinary identifiers.
        assert_eq!(
            redact("region=asian_pacific_southeast_1"),
            "region=asian_pacific_southeast_1"
        );
    }

    #[test]
    fn redacts_apikey_pass_and_credential_without_hitting_normal_words() {
        for secret in [
            "APIKEY=abc",
            "my_apikey=abc",
            "PASS=abc",
            "DB_PASS=abc",
            "PASS_PHRASE=abc",
            "SMTP_PASS_V2=abc",
            "db-pass=abc",
            "CREDENTIAL=abc",
            "AWS_CREDENTIALS=abc",
        ] {
            let safe = redact(secret);
            assert!(!safe.contains("abc"), "{secret} -> {safe}");
            assert!(safe.contains("[REDACTED]"), "{secret} -> {safe}");
        }
        for benign in [
            "bypass=true",
            "passed=42",
            "tests_passed=10",
            "compass=north",
        ] {
            assert_eq!(redact(benign), benign);
        }
    }

    #[test]
    fn redacts_complete_inline_secret_option_values_while_preserving_json_and_log_delimiters() {
        use super::{redact_arg, redact_argv};

        // Already-tokenized standalone inline options redact brackets and other structural chars.
        assert_eq!(redact("--api-key=sec[1],2;3{4}"), "--api-key=[REDACTED]");
        assert_eq!(redact("--password=p@ss[word]"), "--password=[REDACTED]");
        assert_eq!(redact("--user=alice:p@ss[1];2"), "--user=[REDACTED]");
        assert_eq!(
            redact("--password=\"my[secret],1\""),
            "--password=\"[REDACTED]\""
        );
        assert_eq!(
            redact(r#"["--api-key=sec[1],2;3","--ok"]"#),
            r#"["--api-key=[REDACTED]","--ok"]"#
        );
        assert_eq!(
            redact(r#"["--password=my pass [1],2;3","--ok"]"#),
            r#"["--password=[REDACTED]","--ok"]"#
        );
        assert_eq!(
            redact_arg("--header=Authorization: Bearer sec[1];2"),
            "--header=Authorization: Bearer [REDACTED]"
        );
        assert_eq!(
            redact_arg("--header=Accept: application/json"),
            "--header=Accept: application/json"
        );

        // `redact_arg` handles spaces and unbalanced quotes in already-tokenized argv elements.
        assert_eq!(
            redact_arg("--password=my pass [1],2;3"),
            "--password=[REDACTED]"
        );
        assert_eq!(redact_arg("--token='abc'123"), "--token=[REDACTED]");
        assert_eq!(redact_arg("--token='abc[1]'"), "--token='[REDACTED]'");
        assert_eq!(
            redact_arg("Authorization: Bearer tok[1];2"),
            "Authorization: Bearer [REDACTED]"
        );

        // `redact_argv` scrubs separate credential option values and preserves layout.
        let argv: Vec<String> = vec![
            "curl".into(),
            "--user".into(),
            "alice:hunter2[1]".into(),
            "-u".into(),
            "bob:s3cr3t".into(),
            "--password".into(),
            "-weird[pass]".into(),
            "-H".into(),
            "Authorization: Bearer tok[1];2".into(),
            "--api-key=sec[1],2".into(),
            "https://alice:p;s@api.example.com/v1".into(),
        ];
        assert_eq!(
            redact_argv(&argv),
            vec![
                "curl",
                "--user",
                "[REDACTED]",
                "-u",
                "[REDACTED]",
                "--password",
                "[REDACTED]",
                "-H",
                "Authorization: Bearer [REDACTED]",
                "--api-key=[REDACTED]",
                "https://alice:[REDACTED]@api.example.com/v1",
            ]
        );
        // Non-credential flags like `python3 -u script.py` and `systemd-run --user --scope` stay intact.
        assert_eq!(
            redact_argv(&["python3".into(), "-u".into(), "script.py".into()]),
            vec!["python3", "-u", "script.py"]
        );
        assert_eq!(
            redact_argv(&["systemd-run".into(), "--user".into(), "--scope".into()]),
            vec!["systemd-run", "--user", "--scope"]
        );

        // JSON and log text still preserve structural delimiters.
        assert_eq!(
            redact(r#"{"token":abc, "ok":true}"#),
            r#"{"token":[REDACTED], "ok":true}"#
        );
        assert_eq!(
            redact("log: [password=abc] next; token=xyz, done"),
            "log: [password=[REDACTED]] next; token=[REDACTED], done"
        );
        assert_eq!(redact("user=alice"), "user=alice");
    }

    #[test]
    fn url_userinfo_redacts_passwords_containing_semicolons_without_scanning_path() {
        assert_eq!(
            redact("https://alice:p;ss@api.example.com/v1"),
            "https://alice:[REDACTED]@api.example.com/v1"
        );
        assert_eq!(
            redact("postgres://admin:a;b;c@db.local:5432/app?token=t1"),
            "postgres://admin:[REDACTED]@db.local:5432/app?token=[REDACTED]"
        );
        assert_eq!(
            redact("https://alice:p@ss;word@api.example.com/foo:bar@baz"),
            "https://alice:[REDACTED]@api.example.com/foo:bar@baz"
        );
        assert_eq!(
            redact("https://example.com/a;b:c@d"),
            "https://example.com/a;b:c@d"
        );
    }

    #[test]
    fn url_userinfo_redacts_passwords_with_commas_and_preserves_path_and_next_field() {
        use super::redact_argv;

        assert_eq!(
            redact("https://alice:p,ss@api.example.com/v1"),
            "https://alice:[REDACTED]@api.example.com/v1"
        );
        assert_eq!(
            redact("postgres://admin:a,b,c@db.local:5432/app?token=t1"),
            "postgres://admin:[REDACTED]@db.local:5432/app?token=[REDACTED]"
        );
        assert_eq!(
            redact("https://alice:p@ss,word@api.example.com/foo:bar@baz"),
            "https://alice:[REDACTED]@api.example.com/foo:bar@baz"
        );
        assert_eq!(
            redact("https://example.com/a,b:c@d"),
            "https://example.com/a,b:c@d"
        );
        // Comma-delimited next log fields must not be swallowed into the URL authority.
        assert_eq!(
            redact("url=https://alice:p,ss@api.example.com,contact=bob@example.org"),
            "url=https://alice:[REDACTED]@api.example.com,contact=bob@example.org"
        );
        assert_eq!(
            redact("url=https://alice:p@ss,word@api.example.com:8443,contact=bob@example.org"),
            "url=https://alice:[REDACTED]@api.example.com:8443,contact=bob@example.org"
        );
        assert_eq!(
            redact("url=https://example.com:8080,contact=bob@example.org"),
            "url=https://example.com:8080,contact=bob@example.org"
        );
        assert_eq!(
            redact("https://alice:p,ss@api.example.com,https://bob:q,rr@other.com/v1"),
            "https://alice:[REDACTED]@api.example.com,https://bob:[REDACTED]@other.com/v1"
        );

        // Wrapper-argv regression test for URLs with comma and embedded `@` passwords.
        let argv = vec![
            "curl".into(),
            "https://alice:p,ss@api.example.com/v1".into(),
            "https://alice:p@ss,word@api.example.com/foo:bar@baz".into(),
            "--url=postgres://admin:1,2@db.local:5432/app".into(),
        ];
        assert_eq!(
            redact_argv(&argv),
            vec![
                "curl",
                "https://alice:[REDACTED]@api.example.com/v1",
                "https://alice:[REDACTED]@api.example.com/foo:bar@baz",
                "--url=postgres://admin:[REDACTED]@db.local:5432/app",
            ]
        );
    }

    #[test]
    fn pem_redaction_requires_matching_footer_and_stops_at_next_header() {
        // Truncated first block followed by a complete block with a different label.
        let mixed = "\
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA12345
diagnostic log line to preserve
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIabcdef
-----END EC PRIVATE KEY-----
tail";
        assert_eq!(
            redact(mixed),
            "[REDACTED]\ndiagnostic log line to preserve\n[REDACTED]\ntail"
        );

        // Truncated first block followed by a complete block with the SAME label.
        let same_label = "\
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA12345
keep this crash frame
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA67890
-----END RSA PRIVATE KEY-----";
        assert_eq!(
            redact(same_label),
            "[REDACTED]\nkeep this crash frame\n[REDACTED]"
        );

        // Mismatched footer does not consume intervening log text.
        let mismatched = "\
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA12345
important log line
-----END EC PRIVATE KEY-----";
        assert_eq!(
            redact(mismatched),
            "[REDACTED]\nimportant log line\n-----END EC PRIVATE KEY-----"
        );
    }

    #[test]
    fn argv_url_redaction_uses_argument_boundary_and_stops_at_authority_terminators() {
        use super::{redact_arg, redact_argv};

        // Passwords containing host-like `@domain,k=v` or brackets/quotes must be fully
        // redacted in argv mode without triggering the unstructured log-field split heuristic.
        let argv = vec![
            "curl".into(),
            "https://alice:p@ss.com,secret@api.example.com".into(),
            "https://alice:p@ss.com,a=b@api.example.com/v1".into(),
            "https://alice:p@localhost;x=1@api.example.com?q=a:b@c".into(),
            "https://alice:p]ss)1\"'<x>@api.example.com#frag:a@b".into(),
            "--url=postgres://admin:p@ss.com,k=v@db.local:5432/app?token=t1".into(),
        ];
        assert_eq!(
            redact_argv(&argv),
            vec![
                "curl",
                "https://alice:[REDACTED]@api.example.com",
                "https://alice:[REDACTED]@api.example.com/v1",
                "https://alice:[REDACTED]@api.example.com?q=a:b@c",
                "https://alice:[REDACTED]@api.example.com#frag:a@b",
                "--url=postgres://admin:[REDACTED]@db.local:5432/app?token=[REDACTED]",
            ]
        );

        // Both argv and unstructured paths stop authority scanning at `/`, `?`, and `#`.
        for clean in [
            "https://example.com/foo:bar@baz",
            "https://example.com?foo:bar@baz",
            "https://example.com#foo:bar@baz",
        ] {
            assert_eq!(redact_arg(clean), clean);
            assert_eq!(redact(clean), clean);
        }

        // Unstructured logs retain the comma/semicolon field-splitting heuristic.
        assert_eq!(
            redact("url=https://alice:p,ss@api.example.com,contact=bob@example.org"),
            "url=https://alice:[REDACTED]@api.example.com,contact=bob@example.org"
        );
    }
}
