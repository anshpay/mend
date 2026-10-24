//! Best-effort removal of common credentials from text sent to an agent.

pub fn redact(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut spans = Vec::<(usize, usize)>::new();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(end) = bearer_end(bytes, i) {
            spans.push((end.0, end.1));
            i = end.1;
            continue;
        }
        if let Some((key_end, value_start, separator)) = assignment(bytes, i) {
            let key = String::from_utf8_lossy(&bytes[i..key_end]).to_ascii_uppercase();
            if separator == b'=' && is_secret_key(&key) {
                let end = value_end(bytes, value_start);
                if end > value_start {
                    spans.push((value_start, end));
                    i = end;
                    continue;
                }
            }
            if let Some(end) = long_value_end(bytes, value_start) {
                spans.push((value_start, end));
                i = end;
                continue;
            }
        }
        if let Some((start, end)) = token_span(bytes, i) {
            spans.push((start, end));
            i = end;
            continue;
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

fn assignment(bytes: &[u8], i: usize) -> Option<(usize, usize, u8)> {
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        return None;
    }
    let mut end = i;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    if end == i || !matches!(bytes.get(end), Some(b'=') | Some(b':')) {
        return None;
    }
    let separator = bytes[end];
    let mut value_start = end + 1;
    while value_start < bytes.len() && bytes[value_start].is_ascii_whitespace() {
        value_start += 1;
    }
    Some((end, value_start, separator))
}

fn is_secret_key(key: &str) -> bool {
    [
        "TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY", "AUTH", "COOKIE", "SESSION", "PRIVATE",
    ]
    .iter()
    .any(|word| key.contains(word))
}

fn value_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !b",;".contains(&bytes[i]) {
        i += 1;
    }
    i
}

fn long_value_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut end = start;
    while end < bytes.len() && !bytes[end].is_ascii_whitespace() && !b",;\"'".contains(&bytes[end])
    {
        end += 1;
    }
    if end - start >= 40
        && bytes[start..end]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(b))
    {
        Some(end)
    } else {
        None
    }
}

fn bearer_end(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let remaining = bytes.get(i..)?;
    if remaining.len() >= 13 && remaining[..13].eq_ignore_ascii_case(b"authorization") {
        let mut p = i + 13;
        while p < bytes.len() && (bytes[p].is_ascii_whitespace() || bytes[p] == b':') {
            p += 1;
        }
        if bytes
            .get(p..p + 6)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"bearer"))
        {
            p += 6;
            while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            let end = value_end(bytes, p);
            if end > p {
                return Some((p, end));
            }
        }
    }
    None
}

fn token_span(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let patterns: &[&[u8]] = &[b"ghp_", b"github_pat_", b"sk-", b"xoxb-", b"xoxp-", b"AKIA"];
    for pattern in patterns {
        if bytes
            .get(i..i + pattern.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(pattern))
        {
            if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
                continue;
            }
            let mut end = i + pattern.len();
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || b"_-".contains(&bytes[end]))
            {
                end += 1;
            }
            if end - i
                >= if *pattern == b"AKIA" {
                    20
                } else {
                    pattern.len() + 8
                }
            {
                return Some((i, end));
            }
        }
    }
    if bytes.get(i..i + 3) == Some(b"eyJ") && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
        let mut end = i;
        let mut parts = 0;
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || b"_- .".contains(&bytes[end]))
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
}
