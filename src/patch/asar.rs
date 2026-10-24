//! Small reader and writer for Electron's Chromium Pickle ASAR format.
use anyhow::{Context, Result, ensure};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

const BLOCK: usize = 4 * 1024 * 1024;

fn read_header(path: &Path) -> Result<(Value, usize, Vec<u8>)> {
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    ensure!(bytes.len() >= 16, "ASAR header is truncated");
    let word = |i: usize| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
    ensure!(word(0) == 4, "invalid ASAR Pickle header marker");
    let pickle_size = word(4);
    let payload_size = word(8);
    let json_len = word(12);
    ensure!(pickle_size == payload_size + 4, "invalid ASAR Pickle sizes");
    ensure!(
        16 + json_len <= bytes.len(),
        "ASAR JSON header is truncated"
    );
    let padded = (json_len + 3) & !3;
    ensure!(
        16 + padded <= bytes.len(),
        "ASAR padded header is truncated"
    );
    let json: Value =
        serde_json::from_slice(&bytes[16..16 + json_len]).context("parse ASAR header JSON")?;
    let data_start = 8 + pickle_size;
    ensure!(
        data_start <= bytes.len(),
        "ASAR data offset is outside archive"
    );
    Ok((json, data_start, bytes))
}

pub fn extract(asar: &Path, dest: &Path) -> Result<()> {
    let (header, base, bytes) = read_header(asar)?;
    header.get("files").context("ASAR header lacks files")?;
    fs::create_dir_all(dest)?;
    extract_tree(&header, dest, base, &bytes, "")
}

fn extract_tree(node: &Value, dest: &Path, base: usize, bytes: &[u8], prefix: &str) -> Result<()> {
    let entries = node
        .get("files")
        .and_then(Value::as_object)
        .context("invalid ASAR directory")?;
    for (name, entry) in entries {
        ensure!(
            !name.contains('/') && name != "." && name != "..",
            "unsafe ASAR path component"
        );
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let target = dest.join(&rel);
        if entry.get("files").is_some() {
            fs::create_dir_all(&target)?;
            extract_tree(entry, dest, base, bytes, &rel)?;
        } else if let Some(link) = entry.get("link").and_then(Value::as_str) {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            std::os::unix::fs::symlink(link, target)?;
        } else if entry.get("unpacked").and_then(Value::as_bool) != Some(true) {
            let size = entry
                .get("size")
                .and_then(Value::as_u64)
                .context("ASAR file has no size")? as usize;
            let offset = entry
                .get("offset")
                .and_then(Value::as_str)
                .context("ASAR file has no offset")?
                .parse::<usize>()?;
            let start = base.checked_add(offset).context("ASAR offset overflow")?;
            let end = start.checked_add(size).context("ASAR size overflow")?;
            ensure!(end <= bytes.len(), "ASAR file data is truncated: {rel}");
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(target, &bytes[start..end])?;
        }
    }
    Ok(())
}

pub fn pack(src_dir: &Path, out_asar: &Path, template_header: &Path) -> Result<()> {
    let (mut header, _, _) = read_header(template_header)?;
    let mut data = Vec::new();
    let files = header
        .get_mut("files")
        .and_then(Value::as_object_mut)
        .context("ASAR header lacks files")?;
    update_directory(src_dir, files, &mut data, "")?;
    let json = serde_json::to_vec(&header)?;
    let padded = (json.len() + 3) & !3;
    let payload_size = 4 + padded;
    let pickle_size = 4 + payload_size;
    let mut out = Vec::with_capacity(8 + pickle_size + data.len());
    for n in [
        4u32,
        pickle_size as u32,
        payload_size as u32,
        json.len() as u32,
    ] {
        out.extend_from_slice(&n.to_le_bytes());
    }
    out.extend_from_slice(&json);
    out.resize(16 + padded, 0);
    out.extend_from_slice(&data);
    if let Some(parent) = out_asar.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_asar, out)?;
    Ok(())
}

fn update_directory(
    src: &Path,
    entries: &mut Map<String, Value>,
    data: &mut Vec<u8>,
    prefix: &str,
) -> Result<()> {
    let mut current = Vec::new();
    for entry in fs::read_dir(src).with_context(|| format!("read ASAR tree {}", src.display()))? {
        let entry = entry?;
        current.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
            entry.file_type()?,
        ));
    }
    current.sort_by(|a, b| a.0.cmp(&b.0));
    let present = current
        .iter()
        .map(|e| e.0.as_str())
        .collect::<std::collections::HashSet<_>>();
    entries.retain(|name, value| {
        present.contains(name.as_str())
            || value.get("unpacked").and_then(Value::as_bool) == Some(true)
    });
    let order = entries.keys().cloned().collect::<Vec<_>>();
    current.sort_by_key(|(name, _, _)| {
        order
            .iter()
            .position(|old| old == name)
            .unwrap_or(usize::MAX)
    });
    for (name, path, ty) in current {
        let prev = entries
            .get(&name)
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new()));
        let mut item = if ty.is_dir() {
            let mut children = prev
                .get("files")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            update_directory(&path, &mut children, data, &format!("{prefix}{name}/"))?;
            let mut m = Map::new();
            m.insert("files".into(), Value::Object(children));
            Value::Object(m)
        } else if ty.is_symlink() {
            let mut m = Map::new();
            m.insert(
                "link".into(),
                Value::String(fs::read_link(&path)?.to_string_lossy().into_owned()),
            );
            Value::Object(m)
        } else if prev.get("unpacked").and_then(Value::as_bool) == Some(true) {
            prev
        } else {
            let bytes = fs::read(&path)?;
            let offset = data.len();
            data.extend_from_slice(&bytes);
            let mut m = prev.as_object().cloned().unwrap_or_default();
            m.insert("size".into(), Value::from(bytes.len() as u64));
            m.insert("offset".into(), Value::String(offset.to_string()));
            if let Some(integrity) = m.get("integrity").cloned() {
                m.insert("integrity".into(), integrity_value(&bytes, integrity));
            }
            Value::Object(m)
        };
        // Keep an explicit default entry as an object, and preserve template attributes.
        if item.is_null() {
            item = Value::Object(Map::new());
        }
        entries.insert(name, item);
    }
    Ok(())
}

fn integrity_value(bytes: &[u8], previous: Value) -> Value {
    if !previous.is_object() {
        return previous;
    }
    let hash = |data: &[u8]| {
        Sha256::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let blocks = bytes
        .chunks(BLOCK)
        .map(|b| Value::String(hash(b)))
        .collect::<Vec<_>>();
    let mut m = previous.as_object().cloned().unwrap_or_default();
    m.insert("algorithm".into(), Value::String("SHA256".into()));
    m.insert("hash".into(), Value::String(hash(bytes)));
    m.insert("blockSize".into(), Value::from(BLOCK));
    m.insert("blocks".into(), Value::Array(blocks));
    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tempfile::tempdir;

    fn template(dir: &Path) -> PathBuf {
        let src = dir.join("src");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("nested/main.js"), "hello\n").unwrap();
        fs::write(src.join("large.js"), "x".repeat(1024 * 1024)).unwrap();
        let header = dir.join("template.asar");
        let mut h = Map::new();
        h.insert("files".into(), Value::Object(Map::new()));
        fs::write(&header, b"").unwrap();
        // Seed with an empty valid archive, then use it as pack's template.
        let empty_json = serde_json::to_vec(&Value::Object(h)).unwrap();
        let padded = (empty_json.len() + 3) & !3;
        let payload = 4 + padded;
        let mut b = Vec::new();
        for n in [
            4u32,
            (4 + payload) as u32,
            payload as u32,
            empty_json.len() as u32,
        ] {
            b.extend(n.to_le_bytes());
        }
        b.extend(empty_json);
        b.resize(16 + padded, 0);
        fs::write(&header, b).unwrap();
        header
    }
    #[test]
    fn own_pack_extract_pack_is_byte_identical() {
        let d = tempdir().unwrap();
        let src = d.path().join("src");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("nested/main.js"), "hello\n").unwrap();
        fs::write(src.join("large.js"), "x".repeat(1024 * 1024)).unwrap();
        let seed = template(d.path());
        let a = d.path().join("a.asar");
        pack(&src, &a, &seed).unwrap();
        let extracted = d.path().join("extracted");
        extract(&a, &extracted).unwrap();
        let b = d.path().join("b.asar");
        pack(&extracted, &b, &a).unwrap();
        assert_eq!(fs::read(a).unwrap(), fs::read(b).unwrap());
    }
    #[test]
    fn extract_modify_pack_round_trip() {
        let d = tempdir().unwrap();
        let src = d.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.js"), "old\n").unwrap();
        let seed = template(d.path());
        let a = d.path().join("a.asar");
        pack(&src, &a, &seed).unwrap();
        let x = d.path().join("x");
        extract(&a, &x).unwrap();
        fs::write(x.join("a.js"), "new\n").unwrap();
        let b = d.path().join("b.asar");
        pack(&x, &b, &a).unwrap();
        let y = d.path().join("y");
        extract(&b, &y).unwrap();
        assert_eq!(fs::read(y.join("a.js")).unwrap(), b"new\n");
    }

    #[test]
    fn installed_real_archive_extracts_and_repacks() {
        let Some(real) = [
            "/usr/lib/obsidian/app.asar",
            "/usr/lib/electron43/resources/default_app.asar",
        ]
        .iter()
        .map(Path::new)
        .find(|p| p.is_file()) else {
            eprintln!("no real .asar archive found; skipped");
            return;
        };
        let d = tempdir().unwrap();
        let first = d.path().join("first");
        extract(real, &first).unwrap();
        let packed = d.path().join("roundtrip.asar");
        pack(&first, &packed, real).unwrap();
        let second = d.path().join("second");
        extract(&packed, &second).unwrap();
        assert_eq!(tree_digest(&first), tree_digest(&second));
        eprintln!("real ASAR round trip passed: {}", real.display());
    }
    fn tree_digest(root: &Path) -> Vec<(String, String)> {
        fn visit(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
            for e in fs::read_dir(dir).unwrap() {
                let e = e.unwrap();
                let p = e.path();
                let rel = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                if e.file_type().unwrap().is_dir() {
                    visit(root, &p, out);
                } else if e.file_type().unwrap().is_symlink() {
                    out.push((rel, format!("link:{}", fs::read_link(p).unwrap().display())));
                } else {
                    let bytes = fs::read(p).unwrap();
                    let digest = Sha256::digest(&bytes)
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>();
                    out.push((rel, format!("file:{digest}")));
                }
            }
            out.sort();
        }
        let mut out = Vec::new();
        visit(root, root, &mut out);
        out
    }
}
