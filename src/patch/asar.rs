//! Small streaming reader and writer for Electron's Chromium Pickle ASAR format.
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const BLOCK: usize = 4 * 1024 * 1024;
const HASH_BUF_SIZE: usize = 64 * 1024;
const MAX_HEADER_JSON_LEN: u64 = 64 * 1024 * 1024;
const MAX_SYMLINK_DEPTH: usize = 40;

struct PackedFile {
    path: PathBuf,
    size: u64,
    sha256: Option<String>,
}

fn read_header(path: &Path) -> Result<(Value, u64, u64, fs::File)> {
    let mut file = fs::File::open(path).with_context(|| format!("read {}", path.display()))?;
    let file_len = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?
        .len();
    ensure!(file_len >= 16, "ASAR header is truncated");
    let mut preamble = [0u8; 16];
    file.read_exact(&mut preamble)
        .context("ASAR header is truncated")?;
    let word = |i: usize| u32::from_le_bytes(preamble[i..i + 4].try_into().unwrap()) as u64;
    ensure!(word(0) == 4, "invalid ASAR Pickle header marker");
    let pickle_size = word(4);
    let payload_size = word(8);
    let json_len = word(12);
    ensure!(pickle_size == payload_size + 4, "invalid ASAR Pickle sizes");
    ensure!(
        json_len <= MAX_HEADER_JSON_LEN,
        "ASAR JSON header exceeds {} byte limit",
        MAX_HEADER_JSON_LEN
    );
    let json_end = 16u64
        .checked_add(json_len)
        .context("ASAR JSON length overflow")?;
    ensure!(json_end <= file_len, "ASAR JSON header is truncated");
    let padded = (json_len + 3) & !3;
    let padded_end = 16u64
        .checked_add(padded)
        .context("ASAR padded length overflow")?;
    ensure!(padded_end <= file_len, "ASAR padded header is truncated");
    let data_start = 8u64
        .checked_add(pickle_size)
        .context("ASAR data offset overflow")?;
    ensure!(
        padded_end <= data_start,
        "ASAR JSON header overlaps data region"
    );
    ensure!(
        data_start <= file_len,
        "ASAR data offset is outside archive"
    );
    let json_len_usize =
        usize::try_from(json_len).context("ASAR JSON header exceeds address space")?;
    let mut json_buf = vec![0u8; json_len_usize];
    file.read_exact(&mut json_buf)
        .context("ASAR JSON header is truncated")?;
    let json: Value = serde_json::from_slice(&json_buf).context("parse ASAR header JSON")?;
    Ok((json, data_start, file_len, file))
}

fn validate_asar_symlink_target(prefix: &str, link: &str) -> Result<PathBuf> {
    ensure!(
        !link.is_empty() && !link.contains('\0'),
        "unsafe ASAR symlink target"
    );
    let link_path = Path::new(link);
    ensure!(
        !link_path.is_absolute(),
        "ASAR symlink target must be relative: {link}"
    );
    let mut target_parts = Vec::new();
    for component in link_path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => target_parts.push(part),
            std::path::Component::ParentDir => {
                target_parts
                    .pop()
                    .with_context(|| format!("ASAR symlink target escapes archive root: {link}"))?;
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                anyhow::bail!("ASAR symlink target must be relative: {link}");
            }
        }
    }
    let parent_parts: Vec<&std::ffi::OsStr> = prefix
        .split('/')
        .filter(|part| !part.is_empty())
        .map(std::ffi::OsStr::new)
        .collect();
    let mut common = 0usize;
    while common < parent_parts.len()
        && common < target_parts.len()
        && parent_parts[common] == target_parts[common]
    {
        common += 1;
    }
    let mut rel = PathBuf::new();
    for _ in common..parent_parts.len() {
        rel.push("..");
    }
    for part in &target_parts[common..] {
        rel.push(part);
    }
    if rel.as_os_str().is_empty() {
        rel.push(".");
    }
    Ok(rel)
}

fn resolve_symlink_dir(archive_root: &Path, parts: &[String], depth: usize) -> Result<Vec<String>> {
    ensure!(
        depth <= MAX_SYMLINK_DEPTH,
        "ASAR symlink target exceeds maximum resolution depth"
    );
    let mut resolved: Vec<String> = Vec::new();
    for part in parts {
        let mut candidate = archive_root.to_path_buf();
        for seg in &resolved {
            candidate.push(seg);
        }
        candidate.push(part);
        let meta = fs::symlink_metadata(&candidate).with_context(|| {
            format!(
                "cannot collapse '..' across unresolved path component: {}",
                candidate.display()
            )
        })?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&candidate)?;
            let target_str = target
                .to_str()
                .with_context(|| format!("non-UTF-8 ASAR symlink target: {}", target.display()))?;
            ensure!(
                !target_str.is_empty() && !target_str.contains('\0'),
                "unsafe ASAR symlink target"
            );
            ensure!(
                !target.is_absolute(),
                "ASAR symlink target must be relative: {target_str}"
            );
            resolved = resolve_components_within_root(
                archive_root,
                resolved,
                &target,
                target_str,
                depth + 1,
            )?;
            resolved = resolve_symlink_dir(archive_root, &resolved, depth + 1)?;
        } else if meta.is_dir() {
            resolved.push(part.clone());
        } else {
            bail!(
                "cannot collapse '..' across non-directory in ASAR symlink target: {}",
                candidate.display()
            );
        }
    }
    Ok(resolved)
}

fn resolve_components_within_root(
    archive_root: &Path,
    mut resolved: Vec<String>,
    link: &Path,
    raw: &str,
    depth: usize,
) -> Result<Vec<String>> {
    ensure!(
        depth <= MAX_SYMLINK_DEPTH,
        "ASAR symlink target exceeds maximum resolution depth: {raw}"
    );
    for component in link.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => {
                let part = part
                    .to_str()
                    .with_context(|| format!("non-UTF-8 ASAR symlink target: {raw}"))?;
                resolved.push(part.to_owned());
            }
            std::path::Component::ParentDir => {
                resolved = resolve_symlink_dir(archive_root, &resolved, depth)?;
                resolved
                    .pop()
                    .with_context(|| format!("ASAR symlink target escapes archive root: {raw}"))?;
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                anyhow::bail!("ASAR symlink target must be relative: {raw}");
            }
        }
    }
    Ok(resolved)
}

fn encode_asar_symlink_target(archive_root: &Path, prefix: &str, link: &Path) -> Result<String> {
    let raw = link
        .to_str()
        .with_context(|| format!("non-UTF-8 ASAR symlink target: {}", link.display()))?;
    ensure!(
        !raw.is_empty() && !raw.contains('\0'),
        "unsafe ASAR symlink target"
    );
    ensure!(
        !link.is_absolute(),
        "ASAR symlink target must be relative: {raw}"
    );
    let base: Vec<String> = prefix
        .split('/')
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect();
    let resolved = resolve_components_within_root(archive_root, base, link, raw, 0)?;
    if resolved.is_empty() {
        Ok(".".to_owned())
    } else {
        Ok(resolved.join("/"))
    }
}

pub fn extract(asar: &Path, dest: &Path) -> Result<()> {
    let (header, base, file_len, mut file) = read_header(asar)?;
    header.get("files").context("ASAR header lacks files")?;
    fs::create_dir_all(dest)?;
    extract_tree(&header, dest, base, file_len, &mut file, "")
}

fn extract_tree(
    node: &Value,
    dest: &Path,
    base: u64,
    file_len: u64,
    file: &mut fs::File,
    prefix: &str,
) -> Result<()> {
    let entries = node
        .get("files")
        .and_then(Value::as_object)
        .context("invalid ASAR directory")?;
    for (name, entry) in entries {
        ensure!(
            !name.is_empty()
                && !name.contains('/')
                && !name.contains('\\')
                && !name.contains('\0')
                && name != "."
                && name != "..",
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
            extract_tree(entry, dest, base, file_len, file, &rel)?;
        } else if let Some(link) = entry.get("link").and_then(Value::as_str) {
            let fs_link = validate_asar_symlink_target(prefix, link)?;
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            std::os::unix::fs::symlink(fs_link, target)?;
        } else if entry.get("unpacked").and_then(Value::as_bool) != Some(true) {
            let size = entry
                .get("size")
                .and_then(Value::as_u64)
                .context("ASAR file has no size")?;
            let offset = entry
                .get("offset")
                .and_then(Value::as_str)
                .context("ASAR file has no offset")?
                .parse::<u64>()?;
            let start = base.checked_add(offset).context("ASAR offset overflow")?;
            let end = start.checked_add(size).context("ASAR size overflow")?;
            ensure!(end <= file_len, "ASAR file data is truncated: {rel}");
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            file.seek(SeekFrom::Start(start))?;
            let mut out_file = BufWriter::new(fs::File::create(&target)?);
            let copied = io::copy(&mut Read::by_ref(file).take(size), &mut out_file)?;
            out_file.flush()?;
            ensure!(copied == size, "ASAR file data is truncated: {rel}");
        }
    }
    Ok(())
}

fn template_uses_integrity(node: &Value) -> bool {
    let Some(files) = node.get("files").and_then(Value::as_object) else {
        return false;
    };
    files.values().any(|entry| {
        entry.get("integrity").is_some_and(Value::is_object) || template_uses_integrity(entry)
    })
}

fn contains_unpacked(value: &Value) -> bool {
    if value.get("unpacked").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    value
        .get("files")
        .and_then(Value::as_object)
        .is_some_and(|files| files.values().any(contains_unpacked))
}

fn prune_to_unpacked(value: &mut Value) {
    if value.get("unpacked").and_then(Value::as_bool) == Some(true) {
        return;
    }
    if let Some(files) = value.get_mut("files").and_then(Value::as_object_mut) {
        files.retain(|_, child| contains_unpacked(child));
        for child in files.values_mut() {
            prune_to_unpacked(child);
        }
    }
}

fn encode_header_sizes(json_len: usize, max_json_len: u64) -> Result<(u32, u32, u32, usize)> {
    let json_len_u64 = u64::try_from(json_len).context("ASAR JSON length overflow")?;
    ensure!(
        json_len_u64 <= max_json_len,
        "ASAR JSON header exceeds {} byte limit",
        max_json_len
    );
    let padded = json_len
        .checked_add(3)
        .context("ASAR padded length overflow")?
        & !3;
    let payload_size = padded
        .checked_add(4)
        .context("ASAR payload size overflow")?;
    let pickle_size = payload_size
        .checked_add(4)
        .context("ASAR Pickle size overflow")?;
    let pickle_u32 = u32::try_from(pickle_size).context("ASAR Pickle size exceeds u32")?;
    let payload_u32 = u32::try_from(payload_size).context("ASAR payload size exceeds u32")?;
    let json_len_u32 = u32::try_from(json_len).context("ASAR JSON length exceeds u32")?;
    Ok((pickle_u32, payload_u32, json_len_u32, padded))
}

pub fn pack(src_dir: &Path, out_asar: &Path, template_header: &Path) -> Result<()> {
    pack_with_header_limit(src_dir, out_asar, template_header, MAX_HEADER_JSON_LEN)
}

fn pack_with_header_limit(
    src_dir: &Path,
    out_asar: &Path,
    template_header: &Path,
    max_header_json_len: u64,
) -> Result<()> {
    pack_with_options(
        src_dir,
        out_asar,
        template_header,
        max_header_json_len,
        || {},
    )
}

fn pack_with_options<H>(
    src_dir: &Path,
    out_asar: &Path,
    template_header: &Path,
    max_header_json_len: u64,
    before_write: H,
) -> Result<()>
where
    H: FnOnce(),
{
    let (mut header, _, _, _) = read_header(template_header)?;
    let use_integrity = template_uses_integrity(&header);
    let files = header
        .get_mut("files")
        .and_then(Value::as_object_mut)
        .context("ASAR header lacks files")?;
    let mut next_offset: u64 = 0;
    let mut files_to_write: Vec<PackedFile> = Vec::new();
    let mut hash_buf = vec![0u8; HASH_BUF_SIZE];
    update_directory(
        src_dir,
        src_dir,
        files,
        &mut next_offset,
        &mut files_to_write,
        &mut hash_buf,
        use_integrity,
        "",
    )?;

    let json = serde_json::to_vec(&header)?;
    let (pickle_u32, payload_u32, json_len_u32, padded) =
        encode_header_sizes(json.len(), max_header_json_len)?;

    before_write();

    let parent = out_asar
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("create temporary archive in {}", parent.display()))?;
    {
        let mut writer = BufWriter::new(temp.as_file_mut());
        for n in [4u32, pickle_u32, payload_u32, json_len_u32] {
            writer.write_all(&n.to_le_bytes())?;
        }
        writer.write_all(&json)?;
        let pad_len = padded - json.len();
        if pad_len > 0 {
            writer.write_all(&[0u8; 3][..pad_len])?;
        }
        for packed in &files_to_write {
            let mut src = fs::File::open(&packed.path)
                .with_context(|| format!("read {}", packed.path.display()))?;
            let mut copied = 0u64;
            let mut hasher = packed.sha256.as_ref().map(|_| Sha256::new());
            loop {
                let n = src.read(&mut hash_buf)?;
                if n == 0 {
                    break;
                }
                copied = copied
                    .checked_add(n as u64)
                    .context("ASAR copied size overflow")?;
                ensure!(
                    copied <= packed.size,
                    "ASAR source file changed size while packing: {}",
                    packed.path.display()
                );
                if let Some(h) = hasher.as_mut() {
                    h.update(&hash_buf[..n]);
                }
                writer.write_all(&hash_buf[..n])?;
            }
            ensure!(
                copied == packed.size,
                "ASAR source file changed size while packing: {}",
                packed.path.display()
            );
            if let (Some(expected_sha), Some(h)) = (packed.sha256.as_deref(), hasher) {
                let actual_sha = hex_digest(&h.finalize());
                ensure!(
                    actual_sha == expected_sha,
                    "ASAR source file changed contents while packing: {}",
                    packed.path.display()
                );
            }
        }
        writer.flush()?;
    }
    temp.persist(out_asar)
        .map_err(|error| error.error)
        .with_context(|| format!("replace {}", out_asar.display()))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn update_directory(
    archive_root: &Path,
    src: &Path,
    entries: &mut Map<String, Value>,
    next_offset: &mut u64,
    files_to_write: &mut Vec<PackedFile>,
    hash_buf: &mut [u8],
    use_integrity: bool,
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
        if present.contains(name.as_str()) {
            true
        } else if contains_unpacked(value) {
            prune_to_unpacked(value);
            true
        } else {
            false
        }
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
            update_directory(
                archive_root,
                &path,
                &mut children,
                next_offset,
                files_to_write,
                hash_buf,
                use_integrity,
                &format!("{prefix}{name}/"),
            )?;
            let mut m = prev.as_object().cloned().unwrap_or_default();
            m.insert("files".into(), Value::Object(children));
            Value::Object(m)
        } else if ty.is_symlink() {
            let link_target = fs::read_link(&path)?;
            let encoded = encode_asar_symlink_target(archive_root, prefix, &link_target)?;
            let mut m = Map::new();
            m.insert("link".into(), Value::String(encoded));
            Value::Object(m)
        } else if prev.get("unpacked").and_then(Value::as_bool) == Some(true) {
            prev
        } else {
            let mut m = prev.as_object().cloned().unwrap_or_default();
            let offset = *next_offset;
            let existing_integrity = m.get("integrity").filter(|v| v.is_object()).cloned();
            let (size, expected_sha, updated_integrity) =
                if existing_integrity.is_some() || use_integrity {
                    let (size, whole_hash, blocks) = hash_file_and_blocks(&path, hash_buf)?;
                    let base = existing_integrity.unwrap_or_else(|| Value::Object(Map::new()));
                    let integrity = build_integrity(&base, whole_hash.clone(), blocks);
                    (size, Some(whole_hash), Some(integrity))
                } else {
                    let size = fs::metadata(&path)
                        .with_context(|| format!("stat {}", path.display()))?
                        .len();
                    (size, None, None)
                };
            *next_offset = offset
                .checked_add(size)
                .context("ASAR payload offset overflow")?;
            files_to_write.push(PackedFile {
                path,
                size,
                sha256: expected_sha,
            });
            m.insert("size".into(), Value::from(size));
            m.insert("offset".into(), Value::String(offset.to_string()));
            if let Some(integrity) = updated_integrity {
                m.insert("integrity".into(), integrity);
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

fn hash_file_and_blocks(path: &Path, buf: &mut [u8]) -> Result<(u64, String, Vec<String>)> {
    let mut file = fs::File::open(path).with_context(|| format!("read {}", path.display()))?;
    let mut whole = Sha256::new();
    let mut block_hasher = Sha256::new();
    let mut block_bytes = 0usize;
    let mut blocks = Vec::new();
    let mut total = 0u64;

    loop {
        let n = file.read(buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        whole.update(&buf[..n]);

        let mut slice = &buf[..n];
        while !slice.is_empty() {
            let take = slice.len().min(BLOCK - block_bytes);
            block_hasher.update(&slice[..take]);
            block_bytes += take;
            slice = &slice[take..];
            if block_bytes == BLOCK {
                let digest = std::mem::replace(&mut block_hasher, Sha256::new()).finalize();
                blocks.push(hex_digest(&digest));
                block_bytes = 0;
            }
        }
    }

    if block_bytes > 0 || blocks.is_empty() {
        blocks.push(hex_digest(&block_hasher.finalize()));
    }

    Ok((total, hex_digest(&whole.finalize()), blocks))
}

fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn build_integrity(previous: &Value, whole_hash: String, blocks: Vec<String>) -> Value {
    let mut m = previous.as_object().cloned().unwrap_or_default();
    m.insert("algorithm".into(), Value::String("SHA256".into()));
    m.insert("hash".into(), Value::String(whole_hash));
    m.insert("blockSize".into(), Value::from(BLOCK));
    m.insert(
        "blocks".into(),
        Value::Array(blocks.into_iter().map(Value::String).collect()),
    );
    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn streaming_integrity_matches_chunked_sha256() {
        let d = tempdir().unwrap();
        let mut buf = vec![0u8; 4096 + 13]; // deliberately non-power-of-two buffer to test boundary straddling

        // 0-byte file -> one block containing the SHA-256 digest of empty input
        let empty = d.path().join("empty.bin");
        fs::write(&empty, b"").unwrap();
        let (size, whole, blocks) = hash_file_and_blocks(&empty, &mut buf).unwrap();
        assert_eq!(size, 0);
        assert_eq!(whole, crate::util::sha256_bytes(b""));
        assert_eq!(blocks, vec![crate::util::sha256_bytes(b"")]);

        // Exact 4 MiB file -> 1 block
        let exact_data = vec![0x42u8; BLOCK];
        let exact = d.path().join("exact.bin");
        fs::write(&exact, &exact_data).unwrap();
        let (size, whole, blocks) = hash_file_and_blocks(&exact, &mut buf).unwrap();
        assert_eq!(size, BLOCK as u64);
        assert_eq!(whole, crate::util::sha256_bytes(&exact_data));
        assert_eq!(blocks, vec![crate::util::sha256_bytes(&exact_data)]);

        // 4 MiB + 17 bytes -> 2 blocks
        let mut multi_data = vec![0x11u8; BLOCK];
        multi_data.extend_from_slice(&[0x22u8; 17]);
        let multi = d.path().join("multi.bin");
        fs::write(&multi, &multi_data).unwrap();
        let (size, whole, blocks) = hash_file_and_blocks(&multi, &mut buf).unwrap();
        assert_eq!(size, (BLOCK + 17) as u64);
        assert_eq!(whole, crate::util::sha256_bytes(&multi_data));
        assert_eq!(
            blocks,
            vec![
                crate::util::sha256_bytes(&multi_data[..BLOCK]),
                crate::util::sha256_bytes(&multi_data[BLOCK..]),
            ]
        );

        // End-to-end pack with an integrity-bearing template header (multi-block + empty file).
        let src_dir = d.path().join("int_src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("multi.bin"), &multi_data).unwrap();
        fs::write(src_dir.join("empty.bin"), b"").unwrap();
        let tmpl = d.path().join("int_tmpl.asar");
        let tmpl_json = serde_json::to_vec(&serde_json::json!({
            "files": {
                "multi.bin": {
                    "size": 0,
                    "offset": "0",
                    "integrity": {
                        "algorithm": "SHA256",
                        "hash": "",
                        "blockSize": BLOCK,
                        "blocks": []
                    }
                }
            }
        }))
        .unwrap();
        let padded = (tmpl_json.len() + 3) & !3;
        let payload = 4 + padded;
        let mut raw = Vec::new();
        for n in [
            4u32,
            (4 + payload) as u32,
            payload as u32,
            tmpl_json.len() as u32,
        ] {
            raw.extend(n.to_le_bytes());
        }
        raw.extend(tmpl_json);
        raw.resize(16 + padded, 0);
        fs::write(&tmpl, raw).unwrap();

        let out_asar = d.path().join("int_out.asar");
        pack(&src_dir, &out_asar, &tmpl).unwrap();
        let (hdr, _, _, _) = read_header(&out_asar).unwrap();
        let int = &hdr["files"]["multi.bin"]["integrity"];
        assert_eq!(int["algorithm"], "SHA256");
        assert_eq!(int["hash"], whole);
        assert_eq!(int["blockSize"], BLOCK);
        assert_eq!(
            int["blocks"],
            serde_json::json!([
                crate::util::sha256_bytes(&multi_data[..BLOCK]),
                crate::util::sha256_bytes(&multi_data[BLOCK..]),
            ])
        );
        let empty_int = &hdr["files"]["empty.bin"]["integrity"];
        assert_eq!(empty_int["algorithm"], "SHA256");
        assert_eq!(empty_int["hash"], crate::util::sha256_bytes(b""));
        assert_eq!(empty_int["blockSize"], BLOCK);
        assert_eq!(
            empty_int["blocks"],
            serde_json::json!([crate::util::sha256_bytes(b"")])
        );
    }

    #[test]
    fn extract_rejects_truncated_archive() {
        let d = tempdir().unwrap();
        let src = d.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.js"), "hello world\n").unwrap();
        let seed = template(d.path());
        let asar_path = d.path().join("a.asar");
        pack(&src, &asar_path, &seed).unwrap();

        let mut bytes = fs::read(&asar_path).unwrap();
        bytes.truncate(bytes.len() - 4);
        let truncated = d.path().join("truncated.asar");
        fs::write(&truncated, bytes).unwrap();

        let err = extract(&truncated, &d.path().join("out")).unwrap_err();
        assert!(
            err.to_string().contains("ASAR file data is truncated"),
            "unexpected error: {err}"
        );
    }

    fn write_raw_asar(path: &Path, header: &Value, body: &[u8]) {
        let json = serde_json::to_vec(header).unwrap();
        let padded = (json.len() + 3) & !3;
        let payload = 4 + padded;
        let mut raw = Vec::new();
        for n in [
            4u32,
            (4 + payload) as u32,
            payload as u32,
            json.len() as u32,
        ] {
            raw.extend(n.to_le_bytes());
        }
        raw.extend(&json);
        raw.resize(16 + padded, 0);
        raw.extend_from_slice(body);
        fs::write(path, raw).unwrap();
    }

    #[test]
    fn header_overlap_and_oversized_json_are_rejected() {
        let d = tempdir().unwrap();

        // Craft header where 16 + padded > data_start (payload_size too small for json_len).
        let json = br#"{"files":{"a.js":{"size":4,"offset":"0"}}}"#;
        let json_len = json.len() as u32;
        let payload_size = 8u32; // smaller than 4 + padded(json_len)
        let pickle_size = payload_size + 4;
        let mut raw = Vec::new();
        for n in [4u32, pickle_size, payload_size, json_len] {
            raw.extend(n.to_le_bytes());
        }
        raw.extend_from_slice(json);
        raw.resize(16 + ((json.len() + 3) & !3) + 16, 0);
        let overlap_path = d.path().join("overlap.asar");
        fs::write(&overlap_path, raw).unwrap();
        let err = read_header(&overlap_path).unwrap_err();
        assert!(
            err.to_string().contains("overlaps data region"),
            "unexpected error: {err:#}"
        );

        // Craft header claiming json_len > 64 MiB.
        let oversized_len = (MAX_HEADER_JSON_LEN + 4) as u32;
        let oversized_payload = oversized_len + 4;
        let oversized_pickle = oversized_payload + 4;
        let mut oversized_raw = Vec::new();
        for n in [4u32, oversized_pickle, oversized_payload, oversized_len] {
            oversized_raw.extend(n.to_le_bytes());
        }
        let oversized_path = d.path().join("oversized.asar");
        fs::write(&oversized_path, oversized_raw).unwrap();
        let err = read_header(&oversized_path).unwrap_err();
        assert!(
            err.to_string().contains("exceeds"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn extract_rejects_unsafe_names_and_escaping_symlinks() {
        let d = tempdir().unwrap();

        for bad_name in ["", "a/b", r"a\b", "bad\0name", ".", ".."] {
            let mut files = Map::new();
            files.insert(
                bad_name.into(),
                serde_json::json!({"size": 1, "offset": "0"}),
            );
            let archive = d.path().join("bad-name.asar");
            write_raw_asar(&archive, &serde_json::json!({"files": files}), b"x");
            let out = d.path().join("out-bad-name");
            let _ = fs::remove_dir_all(&out);
            assert!(
                extract(&archive, &out).is_err(),
                "expected unsafe name {bad_name:?} to fail"
            );
        }

        // Reject absolute symlink target.
        let abs_asar = d.path().join("abs-link.asar");
        write_raw_asar(
            &abs_asar,
            &serde_json::json!({"files": {"evil": {"link": "/etc/passwd"}}}),
            b"",
        );
        assert!(extract(&abs_asar, &d.path().join("out-abs")).is_err());

        // Reject root-level relative escape.
        let root_escape = d.path().join("root-escape.asar");
        write_raw_asar(
            &root_escape,
            &serde_json::json!({"files": {"evil": {"link": "../outside"}}}),
            b"",
        );
        assert!(extract(&root_escape, &d.path().join("out-root-esc")).is_err());

        // Reject nested relative escape (targets are archive-root-relative, so even `../target.js`
        // escapes the archive root).
        for link in ["../target.js", "../../outside", "ok/../../outside"] {
            let nested_escape = d.path().join("nested-escape.asar");
            write_raw_asar(
                &nested_escape,
                &serde_json::json!({
                    "files": {
                        "sub": {
                            "files": {
                                "evil": {"link": link}
                            }
                        }
                    }
                }),
                b"",
            );
            let out = d.path().join("out-nested-esc");
            let _ = fs::remove_dir_all(&out);
            assert!(
                extract(&nested_escape, &out).is_err(),
                "expected escaping symlink {link:?} to fail"
            );
        }

        // Accept valid archive-root-relative symlinks, convert to parent-relative on extract
        // so opening the nested link reads the root file, and preserve archive-root-relative
        // targets when repacking.
        let valid_asar = d.path().join("valid-link.asar");
        write_raw_asar(
            &valid_asar,
            &serde_json::json!({
                "files": {
                    "target.js": {"size": 3, "offset": "0"},
                    "sub": {
                        "files": {
                            "sibling.js": {"size": 4, "offset": "3"},
                            "to-root": {"link": "target.js"},
                            "to-sibling": {"link": "sub/sibling.js"},
                            "deep": {
                                "files": {
                                    "nested-to-root": {"link": "target.js"}
                                }
                            }
                        }
                    }
                }
            }),
            b"ok\nsib\n",
        );
        let valid_out = d.path().join("out-valid");
        extract(&valid_asar, &valid_out).unwrap();
        assert_eq!(
            fs::read_link(valid_out.join("sub/to-root")).unwrap(),
            PathBuf::from("../target.js")
        );
        assert_eq!(
            fs::read(valid_out.join("sub/to-root")).unwrap(),
            b"ok\n",
            "extracted nested symlink must open the root file"
        );
        assert_eq!(
            fs::read_link(valid_out.join("sub/to-sibling")).unwrap(),
            PathBuf::from("sibling.js")
        );
        assert_eq!(
            fs::read(valid_out.join("sub/to-sibling")).unwrap(),
            b"sib\n"
        );
        assert_eq!(
            fs::read_link(valid_out.join("sub/deep/nested-to-root")).unwrap(),
            PathBuf::from("../../target.js")
        );
        assert_eq!(
            fs::read(valid_out.join("sub/deep/nested-to-root")).unwrap(),
            b"ok\n"
        );

        let repacked = d.path().join("repacked-link.asar");
        pack(&valid_out, &repacked, &valid_asar).unwrap();
        let (repacked_hdr, _, _, _) = read_header(&repacked).unwrap();
        assert_eq!(
            repacked_hdr["files"]["sub"]["files"]["to-root"]["link"],
            "target.js"
        );
        assert_eq!(
            repacked_hdr["files"]["sub"]["files"]["to-sibling"]["link"],
            "sub/sibling.js"
        );
        assert_eq!(
            repacked_hdr["files"]["sub"]["files"]["deep"]["files"]["nested-to-root"]["link"],
            "target.js"
        );

        // Packing must also reject an on-disk symlink that escapes the archive root.
        let bad_pack_dir = d.path().join("bad-pack");
        fs::create_dir_all(bad_pack_dir.join("sub")).unwrap();
        std::os::unix::fs::symlink("../../outside", bad_pack_dir.join("sub/escape")).unwrap();
        assert!(pack(&bad_pack_dir, &d.path().join("bad-pack.asar"), &valid_asar).is_err());
    }

    #[test]
    fn pack_rejects_oversized_header_json_before_opening_output() {
        let d = tempdir().unwrap();
        let src = d.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.js"), b"hello\n").unwrap();
        let seed = template(d.path());
        let out = d.path().join("should-not-exist.asar");

        let err = pack_with_header_limit(&src, &out, &seed, 16).unwrap_err();
        assert!(
            err.to_string().contains("ASAR JSON header exceeds"),
            "unexpected error: {err:#}"
        );
        assert!(
            !out.exists(),
            "oversized header pack must fail before creating output file"
        );

        // Also validate the production MAX_HEADER_JSON_LEN limit and u32 conversion check.
        let over_limit =
            encode_header_sizes((MAX_HEADER_JSON_LEN + 1) as usize, MAX_HEADER_JSON_LEN)
                .unwrap_err();
        assert!(over_limit.to_string().contains("ASAR JSON header exceeds"));
        #[cfg(target_pointer_width = "64")]
        {
            let over_u32 = encode_header_sizes(u32::MAX as usize, u64::MAX).unwrap_err();
            assert!(
                over_u32.to_string().contains("exceeds u32"),
                "unexpected error: {over_u32:#}"
            );
        }
    }

    #[test]
    fn pack_preserves_unpacked_directory_attributes_and_nested_unpacked_files() {
        let d = tempdir().unwrap();
        let tmpl = d.path().join("tmpl.asar");
        write_raw_asar(
            &tmpl,
            &serde_json::json!({
                "files": {
                    "keep.js": {"size": 5, "offset": "0"},
                    "unpacked_dir": {
                        "unpacked": true,
                        "customAttr": "keep-me",
                        "files": {
                            "helper.bin": {"size": 12, "unpacked": true}
                        }
                    },
                    "mixed": {
                        "files": {
                            "sibling.js": {"size": 4, "offset": "5"},
                            "deep": {
                                "files": {
                                    "native.node": {"size": 99, "unpacked": true}
                                }
                            }
                        }
                    },
                    "removed_parent": {
                        "files": {
                            "packed.js": {"size": 3, "offset": "9"},
                            "nested": {
                                "files": {
                                    "addon.node": {"size": 42, "unpacked": true}
                                }
                            }
                        }
                    }
                }
            }),
            b"keep\nsib\npkd",
        );

        let extracted = d.path().join("extracted");
        extract(&tmpl, &extracted).unwrap();
        // Delete packed sibling and its empty sibling dir under `mixed/`,
        // and delete the entire `removed_parent/` directory on disk.
        fs::remove_file(extracted.join("mixed/sibling.js")).unwrap();
        fs::remove_dir_all(extracted.join("mixed/deep")).unwrap();
        fs::remove_dir_all(extracted.join("removed_parent")).unwrap();

        let out_asar = d.path().join("repacked.asar");
        pack(&extracted, &out_asar, &tmpl).unwrap();
        let (hdr, _, _, _) = read_header(&out_asar).unwrap();

        // Directory `unpacked: true` and extra attributes preserved.
        assert_eq!(hdr["files"]["unpacked_dir"]["unpacked"], true);
        assert_eq!(hdr["files"]["unpacked_dir"]["customAttr"], "keep-me");
        assert_eq!(
            hdr["files"]["unpacked_dir"]["files"]["helper.bin"]["unpacked"],
            true
        );

        // Packed sibling removed while nested unpacked entry is preserved.
        assert!(hdr["files"]["mixed"]["files"].get("sibling.js").is_none());
        assert_eq!(
            hdr["files"]["mixed"]["files"]["deep"]["files"]["native.node"]["unpacked"],
            true
        );

        // Deleted parent with nested unpacked entry keeps only the unpacked branch
        // and prunes the deleted packed sibling.
        assert!(
            hdr["files"]["removed_parent"]["files"]
                .get("packed.js")
                .is_none()
        );
        assert_eq!(
            hdr["files"]["removed_parent"]["files"]["nested"]["files"]["addon.node"]["unpacked"],
            true
        );

        // Repacked archive still extracts cleanly with no dangling offsets.
        let verify_out = d.path().join("verify");
        extract(&out_asar, &verify_out).unwrap();
        assert_eq!(fs::read(verify_out.join("keep.js")).unwrap(), b"keep\n");
    }

    #[test]
    fn pack_generates_integrity_for_newly_added_file_when_template_uses_integrity() {
        let d = tempdir().unwrap();
        let tmpl = d.path().join("tmpl.asar");
        write_raw_asar(
            &tmpl,
            &serde_json::json!({
                "files": {
                    "sub": {
                        "files": {
                            "existing.js": {
                                "size": 4,
                                "offset": "0",
                                "integrity": {
                                    "algorithm": "SHA256",
                                    "hash": crate::util::sha256_bytes(b"old\n"),
                                    "blockSize": BLOCK,
                                    "blocks": [crate::util::sha256_bytes(b"old\n")]
                                }
                            }
                        }
                    }
                }
            }),
            b"old\n",
        );

        let extracted = d.path().join("extracted");
        extract(&tmpl, &extracted).unwrap();
        let new_bytes = b"brand new file\n";
        fs::write(extracted.join("added.js"), new_bytes).unwrap();

        let out_asar = d.path().join("out.asar");
        pack(&extracted, &out_asar, &tmpl).unwrap();
        let (hdr, _, _, _) = read_header(&out_asar).unwrap();
        let expected_hash = crate::util::sha256_bytes(new_bytes);
        let int = &hdr["files"]["added.js"]["integrity"];
        assert_eq!(int["algorithm"], "SHA256");
        assert_eq!(int["hash"], expected_hash);
        assert_eq!(int["blockSize"], BLOCK);
        assert_eq!(int["blocks"], serde_json::json!([expected_hash]));
    }

    #[test]
    fn pack_rejects_same_size_content_change_without_publishing_output() {
        let d = tempdir().unwrap();
        let tmpl = d.path().join("tmpl.asar");
        write_raw_asar(
            &tmpl,
            &serde_json::json!({
                "files": {
                    "a.js": {
                        "size": 5,
                        "offset": "0",
                        "integrity": {
                            "algorithm": "SHA256",
                            "hash": crate::util::sha256_bytes(b"aaaa\n"),
                            "blockSize": BLOCK,
                            "blocks": [crate::util::sha256_bytes(b"aaaa\n")]
                        }
                    }
                }
            }),
            b"aaaa\n",
        );

        let src = d.path().join("src");
        fs::create_dir_all(&src).unwrap();
        let payload = src.join("a.js");
        fs::write(&payload, b"aaaa\n").unwrap();

        // 1. Fresh output path must not be created if bytes change with identical length.
        let out_new = d.path().join("out-new.asar");
        let payload_clone = payload.clone();
        let err = pack_with_options(&src, &out_new, &tmpl, MAX_HEADER_JSON_LEN, move || {
            fs::write(&payload_clone, b"bbbb\n").unwrap();
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("changed contents while packing"),
            "unexpected error: {err:#}"
        );
        assert!(!out_new.exists(), "failed pack must not publish output");

        // 2. Existing output path must remain untouched on mismatch.
        fs::write(&payload, b"aaaa\n").unwrap();
        let out_existing = d.path().join("out-existing.asar");
        fs::write(&out_existing, b"prior-archive").unwrap();
        let payload_clone2 = payload.clone();
        let err = pack_with_options(&src, &out_existing, &tmpl, MAX_HEADER_JSON_LEN, move || {
            fs::write(&payload_clone2, b"cccc\n").unwrap();
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("changed contents while packing"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read(&out_existing).unwrap(), b"prior-archive");
    }

    #[test]
    fn pack_resolves_parent_dir_through_symlinks_and_rejects_escape_or_unresolved() {
        let d = tempdir().unwrap();
        let seed = template(d.path());

        // 1. `dir_link -> a/b`, `via_link -> dir_link/../other.js` must encode `a/other.js`,
        //    NOT lexically collapse `dir_link/..` to `other.js`.
        let src = d.path().join("src-resolve");
        fs::create_dir_all(src.join("a/b")).unwrap();
        fs::write(src.join("a/other.js"), b"inside-a\n").unwrap();
        fs::write(src.join("other.js"), b"at-root\n").unwrap();
        std::os::unix::fs::symlink("a/b", src.join("dir_link")).unwrap();
        std::os::unix::fs::symlink("dir_link/../other.js", src.join("via_link")).unwrap();

        let out = d.path().join("resolved.asar");
        pack(&src, &out, &seed).unwrap();
        let (hdr, _, _, _) = read_header(&out).unwrap();
        assert_eq!(hdr["files"]["via_link"]["link"], "a/other.js");

        let extracted = d.path().join("extracted-resolve");
        extract(&out, &extracted).unwrap();
        assert_eq!(fs::read(extracted.join("via_link")).unwrap(), b"inside-a\n");

        // 2. `deep/to_root -> ..` and `deep/escape -> to_root/../outside` escapes archive root
        //    in POSIX even though lexical collapsing would produce `deep/outside`.
        let esc = d.path().join("src-escape");
        fs::create_dir_all(esc.join("deep")).unwrap();
        std::os::unix::fs::symlink("..", esc.join("deep/to_root")).unwrap();
        std::os::unix::fs::symlink("to_root/../outside", esc.join("deep/escape")).unwrap();
        let err = pack(&esc, &d.path().join("escape.asar"), &seed).unwrap_err();
        assert!(
            err.to_string().contains("escapes archive root"),
            "unexpected error: {err:#}"
        );

        // 3. `..` across a dangling symlink must be rejected.
        let broken = d.path().join("src-broken");
        fs::create_dir_all(&broken).unwrap();
        std::os::unix::fs::symlink("missing_dir", broken.join("dangling")).unwrap();
        std::os::unix::fs::symlink("dangling/../other.js", broken.join("bad")).unwrap();
        assert!(pack(&broken, &d.path().join("broken.asar"), &seed).is_err());

        // 4. `..` across a non-directory file must be rejected.
        let non_dir = d.path().join("src-nondir");
        fs::create_dir_all(&non_dir).unwrap();
        fs::write(non_dir.join("file.js"), b"x").unwrap();
        std::os::unix::fs::symlink("file.js/../other.js", non_dir.join("bad")).unwrap();
        assert!(pack(&non_dir, &d.path().join("nondir.asar"), &seed).is_err());

        // 5. `..` across a symlink cycle must be rejected cleanly.
        let cycle = d.path().join("src-cycle");
        fs::create_dir_all(&cycle).unwrap();
        std::os::unix::fs::symlink("b", cycle.join("a")).unwrap();
        std::os::unix::fs::symlink("a", cycle.join("b")).unwrap();
        std::os::unix::fs::symlink("a/../other.js", cycle.join("bad")).unwrap();
        assert!(pack(&cycle, &d.path().join("cycle.asar"), &seed).is_err());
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
                    let digest = crate::util::sha256_bytes(&bytes);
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
