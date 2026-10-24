//! Patch capture, storage, application, and update persistence.

mod asar;
mod store;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{fs, io};

use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};

use crate::cli::PatchCommand;
use crate::{db, paths, util};

const MAX_FILE_SIZE: u64 = 200 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Meta {
    package: String,
    version: String,
    kind: db::PatchKind,
    created: i64,
    #[serde(default)]
    order: i64,
    crash_id: Option<i64>,
    files: Vec<FileMeta>,
    #[serde(default)]
    env: Vec<String>,
    #[serde(default)]
    flags: Vec<String>,
    #[serde(default)]
    desktop_id: Option<String>,
    #[serde(default)]
    override_path: Option<String>,
    #[serde(default)]
    desktop_source: Option<String>,
    #[serde(default)]
    desktop_template: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileMeta {
    path: String,
    original_sha256: String,
    patched_sha256: String,
    mode: u32,
    #[serde(default)]
    archive: Option<String>,
}

pub fn dispatch(cmd: PatchCommand) -> Result<()> {
    match cmd {
        PatchCommand::New {
            targets,
            name,
            agent,
            crash,
            manual,
            order,
        } => capture(
            &targets,
            name.as_deref(),
            agent.as_deref(),
            crash,
            manual,
            order,
        ),
        PatchCommand::Override {
            target,
            name,
            env,
            flags,
        } => create_override(&target, &name, env, flags),
        PatchCommand::List => list(),
        PatchCommand::Show { id } => show(&id),
        PatchCommand::Disable { id } => set_enabled(&id, false),
        PatchCommand::Enable { id } => set_enabled(&id, true),
        PatchCommand::Rollback { id } => rollback(&id),
        PatchCommand::Verify { id } => verify(id.as_deref()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ApplyFileResult {
    path: String,
    original_sha256: String,
    patched_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ApplyRecord {
    patch_id: String,
    version: String,
    action: db::PatchAction,
    files: Vec<ApplyFileResult>,
    detail: Option<String>,
}

mod apply;
mod capture;
#[path = "fs.rs"]
mod fs_util;
mod overrides;
mod privileged;
mod reapply;
mod rebase;

use apply::{apply_diff, list, rollback, set_enabled, show, verify};
use capture::capture;
#[cfg(test)]
use capture::{copy_tree, make_diff, tree_diff};
use fs_util::{
    atomic_write, can_write_file, fresh_work_dir, is_package_owned, save_meta, slug, validate_id,
    write_target,
};
use overrides::{create_override, remove_override, write_override};
pub(crate) use privileged::privileged_apply;

use privileged::{
    create_temp_file, path_has_symlink_component, prepare_system_dir, privileged_apply_bytes,
    read_approved_hashes,
};
pub(crate) use reapply::reapply;
pub(crate) use rebase::rebase;

#[cfg(test)]
mod test_support;
