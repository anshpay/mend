//! History database: `~/.local/share/mend/mend.db`.

use std::path::Path;

use std::fmt;

use anyhow::{Context, Result};
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, ValueRef};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};

/// Where a crash record came from. Stored as its lowercase name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    #[default]
    Coredump,
    Crashpad,
    Oom,
    Oomd,
    Gpu,
    Unit,
    Wrapper,
}

impl Source {
    pub const ALL: [Source; 7] = [
        Source::Coredump,
        Source::Crashpad,
        Source::Oom,
        Source::Oomd,
        Source::Gpu,
        Source::Unit,
        Source::Wrapper,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Source::Coredump => "coredump",
            Source::Crashpad => "crashpad",
            Source::Oom => "oom",
            Source::Oomd => "oomd",
            Source::Gpu => "gpu",
            Source::Unit => "unit",
            Source::Wrapper => "wrapper",
        }
    }

    pub fn parse(s: &str) -> Option<Source> {
        Source::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ToSql for Source {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::from(self.as_str()))
    }
}

impl FromSql for Source {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let s = value.as_str()?;
        Source::parse(s).ok_or_else(|| FromSqlError::Other(format!("unknown source {s:?}").into()))
    }
}

macro_rules! database_enum {
    ($name:ident { $($variant:ident => $value:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "kebab-case")]
        pub enum $name { $($variant),+ }
        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $value),+ }
            }
            pub fn parse(value: &str) -> Option<Self> {
                match value { $($value => Some(Self::$variant),)+ _ => None }
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
        }
        impl ToSql for $name {
            fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
                Ok(ToSqlOutput::from(self.as_str()))
            }
        }
        impl FromSql for $name {
            fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
                let value = value.as_str()?;
                Self::parse(value).ok_or_else(|| FromSqlError::Other(
                    format!("unknown {} {:?}", stringify!($name), value).into()
                ))
            }
        }
    };
}

database_enum!(PatchKind {
    Override => "override",
    File => "file",
    Source => "source",
});

database_enum!(PatchStatus {
    Active => "active",
    Disabled => "disabled",
    NeedsRebase => "needs-rebase",
});

database_enum!(PatchAction {
    Created => "created",
    Applied => "applied",
    AlreadyApplied => "already-applied",
    NeedsRebase => "needs-rebase",
    SkippedDisabled => "skipped-disabled",
    TargetMissing => "target-missing",
    UpdateRemoved => "update-removed",
    UpdateConflict => "update-conflict",
    Failed => "failed",
    Rebased => "rebased",
    RolledBack => "rolled-back",
    Disabled => "disabled",
    Enabled => "enabled",
});

/// Schema migrations, applied in order. `PRAGMA user_version` records how many
/// have run. Append new entries; never edit or reorder existing ones.
const MIGRATIONS: &[&str] = &[
    SCHEMA_V1,
    SCHEMA_DIAGNOSES,
    SCHEMA_CRASH_GROUPS,
    SCHEMA_PATCH_ORDER,
];

const SCHEMA_V1: &str = r#"
CREATE TABLE IF NOT EXISTS crashes (
    id          INTEGER PRIMARY KEY,
    time        INTEGER NOT NULL,           -- unix seconds
    source      TEXT NOT NULL,              -- coredump | crashpad | oom | unit | wrapper
    program     TEXT NOT NULL,
    exe         TEXT,
    pid         INTEGER,
    signal      TEXT,                       -- e.g. SIGSEGV
    exit_code   INTEGER,
    package     TEXT,
    version     TEXT,
    bundle_path TEXT,                       -- dump file / crashpad .dmp / stderr log
    details     TEXT                        -- source-specific JSON
);
CREATE INDEX IF NOT EXISTS crashes_time ON crashes(time);

CREATE TABLE IF NOT EXISTS diagnoses (
    id       INTEGER PRIMARY KEY,
    crash_id INTEGER NOT NULL REFERENCES crashes(id),
    time     INTEGER NOT NULL,
    agent    TEXT NOT NULL,
    summary  TEXT,
    outcome  TEXT                           -- launched | fixed | wontfix | ...
);

CREATE TABLE IF NOT EXISTS patches (
    id       TEXT PRIMARY KEY,              -- "<package>/<name>"
    package  TEXT NOT NULL,
    kind     TEXT NOT NULL,                 -- override | file | source
    status   TEXT NOT NULL,                 -- active | disabled | needs-rebase
    created  INTEGER NOT NULL,
    crash_id INTEGER REFERENCES crashes(id)
);

CREATE TABLE IF NOT EXISTS patch_events (
    id       INTEGER PRIMARY KEY,
    patch_id TEXT NOT NULL REFERENCES patches(id),
    version  TEXT,
    action   TEXT NOT NULL,                 -- applied | failed | rebased | rolled-back | disabled | enabled | created
    time     INTEGER NOT NULL,
    detail   TEXT
);
"#;

const SCHEMA_DIAGNOSES: &str = r#"
ALTER TABLE diagnoses ADD COLUMN status TEXT;
ALTER TABLE diagnoses ADD COLUMN confidence REAL;
ALTER TABLE diagnoses ADD COLUMN classification TEXT;
ALTER TABLE diagnoses ADD COLUMN fix_level TEXT;
ALTER TABLE diagnoses ADD COLUMN json TEXT;
"#;

const SCHEMA_CRASH_GROUPS: &str = r#"
CREATE TABLE crash_groups (
    id INTEGER PRIMARY KEY,
    signature TEXT NOT NULL UNIQUE,
    summary TEXT NOT NULL,
    quality TEXT NOT NULL,
    source TEXT NOT NULL,
    program TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    count INTEGER NOT NULL,
    last_notified INTEGER,
    last_notified_version TEXT,
    last_burst_notified INTEGER,
    status TEXT NOT NULL DEFAULT 'open'
);
ALTER TABLE crashes ADD COLUMN group_id INTEGER REFERENCES crash_groups(id);
CREATE TABLE daemon_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"#;

#[derive(Debug, Clone)]
pub struct CrashGroup {
    pub id: i64,
    pub last_notified: Option<i64>,
    pub version: Option<String>,
    pub last_notified_version: Option<String>,
    pub last_burst_notified: Option<i64>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrashGroupRow {
    pub id: i64,
    pub signature: String,
    pub summary: String,
    pub quality: String,
    pub source: Source,
    pub program: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub count: i64,
    pub last_notified: Option<i64>,
    pub last_notified_version: Option<String>,
    pub status: String,
}

const CRASH_GROUP_COLS: &str = "id, signature, summary, quality, source, program, first_seen, last_seen, count, last_notified, last_notified_version, status";

fn row_to_crash_group(r: &rusqlite::Row) -> rusqlite::Result<CrashGroupRow> {
    Ok(CrashGroupRow {
        id: r.get(0)?,
        signature: r.get(1)?,
        summary: r.get(2)?,
        quality: r.get(3)?,
        source: r.get(4)?,
        program: r.get(5)?,
        first_seen: r.get(6)?,
        last_seen: r.get(7)?,
        count: r.get(8)?,
        last_notified: r.get(9)?,
        last_notified_version: r.get(10)?,
        status: r.get(11)?,
    })
}

fn group_program(crash: &Crash) -> String {
    if matches!(crash.source, Source::Unit | Source::Oomd) {
        crate::signature::normalize_target(crash.source, &crash.program)
    } else {
        crash.program.clone()
    }
}

#[derive(Default)]
struct InheritedGroupState {
    status: Option<String>,
    last_notified: Option<i64>,
    last_notified_version: Option<String>,
    last_burst_notified: Option<i64>,
}

/// Carries forward `muted`/`resolved` status and notification timestamps from
/// pre-upgrade raw-target groups when a normalized group is inserted for the
/// first time, so upgrading never re-opens muted desktop unit or AppImage groups.
fn inherited_legacy_group_state(
    tx: &rusqlite::Transaction<'_>,
    crash: &Crash,
    signature: &crate::signature::Signature,
    group_program: &str,
) -> Result<InheritedGroupState> {
    let normalized_unit = matches!(crash.source, Source::Unit | Source::Oomd);
    let appimage_norm = if crash.source == Source::Coredump {
        crash.exe.as_deref().and_then(|e| {
            let norm = crate::signature::normalize_target(crash.source, e);
            (norm != e).then_some(norm)
        })
    } else {
        None
    };
    if !normalized_unit && appimage_norm.is_none() {
        return Ok(InheritedGroupState::default());
    }
    let exists: i64 = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM crash_groups WHERE signature = ?1)",
        [&signature.key],
        |r| r.get(0),
    )?;
    if exists != 0 {
        return Ok(InheritedGroupState::default());
    }
    let mut stmt = tx.prepare(
        "SELECT id, status, last_notified, last_notified_version, last_burst_notified, program, summary
         FROM crash_groups
         WHERE source = ?1 AND status != 'open'
         ORDER BY CASE status WHEN 'muted' THEN 0 ELSE 1 END, last_seen DESC, id DESC",
    )?;
    let mut rows = stmt.query(params![crash.source])?;
    while let Some(row) = rows.next()? {
        let legacy_id: i64 = row.get(0)?;
        let status: String = row.get(1)?;
        let program: String = row.get(5)?;
        let summary: String = row.get(6)?;
        let matches_legacy = if normalized_unit {
            crate::signature::normalize_target(crash.source, &program) == group_program
        } else if let Some(target_norm) = appimage_norm.as_deref()
            && program == crash.program
            && summary == signature.summary
        {
            // Compare normalized executable paths from the legacy group's crashes
            // so two different AppImages sharing a basename never inherit each other's mute.
            let mut exe_stmt = tx.prepare(
                "SELECT DISTINCT exe FROM crashes WHERE group_id = ?1 AND exe IS NOT NULL",
            )?;
            let mut exe_rows = exe_stmt.query([legacy_id])?;
            let mut matched = false;
            while let Some(exe_row) = exe_rows.next()? {
                let legacy_exe: String = exe_row.get(0)?;
                if crate::signature::normalize_target(crash.source, &legacy_exe) == target_norm {
                    matched = true;
                    break;
                }
            }
            matched
        } else {
            false
        };
        if matches_legacy {
            return Ok(InheritedGroupState {
                status: Some(status),
                last_notified: row.get(2)?,
                last_notified_version: row.get(3)?,
                last_burst_notified: row.get(4)?,
            });
        }
    }
    Ok(InheritedGroupState::default())
}

pub fn record_crash(
    conn: &mut Connection,
    crash: &Crash,
    signature: &crate::signature::Signature,
) -> Result<(i64, CrashGroup)> {
    let group_program = group_program(crash);
    // Use IMMEDIATE so a read-then-write (legacy status carry-forward) acquires
    // the write lock up front and honors busy_timeout instead of failing with
    // SQLITE_BUSY_SNAPSHOT under concurrent writers.
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let inherited = inherited_legacy_group_state(&tx, crash, signature, &group_program)?;
    let initial_status = inherited.status.as_deref().unwrap_or("open");
    tx.execute(
        "INSERT INTO crash_groups (
             signature, summary, quality, source, program, first_seen, last_seen, count,
             last_notified, last_notified_version, last_burst_notified, status
         )
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, 1, ?7, ?8, ?9, ?10)
         ON CONFLICT(signature) DO UPDATE SET
             first_seen = MIN(first_seen, excluded.first_seen),
             last_seen = MAX(last_seen, excluded.last_seen),
             count = count + 1",
        params![
            signature.key,
            signature.summary,
            format!("{:?}", signature.quality),
            crash.source,
            group_program,
            crash.time,
            inherited.last_notified,
            inherited.last_notified_version,
            inherited.last_burst_notified,
            initial_status,
        ],
    )?;
    let mut group = tx.query_row(
        "SELECT id, last_notified, last_notified_version, last_burst_notified, status
         FROM crash_groups WHERE signature = ?1",
        [&signature.key],
        |r| {
            Ok(CrashGroup {
                id: r.get(0)?,
                last_notified: r.get(1)?,
                version: None,
                last_notified_version: r.get(2)?,
                last_burst_notified: r.get(3)?,
                status: r.get(4)?,
            })
        },
    )?;
    group.version = crash.version.clone();
    tx.execute(
        "INSERT INTO crashes (time, source, program, exe, pid, signal, exit_code, package, version, bundle_path, details, group_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            crash.time,
            crash.source,
            crash.program,
            crash.exe,
            crash.pid,
            crash.signal,
            crash.exit_code,
            crash.package,
            crash.version,
            crash.bundle_path,
            crash.details,
            group.id
        ],
    )?;
    let id = tx.last_insert_rowid();
    tx.commit()?;
    Ok((id, group))
}

pub fn get_state(conn: &Connection, key: &str) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT value FROM daemon_state WHERE key = ?1",
            [key],
            |r| r.get(0),
        )
        .optional()?)
}

pub fn set_state(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO daemon_state (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

pub fn remove_state(conn: &Connection, key: &str) -> Result<()> {
    conn.execute("DELETE FROM daemon_state WHERE key = ?1", [key])?;
    Ok(())
}

pub fn mark_group_notified(
    conn: &Connection,
    id: i64,
    time: i64,
    version: Option<&str>,
    burst: bool,
) -> Result<()> {
    conn.execute(
        "UPDATE crash_groups
         SET last_notified = ?2, last_notified_version = ?3,
             last_burst_notified = CASE WHEN ?4 THEN ?2 ELSE last_burst_notified END
         WHERE id = ?1",
        params![id, time, version, burst],
    )?;
    Ok(())
}

/// Moves a crash into the group for a finer signature, once its stack is known.
/// The old group is kept, even when empty, so its notification state still
/// dedupes new crashes, which the daemon can only key coarsely.
pub fn regroup_crash(
    conn: &mut Connection,
    crash: &Crash,
    signature: &crate::signature::Signature,
) -> Result<i64> {
    let group_program = group_program(crash);
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO crash_groups (signature, summary, quality, source, program, first_seen, last_seen, count)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, 0)
         ON CONFLICT(signature) DO NOTHING",
        params![
            signature.key,
            signature.summary,
            format!("{:?}", signature.quality),
            crash.source,
            group_program,
            crash.time
        ],
    )?;
    let group: i64 = tx.query_row(
        "SELECT id FROM crash_groups WHERE signature = ?1",
        [&signature.key],
        |r| r.get(0),
    )?;
    let old: Option<i64> = tx.query_row(
        "SELECT group_id FROM crashes WHERE id = ?1",
        [crash.id],
        |r| r.get(0),
    )?;
    if old != Some(group) {
        tx.execute(
            "UPDATE crashes SET group_id = ?2 WHERE id = ?1",
            params![crash.id, group],
        )?;
        for id in old.into_iter().chain([group]) {
            tx.execute(
                "UPDATE crash_groups SET
                    count = (SELECT COUNT(*) FROM crashes WHERE group_id = ?1),
                    first_seen = COALESCE((SELECT MIN(time) FROM crashes WHERE group_id = ?1), first_seen),
                    last_seen = COALESCE((SELECT MAX(time) FROM crashes WHERE group_id = ?1), last_seen)
                 WHERE id = ?1",
                [id],
            )?;
        }
    }
    tx.commit()?;
    Ok(group)
}

/// Crashes recorded in a group at or after `since` (unix seconds).
pub fn group_crashes_since(conn: &Connection, group_id: i64, since: i64) -> Result<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM crashes WHERE group_id = ?1 AND time >= ?2",
        params![group_id, since],
        |r| r.get(0),
    )?)
}

pub fn list_groups(
    conn: &Connection,
    limit: u32,
    status_filter: Option<&str>,
    program_filter: Option<&str>,
    source_filter: Option<Source>,
) -> Result<Vec<CrashGroupRow>> {
    let normalized_unit_filter =
        program_filter.map(|p| crate::signature::normalize_target(Source::Unit, p));
    let mut stmt = conn.prepare(&format!(
        "SELECT {CRASH_GROUP_COLS} FROM crash_groups
         WHERE CASE WHEN ?1 IS NULL THEN count > 0 ELSE status = ?1 END
           AND (?2 IS NULL OR program = ?2 OR (source IN ('unit', 'oomd') AND program = ?5))
           AND (?3 IS NULL OR source = ?3)
         ORDER BY last_seen DESC, id DESC
         LIMIT ?4"
    ))?;
    let rows = stmt.query_map(
        params![
            status_filter,
            program_filter,
            source_filter,
            limit,
            normalized_unit_filter
        ],
        row_to_crash_group,
    )?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Checks whether a companion `oomd` or `coredump` event for `unit` was already
/// recorded within `[occurred - window, occurred + 5]` seconds, so duplicate
/// `Source::Unit` failures (`oom-kill` / `core-dump`) are only suppressed when
/// the primary event was actually captured.
pub fn has_recent_companion_for_unit(
    conn: &Connection,
    unit: &str,
    companion_source: Source,
    occurred: i64,
    window_secs: i64,
) -> Result<bool> {
    let since = occurred.saturating_sub(window_secs);
    let until = occurred.saturating_add(5);
    match companion_source {
        Source::Oomd => {
            // Require the exact raw unit name so an oomd kill of one app
            // instance cannot suppress a separate instance's `oom-kill`.
            let found: i64 = conn.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM crashes
                    WHERE source = 'oomd' AND program = ?1 AND time BETWEEN ?2 AND ?3
                )",
                params![unit, since, until],
                |r| r.get(0),
            )?;
            Ok(found != 0)
        }
        Source::Coredump => {
            let mut stmt = conn.prepare(
                "SELECT details FROM crashes
                 WHERE source = 'coredump' AND time BETWEEN ?1 AND ?2 AND details IS NOT NULL",
            )?;
            let mut rows = stmt.query(params![since, until])?;
            while let Some(row) = rows.next()? {
                let raw: String = row.get(0)?;
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                    && val
                        .get("COREDUMP_USER_UNIT")
                        .and_then(|v| v.as_str())
                        .is_some_and(|u| u == unit)
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

pub fn get_group(conn: &Connection, id: i64) -> Result<Option<CrashGroupRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {CRASH_GROUP_COLS} FROM crash_groups WHERE id = ?1"),
            [id],
            row_to_crash_group,
        )
        .optional()?)
}

pub fn set_group_status(conn: &Connection, id: i64, status: &str) -> Result<bool> {
    anyhow::ensure!(
        matches!(status, "open" | "muted" | "resolved"),
        "invalid group status {status:?} (expected open, muted, or resolved)"
    );
    let updated = conn.execute(
        "UPDATE crash_groups SET status = ?2 WHERE id = ?1",
        params![id, status],
    )?;
    Ok(updated > 0)
}

pub fn reopen_resolved_group(conn: &Connection, id: i64) -> Result<bool> {
    let updated = conn.execute(
        "UPDATE crash_groups SET status = 'open' WHERE id = ?1 AND status = 'resolved'",
        [id],
    )?;
    Ok(updated > 0)
}

pub fn has_refined_groups(conn: &Connection, source: Source, program: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM crash_groups
            WHERE source = ?1 AND program = ?2 AND quality != 'Coarse'
        )",
        params![source, program],
        |r| r.get::<_, i64>(0),
    )? != 0)
}

pub fn get_crash_group_state(
    conn: &Connection,
    id: i64,
    version: Option<String>,
) -> Result<CrashGroup> {
    Ok(conn.query_row(
        "SELECT id, last_notified, last_notified_version, last_burst_notified, status
         FROM crash_groups WHERE id = ?1",
        [id],
        |r| {
            Ok(CrashGroup {
                id: r.get(0)?,
                last_notified: r.get(1)?,
                version: version.clone(),
                last_notified_version: r.get(2)?,
                last_burst_notified: r.get(3)?,
                status: r.get(4)?,
            })
        },
    )?)
}

pub fn print_groups(
    limit: u32,
    status_filter: Option<&str>,
    program_filter: Option<&str>,
    source_filter: Option<Source>,
    json: bool,
) -> Result<()> {
    let conn = open()?;
    let groups = list_groups(&conn, limit, status_filter, program_filter, source_filter)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&groups)?);
        return Ok(());
    }
    if groups.is_empty() {
        println!("No crash groups recorded.");
        return Ok(());
    }
    println!(
        "{:>5}  {:<20}  {:>6}  {:<8}  {:<9}  {:<24}  SUMMARY",
        "ID", "LAST SEEN", "COUNT", "STATUS", "SOURCE", "PROGRAM"
    );
    for g in groups {
        println!(
            "{:>5}  {:<20}  {:>6}  {:<8}  {:<9}  {:<24}  {}",
            g.id,
            crate::util::format_unix(g.last_seen),
            format!("×{}", g.count),
            g.status,
            g.source,
            truncate(&g.program, 24),
            g.summary
        );
    }
    Ok(())
}

const SCHEMA_PATCH_ORDER: &str = r#"
ALTER TABLE patches ADD COLUMN patch_order INTEGER NOT NULL DEFAULT 0;
UPDATE patches SET patch_order = created WHERE patch_order = 0;
"#;

pub fn open() -> Result<Connection> {
    open_at(&crate::paths::db_path())
}

#[allow(dead_code)]
pub fn open_readonly() -> Result<Option<Connection>> {
    open_readonly_at(&crate::paths::db_path())
}

const MAX_IN_MEMORY_READONLY_DB_BYTES: u64 = 128 * 1024 * 1024;
const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

pub fn open_readonly_at(path: &Path) -> Result<Option<Connection>> {
    open_readonly_at_with_limit(path, MAX_IN_MEMORY_READONLY_DB_BYTES)
}

fn open_readonly_at_with_limit(
    path: &Path,
    max_in_memory_bytes: u64,
) -> Result<Option<Connection>> {
    let resolved = match std::fs::canonicalize(path) {
        Ok(resolved) => resolved,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("resolve {}", path.display())),
    };
    let path = resolved.as_path();
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("stat {}", path.display())),
    };
    anyhow::ensure!(
        meta.is_file(),
        "open {} read-only: not a regular file",
        path.display()
    );

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let timeout = std::time::Duration::from_secs(5);

    let header = read_db_header(path)?;
    if !is_wal_header(&header) {
        let conn = open_readonly_probe(path, flags, timeout)
            .with_context(|| format!("open {} read-only", path.display()))?;
        return Ok(Some(conn));
    }

    for attempt in 0..3 {
        let sidecars = inspect_sidecars(path)?;
        if sidecars.journal {
            anyhow::bail!(
                "open {} read-only: unexpected rollback journal alongside WAL database",
                path.display()
            );
        }
        if sidecars.wal && sidecars.shm {
            let uri = sqlite_readonly_uri(path, "mode=ro&readonly_shm=1")?;
            match open_readonly_probe(Path::new(&uri), flags | OpenFlags::SQLITE_OPEN_URI, timeout)
            {
                Ok(conn) => return Ok(Some(conn)),
                Err(err) => {
                    // A live writer may have closed cleanly and removed -wal/-shm
                    // between our check and open; retry once if sidecars are now gone.
                    let after = inspect_sidecars(path)?;
                    if attempt < 2 && !after.wal && !after.shm && !after.journal {
                        continue;
                    }
                    return Err(err).with_context(|| format!("open {} read-only", path.display()));
                }
            }
        }
        if sidecars.wal || sidecars.shm {
            anyhow::bail!(
                "open {} read-only: incomplete WAL sidecars prevent read-only open without creating sidecar files",
                path.display()
            );
        }

        // Cleanly-closed WAL database with no sidecars on disk: read into a
        // verified read-only in-memory SQLite connection so we never create
        // -wal/-shm sidecars and never open a live database as immutable.
        match open_clean_wal_in_memory(path, max_in_memory_bytes)? {
            CleanWalSnapshot::Opened(conn) => return Ok(Some(conn)),
            CleanWalSnapshot::Retry if attempt < 2 => continue,
            CleanWalSnapshot::Retry => {
                anyhow::bail!(
                    "open {} read-only: database changed concurrently during read-only snapshot",
                    path.display()
                );
            }
            CleanWalSnapshot::NotWal => {
                let conn = open_readonly_probe(path, flags, timeout)
                    .with_context(|| format!("open {} read-only", path.display()))?;
                return Ok(Some(conn));
            }
            CleanWalSnapshot::TooLarge => {
                anyhow::bail!(
                    "open {} read-only: WAL database exceeds {max_in_memory_bytes}-byte snapshot limit and cannot be opened without creating WAL sidecars",
                    path.display()
                );
            }
        }
    }

    anyhow::bail!(
        "open {} read-only: failed after retries due to concurrent database changes",
        path.display()
    )
}

#[derive(Debug, Clone, Copy)]
struct SidecarState {
    wal: bool,
    shm: bool,
    journal: bool,
}

fn sidecar_path(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    std::path::PathBuf::from(os)
}

fn sidecar_exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("stat {}", path.display())),
    }
}

fn inspect_sidecars(path: &Path) -> Result<SidecarState> {
    Ok(SidecarState {
        wal: sidecar_exists(&sidecar_path(path, "-wal"))?,
        shm: sidecar_exists(&sidecar_path(path, "-shm"))?,
        journal: sidecar_exists(&sidecar_path(path, "-journal"))?,
    })
}

fn read_db_header(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;

    let mut file =
        std::fs::File::open(path).with_context(|| format!("open {} read-only", path.display()))?;
    let mut buf = vec![0u8; 100];
    let mut read = 0usize;
    while read < buf.len() {
        match file.read(&mut buf[read..]) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err).with_context(|| format!("read {}", path.display())),
        }
    }
    buf.truncate(read);
    Ok(buf)
}

fn is_wal_header(header: &[u8]) -> bool {
    header.len() >= 20
        && &header[..16] == SQLITE_HEADER_MAGIC
        && (header[18] == 2 || header[19] == 2)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

impl FileStamp {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}

enum CleanWalSnapshot {
    Opened(Connection),
    Retry,
    NotWal,
    TooLarge,
}

fn open_clean_wal_in_memory(path: &Path, max_bytes: u64) -> Result<CleanWalSnapshot> {
    use std::io::Read;
    use std::os::unix::fs::FileExt;

    let mut file =
        std::fs::File::open(path).with_context(|| format!("open {} read-only", path.display()))?;
    let before_sidecars = inspect_sidecars(path)?;
    if before_sidecars.wal || before_sidecars.shm || before_sidecars.journal {
        return Ok(CleanWalSnapshot::Retry);
    }
    let before = FileStamp::from_metadata(
        &file
            .metadata()
            .with_context(|| format!("stat {}", path.display()))?,
    );
    if before.len < 100 {
        return Ok(CleanWalSnapshot::NotWal);
    }
    if before.len > max_bytes {
        return Ok(CleanWalSnapshot::TooLarge);
    }

    let expected_len = usize::try_from(before.len)
        .with_context(|| format!("database {} too large for memory", path.display()))?;
    let mut buf = Vec::with_capacity(expected_len);
    let read_len = (&mut file)
        .take(before.len.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("read {}", path.display()))?;
    if read_len != expected_len {
        return Ok(CleanWalSnapshot::Retry);
    }
    if !is_wal_header(&buf) {
        return Ok(CleanWalSnapshot::NotWal);
    }

    let after_sidecars = inspect_sidecars(path)?;
    if after_sidecars.wal || after_sidecars.shm || after_sidecars.journal {
        return Ok(CleanWalSnapshot::Retry);
    }
    let after_fd = FileStamp::from_metadata(
        &file
            .metadata()
            .with_context(|| format!("stat {}", path.display()))?,
    );
    let after_path = FileStamp::from_metadata(
        &std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?,
    );
    if after_fd != before || after_path != before {
        return Ok(CleanWalSnapshot::Retry);
    }
    let mut header_after = [0u8; 100];
    if file.read_exact_at(&mut header_after, 0).is_err() || header_after != buf[..100] {
        return Ok(CleanWalSnapshot::Retry);
    }

    // Patch only our private in-memory copy from WAL (2, 2) to rollback (1, 1)
    // because no WAL sidecar exists and SQLite's memdb VFS does not use WAL.
    buf[18] = 1;
    buf[19] = 1;

    let conn = deserialize_readonly_in_memory(&buf)
        .with_context(|| format!("open {} read-only", path.display()))?;
    Ok(CleanWalSnapshot::Opened(conn))
}

fn deserialize_readonly_in_memory(bytes: &[u8]) -> Result<Connection> {
    let conn = Connection::open_in_memory()?;
    let size_u64 = u64::try_from(bytes.len()).context("database buffer size overflow")?;
    let size_i64 = i64::try_from(bytes.len()).context("database buffer size overflow")?;
    anyhow::ensure!(size_i64 > 0, "cannot deserialize empty database");

    // SAFETY: sqlite3_malloc64 returns a heap buffer owned by SQLite's allocator;
    // we verify non-null, copy `bytes.len()` bytes into it, and immediately hand
    // ownership to `sqlite3_deserialize` with `SQLITE_DESERIALIZE_FREEONCLOSE`,
    // which frees the buffer on error or when `conn` closes.
    let rc = unsafe {
        let ptr = rusqlite::ffi::sqlite3_malloc64(size_u64).cast::<u8>();
        if ptr.is_null() {
            anyhow::bail!("out of memory allocating SQLite snapshot buffer");
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        rusqlite::ffi::sqlite3_deserialize(
            conn.handle(),
            c"main".as_ptr(),
            ptr,
            size_i64,
            size_i64,
            rusqlite::ffi::SQLITE_DESERIALIZE_FREEONCLOSE
                | rusqlite::ffi::SQLITE_DESERIALIZE_READONLY,
        )
    };
    anyhow::ensure!(
        rc == rusqlite::ffi::SQLITE_OK,
        "sqlite3_deserialize failed with code {rc}"
    );
    let _: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    Ok(conn)
}

fn open_readonly_probe(
    target: &Path,
    flags: OpenFlags,
    timeout: std::time::Duration,
) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(target, flags)?;
    conn.busy_timeout(timeout)?;
    let _: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    Ok(conn)
}

fn sqlite_readonly_uri(path: &Path, query: &str) -> Result<String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    let raw = abs
        .to_str()
        .with_context(|| format!("non-UTF-8 database path {}", path.display()))?;
    let mut uri = String::with_capacity(raw.len() + query.len() + 16);
    uri.push_str("file:");
    let body = if raw.starts_with('/') {
        uri.push('/');
        raw.trim_start_matches('/')
    } else {
        raw
    };
    for ch in body.chars() {
        match ch {
            '%' => uri.push_str("%25"),
            '?' => uri.push_str("%3F"),
            '#' => uri.push_str("%23"),
            _ => uri.push(ch),
        }
    }
    uri.push('?');
    uri.push_str(query);
    Ok(uri)
}

pub fn open_at(path: &Path) -> Result<Connection> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    let mut conn = Connection::open(path).with_context(|| format!("open {}", path.display()))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    enable_wal(&conn)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    migrate(&mut conn)?;
    Ok(conn)
}

fn enable_wal(conn: &Connection) -> Result<()> {
    use std::time::{Duration, Instant};

    let timeout = Duration::from_secs(5);
    let deadline = Instant::now() + timeout;
    // Changing journal mode can return BUSY without invoking SQLite's busy
    // handler when another opener holds a lock. Retry the whole statement;
    // migration transactions below already use SQLite's normal busy timeout.
    let result = loop {
        conn.busy_timeout(deadline.saturating_duration_since(Instant::now()))?;
        match conn.pragma_update(None, "journal_mode", "WAL") {
            Err(error)
                if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy)
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(
                    Duration::from_millis(10)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
            }
            result => break result,
        }
    };
    conn.busy_timeout(timeout)?;
    result.context("enable WAL journal mode")
}

fn migrate(conn: &mut Connection) -> Result<()> {
    for (version, sql) in (1..).zip(MIGRATIONS) {
        // Immediate, then re-read: another process may have migrated while we waited.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if current >= version {
            continue;
        }
        tx.execute_batch(sql)
            .with_context(|| format!("apply schema migration {version}"))?;
        tx.pragma_update(None, "user_version", version)?;
        tx.commit()?;
    }
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Crash {
    pub id: i64,
    pub time: i64,
    pub source: Source,
    pub program: String,
    pub exe: Option<String>,
    pub pid: Option<i64>,
    pub signal: Option<String>,
    pub exit_code: Option<i64>,
    pub package: Option<String>,
    pub version: Option<String>,
    pub bundle_path: Option<String>,
    pub details: Option<String>,
}

/// Ungrouped insert for tests; production paths use [`record_crash`].
#[cfg(test)]
pub fn insert_crash(conn: &Connection, c: &Crash) -> Result<i64> {
    conn.execute(
        "INSERT INTO crashes (time, source, program, exe, pid, signal, exit_code, package, version, bundle_path, details)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            c.time, c.source, c.program, c.exe, c.pid, c.signal, c.exit_code, c.package, c.version,
            c.bundle_path, c.details
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

fn row_to_crash(r: &rusqlite::Row) -> rusqlite::Result<Crash> {
    Ok(Crash {
        id: r.get(0)?,
        time: r.get(1)?,
        source: r.get(2)?,
        program: r.get(3)?,
        exe: r.get(4)?,
        pid: r.get(5)?,
        signal: r.get(6)?,
        exit_code: r.get(7)?,
        package: r.get(8)?,
        version: r.get(9)?,
        bundle_path: r.get(10)?,
        details: r.get(11)?,
    })
}

const CRASH_COLS: &str = "id, time, source, program, exe, pid, signal, exit_code, package, version, bundle_path, details";

pub fn get_crash(conn: &Connection, id: i64) -> Result<Option<Crash>> {
    Ok(conn
        .query_row(
            &format!("SELECT {CRASH_COLS} FROM crashes WHERE id = ?1"),
            [id],
            row_to_crash,
        )
        .optional()?)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CrashFilter<'a> {
    pub limit: u32,
    pub program: Option<&'a str>,
    pub source: Option<Source>,
}

pub fn query_crashes(conn: &Connection, filter: &CrashFilter<'_>) -> Result<Vec<Crash>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {CRASH_COLS} FROM crashes
         WHERE (?1 IS NULL OR program = ?1)
           AND (?2 IS NULL OR source = ?2)
         ORDER BY time DESC, id DESC
         LIMIT ?3"
    ))?;
    let rows = stmt.query_map(
        params![filter.program, filter.source, filter.limit],
        row_to_crash,
    )?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

#[allow(dead_code)]
pub fn recent_crashes(conn: &Connection, limit: u32) -> Result<Vec<Crash>> {
    query_crashes(
        conn,
        &CrashFilter {
            limit,
            program: None,
            source: None,
        },
    )
}

pub fn insert_diagnosis(
    conn: &Connection,
    crash_id: i64,
    agent: &str,
    outcome: &str,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO diagnoses (crash_id, time, agent, outcome) VALUES (?1, ?2, ?3, ?4)",
        params![crash_id, crate::util::now_unix(), agent, outcome],
    )?;
    Ok(conn.last_insert_rowid())
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosisRow {
    pub agent: String,
    pub summary: Option<String>,
    pub outcome: Option<String>,
    pub status: Option<String>,
    pub confidence: Option<f64>,
    pub classification: Option<String>,
    pub fix_level: Option<String>,
    pub json: Option<String>,
}

pub struct DiagnosisResult<'a> {
    pub crash_id: i64,
    pub agent: &'a str,
    pub summary: &'a str,
    pub status: &'a str,
    pub confidence: f64,
    pub classification: &'a str,
    pub fix_level: &'a str,
    pub json: &'a str,
}

/// Fills the most recent diagnosis row for the crash (the one `mend debug`
/// created on launch), or inserts one if the crash was never launched.
pub fn store_diagnosis(conn: &Connection, d: &DiagnosisResult<'_>) -> Result<()> {
    let values = params![
        d.crash_id,
        crate::util::now_unix(),
        d.agent,
        d.summary,
        d.status,
        d.confidence,
        d.classification,
        d.fix_level,
        d.json
    ];
    let changed = conn.execute(
        "UPDATE diagnoses
         SET time = ?2, agent = ?3, summary = ?4, outcome = ?5, status = ?5, confidence = ?6,
             classification = ?7, fix_level = ?8, json = ?9
         WHERE id = (SELECT id FROM diagnoses WHERE crash_id = ?1 ORDER BY time DESC, id DESC LIMIT 1)",
        values,
    )?;
    if changed == 0 {
        conn.execute(
            "INSERT INTO diagnoses
                (crash_id, time, agent, summary, outcome, status, confidence, classification, fix_level, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, ?7, ?8, ?9)",
            values,
        )?;
    }
    Ok(())
}

/// Mark a launched diagnosis row as failed because the agent did not succeed.
pub fn record_agent_failure(conn: &Connection, row: i64, error: &str) -> Result<()> {
    let json = serde_json::json!({"error": error}).to_string();
    conn.execute(
        "UPDATE diagnoses SET time = ?2, summary = ?3, outcome = 'agent-failed',
             status = 'agent-failed', json = ?4
         WHERE id = ?1",
        params![row, crate::util::now_unix(), error, json],
    )?;
    Ok(())
}

pub fn record_invalid_diagnosis(
    conn: &Connection,
    crash_id: i64,
    agent: &str,
    error: &str,
) -> Result<()> {
    let json = serde_json::json!({"error": error}).to_string();
    conn.execute(
        "INSERT INTO diagnoses (crash_id, time, agent, summary, outcome, status, json)
         VALUES (?1, ?2, ?3, ?4, 'invalid-result', 'invalid-result', ?5)",
        params![crash_id, crate::util::now_unix(), agent, error, json],
    )?;
    Ok(())
}

pub fn get_diagnosis(conn: &Connection, crash_id: i64) -> Result<Option<DiagnosisRow>> {
    Ok(conn
        .query_row(
            "SELECT agent, summary, outcome, status, confidence, classification, fix_level, json
             FROM diagnoses WHERE crash_id = ?1 ORDER BY time DESC, id DESC LIMIT 1",
            [crash_id],
            |r| {
                Ok(DiagnosisRow {
                    agent: r.get(0)?,
                    summary: r.get(1)?,
                    outcome: r.get(2)?,
                    status: r.get(3)?,
                    confidence: r.get(4)?,
                    classification: r.get(5)?,
                    fix_level: r.get(6)?,
                    json: r.get(7)?,
                })
            },
        )
        .optional()?)
}

/// Resolve a single coherent diagnosis revision for a crash.
///
/// When the database has a diagnosis row, that row is authoritative: only its
/// stored `json` is parsed, so a newer row (including a `launched`,
/// `agent-failed`, or `invalid-result` row) never inherits fields from an older
/// or unimported `bundles/<id>/diagnosis.json`. Only when no database row exists
/// does this fall back to parsing `bundles/<id>/diagnosis.json`.
pub(crate) fn resolve_diagnosis(
    row: Option<DiagnosisRow>,
    bundle_dir: &Path,
) -> (Option<DiagnosisRow>, Option<serde_json::Value>) {
    if let Some(row) = row {
        let parsed = row
            .json
            .as_deref()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
            .filter(serde_json::Value::is_object);
        return (Some(row), parsed);
    }
    let parsed = std::fs::read_to_string(bundle_dir.join("diagnosis.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .filter(serde_json::Value::is_object);
    (None, parsed)
}

pub fn crash_recurrence(
    conn: &Connection,
    crash: &Crash,
) -> Result<(u64, Option<i64>, Option<i64>)> {
    if let Some(exe) = crash.exe.as_deref() {
        let normalized = crate::signature::normalize_target(crash.source, exe);
        if normalized != exe {
            let mut stmt = conn.prepare(
                "SELECT time, exe, program FROM crashes
                 WHERE (exe IS NOT NULL AND (exe = ?1 OR instr(exe, '/.mount_') > 0))
                    OR (exe IS NULL AND program = ?2)",
            )?;
            let mut rows = stmt.query(params![exe, crash.program])?;
            let (mut count, mut first, mut last) = (0u64, None::<i64>, None::<i64>);
            while let Some(row) = rows.next()? {
                let time: i64 = row.get(0)?;
                let row_exe: Option<String> = row.get(1)?;
                let row_prog: String = row.get(2)?;
                let matched = match row_exe.as_deref() {
                    Some(e) => {
                        e == exe
                            || crate::signature::normalize_target(crash.source, e) == normalized
                    }
                    None => row_prog == crash.program,
                };
                if matched {
                    count += 1;
                    first = Some(first.map_or(time, |f| f.min(time)));
                    last = Some(last.map_or(time, |l| l.max(time)));
                }
            }
            return Ok((count, first, last));
        }
    } else if matches!(crash.source, Source::Unit | Source::Oomd) {
        let normalized = crate::signature::normalize_target(crash.source, &crash.program);
        let mut stmt = conn.prepare(
            "SELECT time, source, program FROM crashes
             WHERE exe IS NULL AND (program = ?1 OR source = ?2)",
        )?;
        let mut rows = stmt.query(params![crash.program, crash.source])?;
        let (mut count, mut first, mut last) = (0u64, None::<i64>, None::<i64>);
        while let Some(row) = rows.next()? {
            let time: i64 = row.get(0)?;
            let row_source: Source = row.get(1)?;
            let row_prog: String = row.get(2)?;
            if row_prog == crash.program
                || (row_source == crash.source
                    && crate::signature::normalize_target(crash.source, &row_prog) == normalized)
            {
                count += 1;
                first = Some(first.map_or(time, |f| f.min(time)));
                last = Some(last.map_or(time, |l| l.max(time)));
            }
        }
        return Ok((count, first, last));
    }
    let mut stmt = conn.prepare(
        "SELECT COUNT(*), MIN(time), MAX(time) FROM crashes
         WHERE (exe IS NOT NULL AND exe = ?1) OR (exe IS NULL AND program = ?2)",
    )?;
    let (count, first, last): (i64, Option<i64>, Option<i64>) = stmt
        .query_row(params![crash.exe, crash.program], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    Ok((count.max(0) as u64, first, last))
}

#[derive(Debug, Clone, Serialize)]
pub struct PatchRow {
    pub id: String,
    pub package: String,
    pub kind: PatchKind,
    pub status: PatchStatus,
    pub created: i64,
    pub order: i64,
    pub crash_id: Option<i64>,
}

const PATCH_COLS: &str = "id, package, kind, status, created, crash_id, patch_order";
const PATCH_ORDER_BY: &str =
    "package, CASE WHEN kind = 'override' THEN 0 ELSE 1 END, patch_order, created, id";

fn row_to_patch(r: &rusqlite::Row) -> rusqlite::Result<PatchRow> {
    Ok(PatchRow {
        id: r.get(0)?,
        package: r.get(1)?,
        kind: r.get(2)?,
        status: r.get(3)?,
        created: r.get(4)?,
        crash_id: r.get(5)?,
        order: r.get(6)?,
    })
}

pub fn upsert_patch(conn: &Connection, p: &PatchRow) -> Result<()> {
    conn.execute(
        "INSERT INTO patches (id, package, kind, status, created, crash_id, patch_order) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(id) DO UPDATE SET package = excluded.package, kind = excluded.kind,
            status = excluded.status, crash_id = COALESCE(excluded.crash_id, patches.crash_id),
            patch_order = excluded.patch_order",
        params![p.id, p.package, p.kind, p.status, p.created, p.crash_id, p.order],
    )?;
    Ok(())
}

pub fn set_patch_status(conn: &Connection, id: &str, status: PatchStatus) -> Result<()> {
    conn.execute(
        "UPDATE patches SET status = ?2 WHERE id = ?1",
        params![id, status],
    )?;
    Ok(())
}

pub fn delete_patch(conn: &mut Connection, id: &str) -> Result<bool> {
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM patch_events WHERE patch_id = ?1", [id])?;
    let deleted = tx.execute("DELETE FROM patches WHERE id = ?1", [id])?;
    tx.commit()?;
    Ok(deleted > 0)
}

pub fn get_patch(conn: &Connection, id: &str) -> Result<Option<PatchRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {PATCH_COLS} FROM patches WHERE id = ?1"),
            [id],
            row_to_patch,
        )
        .optional()?)
}

pub fn list_patches(conn: &Connection) -> Result<Vec<PatchRow>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {PATCH_COLS} FROM patches ORDER BY {PATCH_ORDER_BY}"
    ))?;
    let rows = stmt.query_map([], row_to_patch)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn patches_for_crash(conn: &Connection, crash_id: i64) -> Result<Vec<PatchRow>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {PATCH_COLS} FROM patches WHERE crash_id = ?1 ORDER BY {PATCH_ORDER_BY}"
    ))?;
    let rows = stmt.query_map([crash_id], row_to_patch)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn active_patches_for_package(conn: &Connection, package: &str) -> Result<Vec<PatchRow>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {PATCH_COLS} FROM patches WHERE package = ?1 AND status = ?2 ORDER BY {PATCH_ORDER_BY}"
    ))?;
    let rows = stmt.query_map(params![package, PatchStatus::Active], row_to_patch)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn add_patch_event(
    conn: &Connection,
    patch_id: &str,
    version: Option<&str>,
    action: PatchAction,
    detail: Option<&str>,
) -> Result<()> {
    conn.execute(
        "INSERT INTO patch_events (patch_id, version, action, time, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![patch_id, version, action, crate::util::now_unix(), detail],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct PatchEvent {
    pub version: Option<String>,
    pub action: PatchAction,
    pub time: i64,
    pub detail: Option<String>,
}

pub fn patch_events(conn: &Connection, patch_id: &str) -> Result<Vec<PatchEvent>> {
    let mut stmt = conn.prepare(
        "SELECT version, action, time, detail FROM patch_events WHERE patch_id = ?1 ORDER BY time, id",
    )?;
    let rows = stmt.query_map([patch_id], |r| {
        Ok(PatchEvent {
            version: r.get(0)?,
            action: r.get(1)?,
            time: r.get(2)?,
            detail: r.get(3)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn latest_apply_events(
    conn: &Connection,
) -> Result<std::collections::HashMap<String, PatchEvent>> {
    let mut stmt = conn.prepare(
        "SELECT patch_id, version, action, time, detail
         FROM (
             SELECT patch_id, version, action, time, detail,
                    ROW_NUMBER() OVER (PARTITION BY patch_id ORDER BY time DESC, id DESC) AS rn
             FROM patch_events
             WHERE action IN (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         )
         WHERE rn = 1",
    )?;
    let rows = stmt.query_map(
        params![
            PatchAction::Applied,
            PatchAction::AlreadyApplied,
            PatchAction::NeedsRebase,
            PatchAction::SkippedDisabled,
            PatchAction::TargetMissing,
            PatchAction::UpdateRemoved,
            PatchAction::UpdateConflict,
            PatchAction::Failed,
        ],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                PatchEvent {
                    version: r.get(1)?,
                    action: r.get(2)?,
                    time: r.get(3)?,
                    detail: r.get(4)?,
                },
            ))
        },
    )?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

const CRASH_COLS_ALIASED: &str = "c.id, c.time, c.source, c.program, c.exe, c.pid, c.signal, c.exit_code, c.package, c.version, c.bundle_path, c.details";

fn query_crashes_with_group_counts(
    conn: &Connection,
    filter: &CrashFilter<'_>,
) -> Result<Vec<(Crash, i64)>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {CRASH_COLS_ALIASED}, COALESCE(g.count, 1)
         FROM crashes c
         LEFT JOIN crash_groups g ON g.id = c.group_id
         WHERE (?1 IS NULL OR c.program = ?1)
           AND (?2 IS NULL OR c.source = ?2)
         ORDER BY c.time DESC, c.id DESC
         LIMIT ?3"
    ))?;
    let rows = stmt.query_map(params![filter.program, filter.source, filter.limit], |r| {
        Ok((row_to_crash(r)?, r.get::<_, i64>(12)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Sanitized summary struct for `mend crashes --json`. Explicitly omits raw
/// `Crash.details` (which may contain credential-bearing `MESSAGE` or
/// `COREDUMP_CMDLINE` journal evidence) and scrubs all exposed text fields.
#[derive(Debug, Clone, Serialize)]
struct CrashListEntry {
    id: i64,
    time: i64,
    source: Source,
    program: String,
    exe: Option<String>,
    pid: Option<i64>,
    signal: Option<String>,
    exit_code: Option<i64>,
    package: Option<String>,
    version: Option<String>,
    bundle_path: Option<String>,
}

impl CrashListEntry {
    fn from_crash(crash: Crash) -> Self {
        use crate::agent::redact::redact;
        Self {
            id: crash.id,
            time: crash.time,
            source: crash.source,
            program: redact(&crash.program),
            exe: crash.exe.map(|s| redact(&s)),
            pid: crash.pid,
            signal: crash.signal.map(|s| redact(&s)),
            exit_code: crash.exit_code,
            package: crash.package.map(|s| redact(&s)),
            version: crash.version.map(|s| redact(&s)),
            bundle_path: crash.bundle_path.map(|s| redact(&s)),
        }
    }
}

fn format_crashes_json(crashes: impl IntoIterator<Item = Crash>) -> Result<String> {
    let entries: Vec<CrashListEntry> = crashes
        .into_iter()
        .map(CrashListEntry::from_crash)
        .collect();
    Ok(serde_json::to_string_pretty(&entries)?)
}

pub fn print_crashes_filtered(filter: &CrashFilter<'_>, grouped: bool, json: bool) -> Result<()> {
    if grouped {
        return print_groups(filter.limit, None, filter.program, filter.source, json);
    }
    let conn = open()?;
    let rows = query_crashes_with_group_counts(&conn, filter)?;
    if json {
        println!("{}", format_crashes_json(rows.into_iter().map(|(c, _)| c))?);
        return Ok(());
    }
    if rows.is_empty() {
        println!("No crashes recorded.");
        return Ok(());
    }
    println!(
        "{:>5}  {:<20}  {:<9}  {:<24}  {:<10}  {:<6}  PACKAGE",
        "ID", "TIME", "SOURCE", "PROGRAM", "REASON", "GROUP"
    );
    for (c, group_count) in rows {
        let reason = c
            .signal
            .clone()
            .or_else(|| c.exit_code.map(|e| format!("exit {e}")))
            .unwrap_or_else(|| "-".into());
        let pkg = match (&c.package, &c.version) {
            (Some(p), Some(v)) => format!("{p} {v}"),
            (Some(p), None) => p.clone(),
            _ => "-".into(),
        };
        println!(
            "{:>5}  {:<20}  {:<9}  {:<24}  {:<10}  {:<6}  {}",
            c.id,
            crate::util::format_unix(c.time),
            c.source,
            truncate(&c.program, 24),
            reason,
            format!("×{group_count}"),
            pkg
        );
    }
    Ok(())
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n - 1).collect::<String>() + "…"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regroup_moves_crash_and_keeps_coarse_group() {
        use crate::signature::{Frame, Input, compute};
        let dir = tempfile::tempdir().unwrap();
        let mut conn = open_at(&dir.path().join("t.db")).unwrap();
        let mut crash = Crash {
            time: 10,
            source: Source::Coredump,
            program: "app".into(),
            exe: Some("/usr/bin/app".into()),
            signal: Some("SIGSEGV".into()),
            ..Crash::default()
        };
        let coarse = compute(&Input {
            source: crash.source,
            target: "/usr/bin/app",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let (first, group) = record_crash(&mut conn, &crash, &coarse).unwrap();
        crash.time = 20;
        record_crash(&mut conn, &crash, &coarse).unwrap();
        crash.id = first;
        crash.time = 10;
        let fine = compute(&Input {
            source: crash.source,
            target: "/usr/bin/app",
            reason: Some("SIGSEGV"),
            frames: &[Frame {
                function: Some("parse_header".into()),
                ..Frame::default()
            }],
        });
        let refined = regroup_crash(&mut conn, &crash, &fine).unwrap();
        assert_ne!(refined, group.id);
        let count = |conn: &Connection, id: i64| -> i64 {
            conn.query_row("SELECT count FROM crash_groups WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .unwrap()
        };
        assert_eq!((count(&conn, group.id), count(&conn, refined)), (1, 1));
        // Idempotent when `mend debug` runs again.
        assert_eq!(regroup_crash(&mut conn, &crash, &fine).unwrap(), refined);
        assert_eq!(count(&conn, refined), 1);
    }

    #[test]
    fn roundtrip_crash_and_patch() {
        let dir = tempfile::tempdir().unwrap();
        let conn = open_at(&dir.path().join("t.db")).unwrap();
        let id = insert_crash(
            &conn,
            &Crash {
                time: 1,
                source: Source::Coredump,
                program: "foo".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(get_crash(&conn, id).unwrap().unwrap().program, "foo");
        upsert_patch(
            &conn,
            &PatchRow {
                id: "foo/x".into(),
                package: "foo".into(),
                kind: PatchKind::File,
                status: PatchStatus::Active,
                created: 1,
                order: 1,
                crash_id: Some(id),
            },
        )
        .unwrap();
        add_patch_event(&conn, "foo/x", Some("1.0"), PatchAction::Applied, None).unwrap();
        assert_eq!(patch_events(&conn, "foo/x").unwrap().len(), 1);
    }

    #[test]
    fn crash_group_counts_and_cursor_state_persist() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = open_at(&dir.path().join("groups.db")).unwrap();
        let signature = crate::signature::compute(&crate::signature::Input {
            source: Source::Coredump,
            target: "/usr/bin/foo",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let crash = Crash {
            time: 10,
            source: Source::Coredump,
            program: "foo".into(),
            version: Some("1.0".into()),
            ..Default::default()
        };
        let (_, first) = record_crash(&mut conn, &crash, &signature).unwrap();
        let (_, second) = record_crash(&mut conn, &crash, &signature).unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(group_crashes_since(&conn, first.id, 0).unwrap(), 2);
        set_state(&conn, "journal_cursor", "cursor-1").unwrap();
        assert_eq!(
            get_state(&conn, "journal_cursor").unwrap().as_deref(),
            Some("cursor-1")
        );
    }

    #[test]
    fn v1_database_migrates_patch_order_without_rewriting_v1() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.db");
        let legacy = Connection::open(&path).unwrap();
        legacy.execute_batch(SCHEMA_V1).unwrap();
        legacy.pragma_update(None, "user_version", 1).unwrap();
        legacy.execute(
            "INSERT INTO patches (id, package, kind, status, created) VALUES ('demo/fix', 'demo', 'file', 'active', 17)",
            [],
        ).unwrap();
        drop(legacy);

        let migrated = open_at(&path).unwrap();
        let order: i64 = migrated
            .query_row(
                "SELECT patch_order FROM patches WHERE id = 'demo/fix'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let version: i64 = migrated
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(order, 17);
        assert_eq!(version, MIGRATIONS.len() as i64);
    }

    #[test]
    fn list_groups_filters_orders_and_hides_empty_by_default() {
        use crate::signature::{Frame, Input, compute};
        let dir = tempfile::tempdir().unwrap();
        let mut conn = open_at(&dir.path().join("t.db")).unwrap();

        let sig_a = compute(&Input {
            source: Source::Coredump,
            target: "/usr/bin/alpha",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let sig_b = compute(&Input {
            source: Source::Oom,
            target: "/usr/bin/beta",
            reason: Some("SIGKILL"),
            frames: &[],
        });
        let sig_c = compute(&Input {
            source: Source::Coredump,
            target: "/usr/bin/gamma",
            reason: Some("SIGABRT"),
            frames: &[],
        });

        let mut crash_a = Crash {
            time: 100,
            source: Source::Coredump,
            program: "alpha".into(),
            ..Default::default()
        };
        let (crash_a_id, group_a) = record_crash(&mut conn, &crash_a, &sig_a).unwrap();
        assert_eq!(group_a.status, "open");
        crash_a.id = crash_a_id;

        let crash_b = Crash {
            time: 200,
            source: Source::Oom,
            program: "beta".into(),
            ..Default::default()
        };
        let (_, group_b) = record_crash(&mut conn, &crash_b, &sig_b).unwrap();

        let crash_c = Crash {
            time: 200,
            source: Source::Coredump,
            program: "gamma".into(),
            ..Default::default()
        };
        let (_, group_c) = record_crash(&mut conn, &crash_c, &sig_c).unwrap();

        // Regroup alpha's only crash into a fine group so coarse group_a has count = 0.
        let fine_a = compute(&Input {
            source: Source::Coredump,
            target: "/usr/bin/alpha",
            reason: Some("SIGSEGV"),
            frames: &[Frame {
                function: Some("boom".into()),
                ..Frame::default()
            }],
        });
        let fine_group_a = regroup_crash(&mut conn, &crash_a, &fine_a).unwrap();
        assert_eq!(get_group(&conn, group_a.id).unwrap().unwrap().count, 0);

        // Default list excludes count == 0 groups and orders by last_seen DESC, id DESC.
        let all = list_groups(&conn, 10, None, None, None).unwrap();
        let ids: Vec<i64> = all.iter().map(|g| g.id).collect();
        assert_eq!(ids, vec![group_c.id, group_b.id, fine_group_a]);

        // Limit is respected.
        let limited = list_groups(&conn, 2, None, None, None).unwrap();
        assert_eq!(
            limited.iter().map(|g| g.id).collect::<Vec<_>>(),
            vec![group_c.id, group_b.id]
        );

        // Program filter works.
        let beta_only = list_groups(&conn, 10, None, Some("beta"), None).unwrap();
        assert_eq!(beta_only.len(), 1);
        assert_eq!(beta_only[0].id, group_b.id);
        assert_eq!(beta_only[0].source, Source::Oom);

        // Source filter works alone and combined with program filter.
        let oom_only = list_groups(&conn, 10, None, None, Some(Source::Oom)).unwrap();
        assert_eq!(oom_only.len(), 1);
        assert_eq!(oom_only[0].id, group_b.id);

        let coredump_only = list_groups(&conn, 10, None, None, Some(Source::Coredump)).unwrap();
        assert_eq!(
            coredump_only.iter().map(|g| g.id).collect::<Vec<_>>(),
            vec![group_c.id, fine_group_a]
        );

        let gamma_coredump =
            list_groups(&conn, 10, None, Some("gamma"), Some(Source::Coredump)).unwrap();
        assert_eq!(gamma_coredump.len(), 1);
        assert_eq!(gamma_coredump[0].id, group_c.id);

        let beta_coredump =
            list_groups(&conn, 10, None, Some("beta"), Some(Source::Coredump)).unwrap();
        assert!(beta_coredump.is_empty());

        // Explicit status filter includes count == 0 groups matching that status.
        assert!(set_group_status(&conn, group_a.id, "muted").unwrap());
        let muted = list_groups(&conn, 10, Some("muted"), None, None).unwrap();
        assert_eq!(muted.len(), 1);
        assert_eq!(muted[0].id, group_a.id);
        assert_eq!(muted[0].count, 0);
        assert_eq!(muted[0].status, "muted");

        // get_group returns None for missing IDs.
        assert!(get_group(&conn, 99999).unwrap().is_none());
    }

    #[test]
    fn normalized_scopes_and_appimages_match_groups_recurrence_and_companions() {
        use crate::signature::{Input, compute};
        let dir = tempfile::tempdir().unwrap();
        let mut conn = open_at(&dir.path().join("t.db")).unwrap();

        let oom1 = Crash {
            time: 100,
            source: Source::Oomd,
            program: "app-org.chromium.Chromium-111.scope".into(),
            signal: Some("oomd".into()),
            ..Default::default()
        };
        let oom2 = Crash {
            time: 200,
            program: "app-org.chromium.Chromium-222.scope".into(),
            ..oom1.clone()
        };
        let sig1 = compute(&Input {
            source: oom1.source,
            target: &oom1.program,
            reason: oom1.signal.as_deref(),
            frames: &[],
        });
        let sig2 = compute(&Input {
            source: oom2.source,
            target: &oom2.program,
            reason: oom2.signal.as_deref(),
            frames: &[],
        });
        let (_, g1) = record_crash(&mut conn, &oom1, &sig1).unwrap();
        let (_, g2) = record_crash(&mut conn, &oom2, &sig2).unwrap();
        assert_eq!(g1.id, g2.id);

        // Both normalized and raw PID-suffixed filters find the collapsed group.
        assert_eq!(
            list_groups(
                &conn,
                10,
                None,
                Some("app-org.chromium.Chromium.scope"),
                None
            )
            .unwrap()
            .len(),
            1
        );
        assert_eq!(
            list_groups(
                &conn,
                10,
                None,
                Some("app-org.chromium.Chromium-222.scope"),
                None
            )
            .unwrap()
            .len(),
            1
        );
        assert_eq!(
            crash_recurrence(&conn, &oom2).unwrap(),
            (2, Some(100), Some(200))
        );

        // Companion lookup requires exact raw unit identity within the window.
        assert!(
            has_recent_companion_for_unit(
                &conn,
                "app-org.chromium.Chromium-222.scope",
                Source::Oomd,
                202,
                30,
            )
            .unwrap()
        );
        assert!(
            !has_recent_companion_for_unit(
                &conn,
                "app-org.chromium.Chromium-333.scope",
                Source::Oomd,
                202,
                30,
            )
            .unwrap()
        );
        assert!(
            !has_recent_companion_for_unit(
                &conn,
                "app-org.chromium.Chromium-222.scope",
                Source::Oomd,
                500,
                30,
            )
            .unwrap()
        );

        let core = Crash {
            time: 300,
            source: Source::Coredump,
            program: "t3code".into(),
            exe: Some("/tmp/.mount_T3-CodEFPELk/t3code".into()),
            signal: Some("SIGSEGV".into()),
            details: Some(r#"{"COREDUMP_USER_UNIT":"gnome-keyring-daemon.service"}"#.into()),
            ..Default::default()
        };
        let core2 = Crash {
            time: 350,
            exe: Some("/tmp/.mount_T3-CodcHBach/t3code".into()),
            ..core.clone()
        };
        let cs1 = compute(&Input {
            source: core.source,
            target: core.exe.as_deref().unwrap(),
            reason: core.signal.as_deref(),
            frames: &[],
        });
        let cs2 = compute(&Input {
            source: core2.source,
            target: core2.exe.as_deref().unwrap(),
            reason: core2.signal.as_deref(),
            frames: &[],
        });
        record_crash(&mut conn, &core, &cs1).unwrap();
        record_crash(&mut conn, &core2, &cs2).unwrap();
        assert_eq!(
            crash_recurrence(&conn, &core2).unwrap(),
            (2, Some(300), Some(350))
        );
        assert!(
            has_recent_companion_for_unit(
                &conn,
                "gnome-keyring-daemon.service",
                Source::Coredump,
                301,
                30,
            )
            .unwrap()
        );
        assert!(
            !has_recent_companion_for_unit(&conn, "other.service", Source::Coredump, 301, 30,)
                .unwrap()
        );

        // AppImage recurrence preserves exact matches (different program or NULL exe with same program).
        let core_alias = Crash {
            time: 360,
            program: "t3code-renamed".into(),
            ..core2.clone()
        };
        let core_no_exe = Crash {
            time: 370,
            source: Source::Crashpad,
            program: "t3code".into(),
            exe: None,
            ..Default::default()
        };
        let cs_alias = compute(&Input {
            source: core_alias.source,
            target: core_alias.exe.as_deref().unwrap(),
            reason: core_alias.signal.as_deref(),
            frames: &[],
        });
        let cs_no_exe = compute(&Input {
            source: core_no_exe.source,
            target: &core_no_exe.program,
            reason: None,
            frames: &[],
        });
        record_crash(&mut conn, &core_alias, &cs_alias).unwrap();
        record_crash(&mut conn, &core_no_exe, &cs_no_exe).unwrap();
        assert_eq!(
            crash_recurrence(&conn, &core2).unwrap(),
            (4, Some(300), Some(370))
        );

        // Already-normalized unit name matches equivalent instance-suffixed crashes too.
        let unit_norm = Crash {
            time: 400,
            source: Source::Unit,
            program: "app-firefox.service".into(),
            ..Default::default()
        };
        let unit_inst = Crash {
            time: 450,
            program: "app-firefox@1a2b3c4d.service".into(),
            ..unit_norm.clone()
        };
        let us1 = compute(&Input {
            source: unit_norm.source,
            target: &unit_norm.program,
            reason: None,
            frames: &[],
        });
        let us2 = compute(&Input {
            source: unit_inst.source,
            target: &unit_inst.program,
            reason: None,
            frames: &[],
        });
        record_crash(&mut conn, &unit_norm, &us1).unwrap();
        record_crash(&mut conn, &unit_inst, &us2).unwrap();
        assert_eq!(
            crash_recurrence(&conn, &unit_norm).unwrap(),
            (2, Some(400), Some(450))
        );
        assert_eq!(
            crash_recurrence(&conn, &unit_inst).unwrap(),
            (2, Some(400), Some(450))
        );

        // Pre-upgrade muted unit group carries its muted status forward to the normalized key.
        conn.execute(
            "INSERT INTO crash_groups (signature, summary, quality, source, program, first_seen, last_seen, count, last_notified, status)
             VALUES ('legacy-raw-key', '- in app-legacy@1a2b3c4d.service', 'Coarse', 'unit', 'app-legacy@1a2b3c4d.service', 10, 10, 1, 10, 'muted')",
            [],
        )
        .unwrap();
        let upgraded = Crash {
            time: 500,
            source: Source::Unit,
            program: "app-legacy@1a2b3c4d.service".into(),
            ..Default::default()
        };
        let upgraded_sig = compute(&Input {
            source: upgraded.source,
            target: &upgraded.program,
            reason: None,
            frames: &[],
        });
        let (_, upgraded_group) = record_crash(&mut conn, &upgraded, &upgraded_sig).unwrap();
        assert_eq!(upgraded_group.status, "muted");
        assert_eq!(upgraded_group.last_notified, Some(10));

        // Legacy AppImage mute only carries forward to the same AppImage prefix,
        // not a different AppImage sharing the same inner binary basename.
        conn.execute(
            "INSERT INTO crash_groups (signature, summary, quality, source, program, first_seen, last_seen, count, last_notified, status)
             VALUES ('legacy-foo-appimage', 'SIGSEGV in runner', 'Coarse', 'coredump', 'runner', 20, 20, 1, 20, 'muted')",
            [],
        )
        .unwrap();
        let legacy_foo_gid = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO crashes (time, source, program, exe, signal, group_id)
             VALUES (20, 'coredump', 'runner', '/tmp/.mount_FooApp123456/runner', 'SIGSEGV', ?1)",
            [legacy_foo_gid],
        )
        .unwrap();
        let foo_next = Crash {
            time: 600,
            source: Source::Coredump,
            program: "runner".into(),
            exe: Some("/tmp/.mount_FooApp999999/runner".into()),
            signal: Some("SIGSEGV".into()),
            ..Default::default()
        };
        let foo_sig = compute(&Input {
            source: foo_next.source,
            target: foo_next.exe.as_deref().unwrap(),
            reason: foo_next.signal.as_deref(),
            frames: &[],
        });
        let (_, foo_group) = record_crash(&mut conn, &foo_next, &foo_sig).unwrap();
        assert_eq!(foo_group.status, "muted");

        let bar_app = Crash {
            time: 610,
            exe: Some("/tmp/.mount_BarApp123456/runner".into()),
            ..foo_next
        };
        let bar_sig = compute(&Input {
            source: bar_app.source,
            target: bar_app.exe.as_deref().unwrap(),
            reason: bar_app.signal.as_deref(),
            frames: &[],
        });
        let (_, bar_group) = record_crash(&mut conn, &bar_app, &bar_sig).unwrap();
        assert_eq!(bar_group.status, "open");
    }

    #[test]
    fn set_group_status_validates_and_persists() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = open_at(&dir.path().join("t.db")).unwrap();
        let sig = crate::signature::compute(&crate::signature::Input {
            source: Source::Coredump,
            target: "/usr/bin/app",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let crash = Crash {
            time: 50,
            source: Source::Coredump,
            program: "app".into(),
            ..Default::default()
        };
        let (_, group) = record_crash(&mut conn, &crash, &sig).unwrap();
        assert_eq!(group.status, "open");

        for valid in ["muted", "resolved", "open"] {
            assert!(set_group_status(&conn, group.id, valid).unwrap());
            assert_eq!(get_group(&conn, group.id).unwrap().unwrap().status, valid);
        }

        // Muted status is returned by subsequent record_crash calls.
        assert!(set_group_status(&conn, group.id, "muted").unwrap());
        let (_, again) = record_crash(&mut conn, &crash, &sig).unwrap();
        assert_eq!(again.id, group.id);
        assert_eq!(again.status, "muted");

        // Non-existent id returns false.
        assert!(!set_group_status(&conn, 99999, "resolved").unwrap());

        // Invalid status is rejected.
        assert!(set_group_status(&conn, group.id, "closed").is_err());
        assert!(set_group_status(&conn, group.id, "").is_err());
    }

    #[test]
    fn query_crashes_filters_by_program_source_and_limit() {
        let dir = tempfile::tempdir().unwrap();
        let conn = open_at(&dir.path().join("t.db")).unwrap();

        let id1 = insert_crash(
            &conn,
            &Crash {
                time: 10,
                source: Source::Coredump,
                program: "alpha".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let id2 = insert_crash(
            &conn,
            &Crash {
                time: 20,
                source: Source::Oom,
                program: "alpha".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let id3 = insert_crash(
            &conn,
            &Crash {
                time: 20,
                source: Source::Coredump,
                program: "beta".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let id4 = insert_crash(
            &conn,
            &Crash {
                time: 30,
                source: Source::Coredump,
                program: "alpha".into(),
                ..Default::default()
            },
        )
        .unwrap();

        let all = query_crashes(
            &conn,
            &CrashFilter {
                limit: 10,
                program: None,
                source: None,
            },
        )
        .unwrap();
        assert_eq!(
            all.iter().map(|c| c.id).collect::<Vec<_>>(),
            vec![id4, id3, id2, id1]
        );
        assert_eq!(
            recent_crashes(&conn, 10)
                .unwrap()
                .iter()
                .map(|c| c.id)
                .collect::<Vec<_>>(),
            vec![id4, id3, id2, id1]
        );

        let alpha = query_crashes(
            &conn,
            &CrashFilter {
                limit: 10,
                program: Some("alpha"),
                source: None,
            },
        )
        .unwrap();
        assert_eq!(
            alpha.iter().map(|c| c.id).collect::<Vec<_>>(),
            vec![id4, id2, id1]
        );

        let coredumps = query_crashes(
            &conn,
            &CrashFilter {
                limit: 10,
                program: None,
                source: Some(Source::Coredump),
            },
        )
        .unwrap();
        assert_eq!(
            coredumps.iter().map(|c| c.id).collect::<Vec<_>>(),
            vec![id4, id3, id1]
        );

        let alpha_coredump_top1 = query_crashes(
            &conn,
            &CrashFilter {
                limit: 1,
                program: Some("alpha"),
                source: Some(Source::Coredump),
            },
        )
        .unwrap();
        assert_eq!(
            alpha_coredump_top1.iter().map(|c| c.id).collect::<Vec<_>>(),
            vec![id4]
        );
    }

    #[test]
    fn delete_patch_removes_patch_and_events_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = open_at(&dir.path().join("t.db")).unwrap();

        for id in ["pkg/a", "pkg/b"] {
            upsert_patch(
                &conn,
                &PatchRow {
                    id: id.into(),
                    package: "pkg".into(),
                    kind: PatchKind::File,
                    status: PatchStatus::Active,
                    created: 1,
                    order: 1,
                    crash_id: None,
                },
            )
            .unwrap();
            add_patch_event(&conn, id, Some("1.0"), PatchAction::Created, None).unwrap();
            add_patch_event(&conn, id, Some("1.0"), PatchAction::Applied, None).unwrap();
        }

        assert!(delete_patch(&mut conn, "pkg/a").unwrap());
        assert!(!delete_patch(&mut conn, "pkg/a").unwrap());
        assert!(!delete_patch(&mut conn, "pkg/missing").unwrap());

        assert!(get_patch(&conn, "pkg/a").unwrap().is_none());
        assert!(patch_events(&conn, "pkg/a").unwrap().is_empty());

        // Sibling patch and its events are untouched.
        assert!(get_patch(&conn, "pkg/b").unwrap().is_some());
        assert_eq!(patch_events(&conn, "pkg/b").unwrap().len(), 2);
    }

    #[test]
    fn latest_apply_events_picks_newest_apply_action_per_patch() {
        let dir = tempfile::tempdir().unwrap();
        let conn = open_at(&dir.path().join("t.db")).unwrap();

        for id in ["pkg/one", "pkg/two", "pkg/created-only"] {
            upsert_patch(
                &conn,
                &PatchRow {
                    id: id.into(),
                    package: "pkg".into(),
                    kind: PatchKind::File,
                    status: PatchStatus::Active,
                    created: 1,
                    order: 1,
                    crash_id: None,
                },
            )
            .unwrap();
        }

        let insert_ev = |patch_id: &str,
                         version: Option<&str>,
                         action: PatchAction,
                         time: i64,
                         detail: Option<&str>| {
            conn.execute(
                "INSERT INTO patch_events (patch_id, version, action, time, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![patch_id, version, action, time, detail],
            )
            .unwrap();
        };

        // pkg/one: two apply events at the same timestamp (tie-broken by id DESC),
        // followed by a later non-apply event (Disabled) which must be ignored.
        insert_ev("pkg/one", Some("1.0"), PatchAction::Created, 10, None);
        insert_ev(
            "pkg/one",
            Some("1.0"),
            PatchAction::Applied,
            20,
            Some("first"),
        );
        insert_ev(
            "pkg/one",
            Some("1.0"),
            PatchAction::AlreadyApplied,
            20,
            Some("second"),
        );
        insert_ev("pkg/one", Some("1.0"), PatchAction::Disabled, 30, None);

        // pkg/two: older Failed replaced by newer UpdateConflict, then Rebased (non-apply).
        insert_ev(
            "pkg/two",
            Some("1.0"),
            PatchAction::Failed,
            15,
            Some("boom"),
        );
        insert_ev(
            "pkg/two",
            Some("2.0"),
            PatchAction::UpdateConflict,
            25,
            Some("conflict"),
        );
        insert_ev("pkg/two", Some("2.0"), PatchAction::Rebased, 40, None);

        // pkg/created-only: only non-apply events -> absent from map.
        insert_ev(
            "pkg/created-only",
            Some("1.0"),
            PatchAction::Created,
            10,
            None,
        );
        insert_ev(
            "pkg/created-only",
            Some("1.0"),
            PatchAction::Enabled,
            20,
            None,
        );
        insert_ev(
            "pkg/created-only",
            Some("1.0"),
            PatchAction::RolledBack,
            30,
            None,
        );

        let latest = latest_apply_events(&conn).unwrap();
        assert_eq!(latest.len(), 2);

        let one = &latest["pkg/one"];
        assert_eq!(one.action, PatchAction::AlreadyApplied);
        assert_eq!(one.time, 20);
        assert_eq!(one.detail.as_deref(), Some("second"));

        let two = &latest["pkg/two"];
        assert_eq!(two.action, PatchAction::UpdateConflict);
        assert_eq!(two.version.as_deref(), Some("2.0"));
        assert_eq!(two.time, 25);
        assert_eq!(two.detail.as_deref(), Some("conflict"));

        assert!(!latest.contains_key("pkg/created-only"));

        // Verify the remaining apply-related actions are also matched.
        for (idx, action) in [
            PatchAction::NeedsRebase,
            PatchAction::SkippedDisabled,
            PatchAction::TargetMissing,
            PatchAction::UpdateRemoved,
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("pkg/extra-{idx}");
            upsert_patch(
                &conn,
                &PatchRow {
                    id: id.clone(),
                    package: "pkg".into(),
                    kind: PatchKind::File,
                    status: PatchStatus::Active,
                    created: 1,
                    order: 1,
                    crash_id: None,
                },
            )
            .unwrap();
            insert_ev(&id, Some("1.0"), action, 50, None);
            let map = latest_apply_events(&conn).unwrap();
            assert_eq!(map[&id].action, action);
        }
    }

    #[test]
    fn patches_for_crash_and_active_patches_for_package() {
        let dir = tempfile::tempdir().unwrap();
        let conn = open_at(&dir.path().join("t.db")).unwrap();

        let c1 = insert_crash(
            &conn,
            &Crash {
                time: 10,
                source: Source::Coredump,
                program: "app".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let c2 = insert_crash(
            &conn,
            &Crash {
                time: 20,
                source: Source::Coredump,
                program: "app".into(),
                ..Default::default()
            },
        )
        .unwrap();

        let patches = [
            PatchRow {
                id: "app/file-late".into(),
                package: "app".into(),
                kind: PatchKind::File,
                status: PatchStatus::Active,
                created: 2,
                order: 20,
                crash_id: Some(c1),
            },
            PatchRow {
                id: "app/ovr".into(),
                package: "app".into(),
                kind: PatchKind::Override,
                status: PatchStatus::Active,
                created: 3,
                order: 30,
                crash_id: Some(c1),
            },
            PatchRow {
                id: "app/disabled".into(),
                package: "app".into(),
                kind: PatchKind::File,
                status: PatchStatus::Disabled,
                created: 1,
                order: 5,
                crash_id: Some(c1),
            },
            PatchRow {
                id: "app/other-crash".into(),
                package: "app".into(),
                kind: PatchKind::File,
                status: PatchStatus::NeedsRebase,
                created: 4,
                order: 10,
                crash_id: Some(c2),
            },
            PatchRow {
                id: "other/active".into(),
                package: "other".into(),
                kind: PatchKind::File,
                status: PatchStatus::Active,
                created: 5,
                order: 1,
                crash_id: None,
            },
        ];
        for p in &patches {
            upsert_patch(&conn, p).unwrap();
        }

        // patches_for_crash returns all patches linked to c1 regardless of status, in canonical order.
        let for_c1 = patches_for_crash(&conn, c1).unwrap();
        assert_eq!(
            for_c1.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
            vec!["app/ovr", "app/disabled", "app/file-late"]
        );

        let for_c2 = patches_for_crash(&conn, c2).unwrap();
        assert_eq!(
            for_c2.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
            vec!["app/other-crash"]
        );

        // active_patches_for_package returns only Active patches for "app", override before file.
        let active = active_patches_for_package(&conn, "app").unwrap();
        assert_eq!(
            active.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
            vec!["app/ovr", "app/file-late"]
        );
    }

    #[test]
    fn serialize_types_to_json() {
        for source in Source::ALL {
            assert_eq!(
                serde_json::to_string(&source).unwrap(),
                format!("\"{}\"", source.as_str())
            );
        }

        let crash = Crash {
            id: 1,
            time: 100,
            source: Source::Crashpad,
            program: "app".into(),
            ..Default::default()
        };
        let crash_json = serde_json::to_value(&crash).unwrap();
        assert_eq!(crash_json["source"], "crashpad");
        assert_eq!(crash_json["program"], "app");

        let diag = DiagnosisRow {
            agent: "claude".into(),
            summary: Some("null deref".into()),
            outcome: Some("fixed".into()),
            status: Some("ok".into()),
            confidence: Some(0.9),
            classification: Some("bug".into()),
            fix_level: Some("file".into()),
            json: None,
        };
        assert_eq!(serde_json::to_value(&diag).unwrap()["agent"], "claude");

        let patch = PatchRow {
            id: "app/fix".into(),
            package: "app".into(),
            kind: PatchKind::File,
            status: PatchStatus::NeedsRebase,
            created: 10,
            order: 10,
            crash_id: Some(1),
        };
        let patch_json = serde_json::to_value(&patch).unwrap();
        assert_eq!(patch_json["kind"], "file");
        assert_eq!(patch_json["status"], "needs-rebase");

        let event = PatchEvent {
            version: Some("1.0".into()),
            action: PatchAction::AlreadyApplied,
            time: 20,
            detail: None,
        };
        assert_eq!(
            serde_json::to_value(&event).unwrap()["action"],
            "already-applied"
        );

        let group = CrashGroupRow {
            id: 2,
            signature: "sig".into(),
            summary: "sum".into(),
            quality: "Coarse".into(),
            source: Source::Oomd,
            program: "app".into(),
            first_seen: 10,
            last_seen: 20,
            count: 3,
            last_notified: None,
            last_notified_version: None,
            status: "open".into(),
        };
        let group_json = serde_json::to_value(&group).unwrap();
        assert_eq!(group_json["source"], "oomd");
        assert_eq!(group_json["status"], "open");
    }

    #[test]
    fn open_readonly_at_missing_db_does_not_create_files() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("missing/subdir");
        let db_file = nested.join("mend.db");

        let conn = open_readonly_at(&db_file).unwrap();
        assert!(conn.is_none());
        assert!(!db_file.exists());
        assert!(!nested.exists());
    }

    #[test]
    fn open_readonly_at_reads_without_mutating_or_migrating() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();

        // 1. Legacy v1 DB: open_readonly_at must NOT run migrations or enable WAL.
        let legacy_path = dir.path().join("legacy.db");
        {
            let legacy = Connection::open(&legacy_path).unwrap();
            legacy.execute_batch(SCHEMA_V1).unwrap();
            legacy.pragma_update(None, "user_version", 1).unwrap();
            legacy
                .execute(
                    "INSERT INTO crashes (time, source, program) VALUES (42, 'coredump', 'legacy-app')",
                    [],
                )
                .unwrap();
        }
        let before_bytes = std::fs::read(&legacy_path).unwrap();
        {
            let ro = open_readonly_at(&legacy_path).unwrap().unwrap();
            let version: i64 = ro
                .pragma_query_value(None, "user_version", |r| r.get(0))
                .unwrap();
            let mode: String = ro
                .pragma_query_value(None, "journal_mode", |r| r.get(0))
                .unwrap();
            assert_eq!(version, 1);
            assert_ne!(mode.to_ascii_lowercase(), "wal");
            assert_eq!(get_crash(&ro, 1).unwrap().unwrap().program, "legacy-app");
            // Writes must be rejected on a read-only connection.
            assert!(
                ro.execute("DELETE FROM crashes", []).is_err(),
                "read-only connection unexpectedly permitted write"
            );
        }
        assert_eq!(std::fs::read(&legacy_path).unwrap(), before_bytes);

        // 2. WAL DB inside a read-only directory (no -shm creation possible): immutable fallback works.
        let ro_dir = dir.path().join("ro_dir");
        std::fs::create_dir_all(&ro_dir).unwrap();
        let wal_path = ro_dir.join("mend.db");
        {
            let conn = open_at(&wal_path).unwrap();
            insert_crash(
                &conn,
                &Crash {
                    time: 99,
                    source: Source::Wrapper,
                    program: "wal-app".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        }
        let wal_before = std::fs::read(&wal_path).unwrap();
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let read_result = (|| -> Result<Option<Crash>> {
            let conn = open_readonly_at(&wal_path)?.expect("existing db should open");
            get_crash(&conn, 1)
        })();
        // Restore permissions before asserting so TempDir cleanup always succeeds.
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let crash = read_result.unwrap().unwrap();
        assert_eq!(crash.program, "wal-app");
        assert_eq!(std::fs::read(&wal_path).unwrap(), wal_before);
    }

    #[test]
    fn record_crash_out_of_order_timestamps_preserve_first_and_last_seen() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = open_at(&dir.path().join("ooo.db")).unwrap();
        let sig = crate::signature::compute(&crate::signature::Input {
            source: Source::Coredump,
            target: "/usr/bin/ooo",
            reason: Some("SIGSEGV"),
            frames: &[],
        });

        let mut group_id = 0;
        for ts in [200, 100, 150, 300, 50] {
            let crash = Crash {
                time: ts,
                source: Source::Coredump,
                program: "ooo".into(),
                ..Default::default()
            };
            let (_, group) = record_crash(&mut conn, &crash, &sig).unwrap();
            group_id = group.id;
        }

        let row = get_group(&conn, group_id).unwrap().unwrap();
        assert_eq!(row.count, 5);
        assert_eq!(row.first_seen, 50);
        assert_eq!(row.last_seen, 300);
        assert!(row.first_seen <= row.last_seen);
    }

    #[test]
    fn query_crashes_with_group_counts_joins_in_single_query() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = open_at(&dir.path().join("join.db")).unwrap();
        let sig = crate::signature::compute(&crate::signature::Input {
            source: Source::Coredump,
            target: "/usr/bin/app",
            reason: Some("SIGSEGV"),
            frames: &[],
        });
        let grouped_crash = Crash {
            time: 100,
            source: Source::Coredump,
            program: "app".into(),
            ..Default::default()
        };
        let (id1, _) = record_crash(&mut conn, &grouped_crash, &sig).unwrap();
        let (id2, _) = record_crash(
            &mut conn,
            &Crash {
                time: 200,
                ..grouped_crash
            },
            &sig,
        )
        .unwrap();
        let ungrouped_id = insert_crash(
            &conn,
            &Crash {
                time: 150,
                source: Source::Wrapper,
                program: "solo".into(),
                ..Default::default()
            },
        )
        .unwrap();

        let rows = query_crashes_with_group_counts(
            &conn,
            &CrashFilter {
                limit: 10,
                program: None,
                source: None,
            },
        )
        .unwrap();
        let summary: Vec<(i64, i64)> = rows.into_iter().map(|(c, cnt)| (c.id, cnt)).collect();
        assert_eq!(summary, vec![(id2, 2), (ungrouped_id, 1), (id1, 2)]);
    }

    #[test]
    fn reopen_resolved_group_only_reopens_resolved_and_preserves_muted() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = open_at(&dir.path().join("reopen.db")).unwrap();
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
        let (_, group) = record_crash(&mut conn, &crash, &sig).unwrap();
        assert_eq!(group.status, "open");

        // Open group -> returns false and stays open.
        assert!(!reopen_resolved_group(&conn, group.id).unwrap());
        assert_eq!(get_group(&conn, group.id).unwrap().unwrap().status, "open");

        // Muted group -> returns false and MUST NOT overwrite muted status.
        assert!(set_group_status(&conn, group.id, "muted").unwrap());
        assert!(!reopen_resolved_group(&conn, group.id).unwrap());
        assert_eq!(get_group(&conn, group.id).unwrap().unwrap().status, "muted");

        // Resolved group -> returns true and transitions to open.
        assert!(set_group_status(&conn, group.id, "resolved").unwrap());
        assert!(reopen_resolved_group(&conn, group.id).unwrap());
        assert_eq!(get_group(&conn, group.id).unwrap().unwrap().status, "open");

        // Non-existent group -> returns false.
        assert!(!reopen_resolved_group(&conn, 999_999).unwrap());
    }

    #[test]
    fn open_readonly_at_distinguishes_inaccessible_from_missing() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();

        // Missing file returns Ok(None).
        assert!(
            open_readonly_at(&dir.path().join("nope/mend.db"))
                .unwrap()
                .is_none()
        );

        // Directory at DB path returns an error instead of Ok(None).
        let dir_as_db = dir.path().join("not-a-file");
        std::fs::create_dir_all(&dir_as_db).unwrap();
        assert!(open_readonly_at(&dir_as_db).is_err());

        // Parent path component is a regular file (ENOTDIR) -> returns Err, not Ok(None).
        let blocking_file = dir.path().join("regular-file");
        std::fs::write(&blocking_file, b"x").unwrap();
        assert!(open_readonly_at(&blocking_file.join("mend.db")).is_err());

        // Inaccessible parent directory (EACCES) -> returns Err, not Ok(None).
        if unsafe { libc::geteuid() } != 0 {
            let locked = dir.path().join("locked");
            std::fs::create_dir_all(&locked).unwrap();
            let db_file = locked.join("mend.db");
            drop(open_at(&db_file).unwrap());
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
            let res = open_readonly_at(&db_file);
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                res.is_err(),
                "inaccessible DB must return Err, not Ok(None)"
            );
        }
    }

    #[test]
    fn open_readonly_at_clean_wal_creates_no_sidecars_in_writable_dir() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("mend.db");
        {
            let conn = open_at(&db_path).unwrap();
            insert_crash(
                &conn,
                &Crash {
                    time: 123,
                    source: Source::Wrapper,
                    program: "clean-wal".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        }
        assert!(!sidecar_path(&db_path, "-wal").exists());
        assert!(!sidecar_path(&db_path, "-shm").exists());

        let before_bytes = std::fs::read(&db_path).unwrap();
        let ro = open_readonly_at(&db_path)
            .unwrap()
            .expect("clean WAL DB should open read-only");
        assert_eq!(get_crash(&ro, 1).unwrap().unwrap().program, "clean-wal");
        assert!(
            ro.execute("DELETE FROM crashes", []).is_err(),
            "read-only snapshot must reject writes"
        );
        assert!(
            !sidecar_path(&db_path, "-wal").exists(),
            "read-only open must not create -wal sidecar"
        );
        assert!(
            !sidecar_path(&db_path, "-shm").exists(),
            "read-only open must not create -shm sidecar"
        );
        drop(ro);
        assert!(!sidecar_path(&db_path, "-wal").exists());
        assert!(!sidecar_path(&db_path, "-shm").exists());
        assert_eq!(std::fs::read(&db_path).unwrap(), before_bytes);
    }

    #[test]
    fn open_readonly_at_live_wal_reads_uncheckpointed_and_refuses_immutable_on_sidecar_failure() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("live.db");
        let writer = open_at(&db_path).unwrap();
        writer.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        insert_crash(
            &writer,
            &Crash {
                time: 500,
                source: Source::Coredump,
                program: "uncheckpointed-app".into(),
                ..Default::default()
            },
        )
        .unwrap();

        // Live WAL DB with both -wal and -shm present opens cleanly and sees WAL rows.
        assert!(sidecar_path(&db_path, "-wal").is_file());
        assert!(sidecar_path(&db_path, "-shm").is_file());
        {
            let ro = open_readonly_at(&db_path)
                .unwrap()
                .expect("live WAL DB should open read-only");
            assert_eq!(
                get_crash(&ro, 1).unwrap().unwrap().program,
                "uncheckpointed-app"
            );
        }

        // Simulate a DB snapshot carrying an uncheckpointed -wal file WITHOUT -shm:
        // open_readonly_at must NOT fall back to immutable=1 (which would silently
        // drop WAL frames) and must NOT create -shm on disk.
        let wal_only_dir = dir.path().join("wal_only");
        std::fs::create_dir_all(&wal_only_dir).unwrap();
        let wal_only_db = wal_only_dir.join("mend.db");
        std::fs::copy(&db_path, &wal_only_db).unwrap();
        std::fs::copy(
            sidecar_path(&db_path, "-wal"),
            sidecar_path(&wal_only_db, "-wal"),
        )
        .unwrap();
        drop(writer);

        let err = open_readonly_at(&wal_only_db).unwrap_err();
        assert!(
            !sidecar_path(&wal_only_db, "-shm").exists(),
            "must not create -shm sidecar on read-only open"
        );
        assert!(
            err.to_string().contains("WAL") || err.to_string().contains("sidecar"),
            "unexpected error: {err:#}"
        );

        // Unreadable -shm alongside -wal must return an error instead of falling back to immutable=1.
        if unsafe { libc::geteuid() } != 0 {
            let unreadable_shm = sidecar_path(&wal_only_db, "-shm");
            std::fs::write(&unreadable_shm, b"shm").unwrap();
            std::fs::set_permissions(&unreadable_shm, std::fs::Permissions::from_mode(0o000))
                .unwrap();
            let res = open_readonly_at(&wal_only_db);
            std::fs::set_permissions(&unreadable_shm, std::fs::Permissions::from_mode(0o644))
                .unwrap();
            assert!(
                res.is_err(),
                "unreadable -shm must fail instead of falling back to immutable=1"
            );
        }

        // Large live WAL DB in a writable dir (> limit) must refuse immutable=1.
        let big_live_dir = dir.path().join("big_live");
        std::fs::create_dir_all(&big_live_dir).unwrap();
        let big_live_db = big_live_dir.join("mend.db");
        drop(open_at(&big_live_db).unwrap());
        let res = open_readonly_at_with_limit(&big_live_db, 100);
        assert!(
            res.is_err(),
            "live writable WAL DB exceeding snapshot limit must not open immutable"
        );
        assert!(!sidecar_path(&big_live_db, "-wal").exists());
        assert!(!sidecar_path(&big_live_db, "-shm").exists());

        // Temporary write restrictions (0o444 file / 0o555 dir) are NOT proof of
        // lifetime immutability: oversized WAL DBs must still fail safely instead
        // of opening with immutable=1, while clean DBs within the snapshot limit
        // continue opening via the in-memory snapshot path.
        std::fs::set_permissions(&big_live_db, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&big_live_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let oversized_ro_res = open_readonly_at_with_limit(&big_live_db, 100);
        let in_limit_ro_res = open_readonly_at(&big_live_db);
        std::fs::set_permissions(&big_live_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&big_live_db, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            oversized_ro_res.is_err(),
            "oversized WAL DB with read-only permissions must not open immutable"
        );
        assert!(
            in_limit_ro_res.unwrap().is_some(),
            "clean WAL DB within snapshot limit must still open read-only"
        );
        assert!(!sidecar_path(&big_live_db, "-wal").exists());
        assert!(!sidecar_path(&big_live_db, "-shm").exists());
    }

    #[test]
    fn open_readonly_at_symlink_reads_uncheckpointed_wal_from_target_sidecars() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("target");
        let link_dir = dir.path().join("link");
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::create_dir_all(&link_dir).unwrap();

        let real_db = target_dir.join("mend.db");
        let link_db = link_dir.join("mend-link.db");

        let writer = open_at(&real_db).unwrap();
        writer.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        insert_crash(
            &writer,
            &Crash {
                time: 777,
                source: Source::Coredump,
                program: "symlink-wal-app".into(),
                ..Default::default()
            },
        )
        .unwrap();
        symlink(&real_db, &link_db).unwrap();

        assert!(sidecar_path(&real_db, "-wal").is_file());
        assert!(sidecar_path(&real_db, "-shm").is_file());
        assert!(!sidecar_path(&link_db, "-wal").exists());
        assert!(!sidecar_path(&link_db, "-shm").exists());

        let direct = open_readonly_at(&real_db)
            .unwrap()
            .expect("direct WAL DB should open read-only");
        let linked = open_readonly_at(&link_db)
            .unwrap()
            .expect("symlinked WAL DB should open read-only");

        let direct_row = get_crash(&direct, 1)
            .unwrap()
            .expect("direct reader must see uncheckpointed row");
        let linked_row = get_crash(&linked, 1)
            .unwrap()
            .expect("symlink reader must see uncheckpointed row");
        assert_eq!(linked_row.id, direct_row.id);
        assert_eq!(linked_row.program, "symlink-wal-app");
        assert_eq!(linked_row.program, direct_row.program);
        assert!(!sidecar_path(&link_db, "-wal").exists());
        assert!(!sidecar_path(&link_db, "-shm").exists());

        drop(linked);
        drop(direct);
        drop(writer);
    }

    #[test]
    fn format_crashes_json_omits_details_and_redacts_exposed_fields() {
        let crash = Crash {
            id: 7,
            time: 1_700_000_000,
            source: Source::Coredump,
            program: "worker".into(),
            exe: Some("/usr/bin/worker".into()),
            pid: Some(42),
            signal: Some("SIGSEGV".into()),
            exit_code: None,
            package: Some("worker-pkg".into()),
            version: Some("1.0 password=exposedver".into()),
            bundle_path: Some("/var/lib/coredump/core".into()),
            details: Some(
                r#"{"MESSAGE":"Authorization: Bearer secret_msg_token","COREDUMP_CMDLINE":"worker --api-key=supersecret123 https://u:hunter2@host"}"#
                    .into(),
            ),
        };
        let encoded = format_crashes_json([crash]).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        let arr = parsed.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["id"], 7);
        assert_eq!(arr[0]["program"], "worker");
        assert_eq!(arr[0]["source"], "coredump");
        assert!(
            arr[0].get("details").is_none(),
            "details must be omitted from crash-list JSON: {encoded}"
        );
        for leaked in [
            "secret_msg_token",
            "supersecret123",
            "hunter2",
            "exposedver",
            "COREDUMP_CMDLINE",
        ] {
            assert!(
                !encoded.contains(leaked),
                "unexpected secret/evidence {leaked:?} in:\n{encoded}"
            );
        }
        assert!(arr[0]["version"].as_str().unwrap().contains("[REDACTED]"));
    }

    #[test]
    fn resolve_diagnosis_uses_db_row_precedence_and_ignores_stale_or_corrupt_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();

        // 1. No DB row, valid bundle -> returns bundle JSON.
        std::fs::write(
            bundle.join("diagnosis.json"),
            r#"{"schema_version":1,"summary":"from bundle"}"#,
        )
        .unwrap();
        let (row, parsed) = resolve_diagnosis(None, &bundle);
        assert!(row.is_none());
        assert_eq!(parsed.unwrap()["summary"], "from bundle");

        // 2. Launched DB row (json: None) + existing bundle -> does NOT inherit bundle JSON.
        let launched = DiagnosisRow {
            agent: "claude".into(),
            summary: None,
            outcome: Some("launched".into()),
            status: None,
            confidence: None,
            classification: None,
            fix_level: None,
            json: None,
        };
        let (row, parsed) = resolve_diagnosis(Some(launched), &bundle);
        assert_eq!(row.unwrap().outcome.as_deref(), Some("launched"));
        assert!(parsed.is_none());

        // 3. Completed DB row with valid row.json + corrupt bundle -> retains stored row.json.
        std::fs::write(bundle.join("diagnosis.json"), "{corrupt").unwrap();
        let completed = DiagnosisRow {
            agent: "claude".into(),
            summary: Some("stored summary".into()),
            outcome: Some("diagnosed".into()),
            status: Some("diagnosed".into()),
            confidence: Some(0.9),
            classification: Some("null_deref".into()),
            fix_level: Some("file_patch".into()),
            json: Some(r#"{"schema_version":1,"summary":"stored summary"}"#.into()),
        };
        let (row, parsed) = resolve_diagnosis(Some(completed), &bundle);
        assert_eq!(row.unwrap().summary.as_deref(), Some("stored summary"));
        assert_eq!(parsed.unwrap()["summary"], "stored summary");

        // 4. No DB row, corrupt bundle -> returns (None, None).
        let (row, parsed) = resolve_diagnosis(None, &bundle);
        assert!(row.is_none());
        assert!(parsed.is_none());
    }
}
