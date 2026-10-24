//! History database: `~/.local/share/mend/mend.db`.

use std::path::Path;

use std::fmt;

use anyhow::{Context, Result};
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, ValueRef};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

/// Where a crash record came from. Stored as its lowercase name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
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
}

pub fn record_crash(
    conn: &mut Connection,
    crash: &Crash,
    signature: &crate::signature::Signature,
) -> Result<(i64, CrashGroup)> {
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO crash_groups (signature, summary, quality, source, program, first_seen, last_seen, count)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, 1)
         ON CONFLICT(signature) DO UPDATE SET last_seen = excluded.last_seen, count = count + 1",
        params![
            signature.key,
            signature.summary,
            format!("{:?}", signature.quality),
            crash.source,
            crash.program,
            crash.time
        ],
    )?;
    let mut group = tx.query_row(
        "SELECT id, last_notified, last_notified_version, last_burst_notified
         FROM crash_groups WHERE signature = ?1",
        [&signature.key],
        |r| {
            Ok(CrashGroup {
                id: r.get(0)?,
                last_notified: r.get(1)?,
                version: None,
                last_notified_version: r.get(2)?,
                last_burst_notified: r.get(3)?,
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
            crash.program,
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

const SCHEMA_PATCH_ORDER: &str = r#"
ALTER TABLE patches ADD COLUMN patch_order INTEGER NOT NULL DEFAULT 0;
UPDATE patches SET patch_order = created WHERE patch_order = 0;
"#;

pub fn open() -> Result<Connection> {
    open_at(&crate::paths::db_path())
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

#[derive(Debug, Clone, Default)]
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

pub fn recent_crashes(conn: &Connection, limit: u32) -> Result<Vec<Crash>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {CRASH_COLS} FROM crashes ORDER BY time DESC, id DESC LIMIT ?1"
    ))?;
    let rows = stmt.query_map([limit], row_to_crash)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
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

#[derive(Debug, Clone)]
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

pub fn crash_recurrence(
    conn: &Connection,
    crash: &Crash,
) -> Result<(u64, Option<i64>, Option<i64>)> {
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

#[derive(Debug, Clone)]
pub struct PatchRow {
    pub id: String,
    pub package: String,
    pub kind: PatchKind,
    pub status: PatchStatus,
    pub created: i64,
    pub order: i64,
    pub crash_id: Option<i64>,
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

pub fn get_patch(conn: &Connection, id: &str) -> Result<Option<PatchRow>> {
    Ok(conn
        .query_row(
            "SELECT id, package, kind, status, created, crash_id, patch_order FROM patches WHERE id = ?1",
            [id],
            |r| {
                Ok(PatchRow {
                    id: r.get(0)?,
                    package: r.get(1)?,
                    kind: r.get(2)?,
                    status: r.get(3)?,
                    created: r.get(4)?,
                    crash_id: r.get(5)?,
                    order: r.get(6)?,
                })
            },
        )
        .optional()?)
}

pub fn list_patches(conn: &Connection) -> Result<Vec<PatchRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, package, kind, status, created, crash_id, patch_order FROM patches ORDER BY package, CASE WHEN kind = 'override' THEN 0 ELSE 1 END, patch_order, created, id",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(PatchRow {
            id: r.get(0)?,
            package: r.get(1)?,
            kind: r.get(2)?,
            status: r.get(3)?,
            created: r.get(4)?,
            crash_id: r.get(5)?,
            order: r.get(6)?,
        })
    })?;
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

#[derive(Debug, Clone)]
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

pub fn print_crashes(limit: u32) -> Result<()> {
    let conn = open()?;
    let crashes = recent_crashes(&conn, limit)?;
    let mut stmt = conn.prepare(
        "SELECT c.id, g.count FROM crashes c JOIN crash_groups g ON g.id = c.group_id
         ORDER BY c.time DESC, c.id DESC LIMIT ?1",
    )?;
    let group_counts = stmt
        .query_map([limit], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?
        .collect::<rusqlite::Result<std::collections::HashMap<_, _>>>()?;
    if crashes.is_empty() {
        println!("No crashes recorded.");
        return Ok(());
    }
    println!(
        "{:>5}  {:<20}  {:<9}  {:<24}  {:<10}  {:<6}  PACKAGE",
        "ID", "TIME", "SOURCE", "PROGRAM", "REASON", "GROUP"
    );
    for c in crashes {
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
            format!("×{}", group_counts.get(&c.id).copied().unwrap_or(1)),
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
}
