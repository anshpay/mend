use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Fixture {
    root: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        for dir in ["bin", "home", "config", "data", "cache", "runtime"] {
            std::fs::create_dir(root.path().join(dir)).unwrap();
        }
        for name in [
            "omarchy-notification-send",
            "omarchy-notification-wait",
            "notify-send",
        ] {
            let path = root.path().join("bin").join(name);
            std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self { root }
    }

    fn command(&self, state: &Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_mend"));
        let root = self.root.path();
        command
            .env("HOME", root.join("home"))
            .env("MEND_HOME", state)
            .env("MEND_NO_NOTIFY", "1")
            .env("MEND_SYSTEM_DIR", root.join("system"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CACHE_HOME", root.join("cache"))
            .env("XDG_STATE_HOME", root.join("state"))
            .env("XDG_RUNTIME_DIR", root.join("runtime"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", root.join("bin").display()),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn crash(&self, state: &Path, code: i32) -> Child {
        self.command(state)
            .args([
                "run",
                "/bin/sh",
                "-c",
                &format!("echo fixture-{code} >&2; exit {code}"),
            ])
            .spawn()
            .unwrap()
    }

    fn state(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }
}

fn finish(mut child: Child) -> Output {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let output = child.wait_with_output().unwrap();
            panic!(
                "mend timed out: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn assert_exit(output: Output, code: i32) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn first_use_waits_for_a_competing_database_initializer() {
    let fixture = Fixture::new();
    let state = fixture.state("locked");
    std::fs::create_dir_all(state.join("data")).unwrap();
    let blocker = rusqlite::Connection::open(state.join("data/mend.db")).unwrap();
    // A rollback-journal writer prevents the WAL transition. SQLite can return
    // BUSY here without calling its busy handler, even with busy_timeout set.
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let mut child = fixture.crash(&state, 11);
    std::thread::sleep(Duration::from_millis(300));
    let early_exit = child.try_wait().unwrap();
    blocker.execute_batch("ROLLBACK").unwrap();
    let output = finish(child);
    assert!(
        early_exit.is_none(),
        "mend exited during initialization contention: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_exit(output, 11);
    let db = rusqlite::Connection::open(state.join("data/mend.db")).unwrap();
    assert_eq!(
        db.query_row("SELECT exit_code FROM crashes", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        11
    );
}

#[test]
fn concurrent_crashes_preserve_rows_and_exit_codes_on_fresh_and_existing_databases() {
    let fixture = Fixture::new();
    for trial in 0..24 {
        let state = fixture.state(&format!("trial-{trial}"));
        for expected_count in [2, 4] {
            let first = fixture.crash(&state, 11);
            let second = fixture.crash(&state, 12);
            assert_exit(finish(first), 11);
            assert_exit(finish(second), 12);
            let db = rusqlite::Connection::open(state.join("data/mend.db")).unwrap();
            let rows: i64 = db
                .query_row("SELECT COUNT(*) FROM crashes", [], |r| r.get(0))
                .unwrap();
            assert_eq!(rows, expected_count, "trial {trial}");
            let counts: i64 = db
                .query_row("SELECT SUM(count) FROM crash_groups", [], |r| r.get(0))
                .unwrap();
            assert_eq!(counts, expected_count, "trial {trial}");
        }
    }
}

#[test]
fn persistent_initialization_contention_returns_an_error() {
    let fixture = Fixture::new();
    let state = fixture.state("persistent-lock");
    std::fs::create_dir_all(state.join("data")).unwrap();
    let blocker = rusqlite::Connection::open(state.join("data/mend.db")).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let started = Instant::now();
    let output = finish(fixture.crash(&state, 11));
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("enable WAL journal mode"), "{stderr}");
    assert!(stderr.contains("database is locked"), "{stderr}");
    assert!(started.elapsed() >= Duration::from_secs(4));
    assert!(started.elapsed() < Duration::from_secs(10));
}
