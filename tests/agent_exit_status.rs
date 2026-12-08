use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

struct Fixture {
    root: tempfile::TempDir,
}

impl Fixture {
    fn new(terminal: bool) -> Self {
        let fixture = Self {
            root: tempfile::tempdir().unwrap(),
        };
        let root = fixture.root.path();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("mend/config")).unwrap();
        // Exercise scoped argv construction without touching the user's session.
        executable(
            &root.join("bin/systemd-run"),
            "while [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"",
        );
        executable(
            &root.join("bin/xdg-terminal-exec"),
            "printf launched > \"$FIXTURE_ROOT/terminal-ran\"\nexec \"$@\"",
        );
        executable(
            &root.join("agent"),
            r#"case "$MODE" in
  success) /bin/sed 's/"inconclusive"/"diagnosed"/' diagnosis.example.json > diagnosis.json ;;
  invalid) printf '{}' > diagnosis.json ;;
  exit) exit 42 ;;
  signal) /bin/cp diagnosis.example.json diagnosis.json; kill -KILL $$ ;;
  fix) test -f diagnosis.json && printf '%s' "$2" > fix-ran ;;
  async) printf ready > "$FIXTURE_ROOT/ready"
         while [ ! -f "$FIXTURE_ROOT/release" ]; do /bin/sleep 0.01; done
         /bin/cp diagnosis.example.json diagnosis.json
         printf done > "$FIXTURE_ROOT/done" ;;
esac"#,
        );
        std::fs::write(
            root.join("mend/config/agents.toml"),
            format!(
                "default = \"fixture\"\n[agents.fixture]\ncmd = [{:?}, \"{{dir}}\", \"{{prompt}}\"]\nterminal = {terminal}\n",
                root.join("agent").to_str().unwrap()
            ),
        )
        .unwrap();
        assert_eq!(
            fixture.run(&["run", "/bin/false"], "").status.code(),
            Some(1)
        );
        fixture
    }

    fn command(&self, args: &[&str], mode: &str) -> Command {
        let root = self.root.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_mend"));
        command
            .args(args)
            .env("MEND_HOME", root.join("mend"))
            .env("MEND_NO_NOTIFY", "1")
            .env("MEND_SYSTEM_DIR", root.join("system"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CACHE_HOME", root.join("cache"))
            .env("XDG_STATE_HOME", root.join("state"))
            .env("PATH", root.join("bin"))
            .env("FIXTURE_ROOT", root)
            .env("MODE", mode)
            .stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str], mode: &str) -> Output {
        self.command(args, mode).output().unwrap()
    }

    fn bundle(&self) -> std::path::PathBuf {
        self.root.path().join("mend/data/bundles/1")
    }

    fn status(&self) -> String {
        let output = self.run(&["diagnoses", "1"], "");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    }
}

fn executable(path: &Path, body: &str) {
    std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn waited_failure_rejects_stale_and_partial_diagnoses() {
    let fixture = Fixture::new(false);
    assert!(
        fixture
            .run(&["debug", "1", "--wait"], "success")
            .status
            .success()
    );
    assert!(fixture.status().contains("Status: diagnosed"));

    let output = fixture.run(&["debug", "1", "--wait"], "exit");
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("exit status: 42"));
    assert!(fixture.status().contains("Status: agent-failed"));
    assert!(!fixture.bundle().join("diagnosis.json").exists());

    let output = fixture.run(&["debug", "1", "--wait"], "signal");
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("signal: 9"));
    assert!(fixture.status().contains("Status: agent-failed"));
    assert!(!fixture.bundle().join("diagnosis.json").exists());
    assert!(fixture.bundle().join("diagnosis.failed.json").is_file());
    assert!(
        !fixture
            .run(&["debug", "1", "--fix", "--wait"], "fix")
            .status
            .success()
    );
    assert!(!fixture.bundle().join("fix-ran").exists());
}

#[test]
fn success_preserves_validation_and_fix_handoff() {
    let fixture = Fixture::new(false);
    assert!(
        fixture
            .run(&["debug", "1", "--wait"], "success")
            .status
            .success()
    );
    assert!(
        fixture
            .run(&["debug", "1", "--fix", "--wait"], "fix")
            .status
            .success()
    );
    assert!(
        std::fs::read_to_string(fixture.bundle().join("fix-ran"))
            .unwrap()
            .contains("fix instructions")
    );
    let diagnosis = std::fs::read(fixture.bundle().join("diagnosis.json")).unwrap();
    let output = fixture.run(&["debug", "1", "--fix", "--wait"], "exit");
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read(fixture.bundle().join("diagnosis.json")).unwrap(),
        diagnosis
    );
    assert!(
        fixture
            .run(&["debug", "1", "--wait"], "invalid")
            .status
            .success()
    );
    assert!(fixture.status().contains("Status: invalid-result"));
}

#[test]
fn waited_terminal_failure_is_reported() {
    let fixture = Fixture::new(true);
    let output = fixture.run(&["debug", "1", "--wait"], "exit");
    assert!(!output.status.success(), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("terminal for agent fixture failed (exit status: 42)"),
        "{error}"
    );
    assert!(fixture.root.path().join("terminal-ran").is_file());
    assert!(fixture.status().contains("Status: agent-failed"));
}

#[test]
fn asynchronous_launch_returns_before_agent_finishes() {
    let fixture = Fixture::new(false);
    // Don't capture pipes inherited by the background child: output() waits
    // for EOF even after mend exits.
    let mut child = fixture
        .command(&["debug", "1"], "async")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if std::time::Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    // Always release the fixture, including when mend incorrectly waits.
    std::fs::write(fixture.root.path().join("release"), "").unwrap();
    assert!(
        status.is_some_and(|s| s.success()),
        "asynchronous launch waited"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !fixture.root.path().join("done").exists() {
        assert!(std::time::Instant::now() < deadline, "agent did not finish");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let report = fixture.run(&["report", "1"], "");
    assert!(report.status.success(), "{report:?}");
    let report_md = String::from_utf8(report.stdout).unwrap();
    assert!(
        report_md.contains("- **Status**: `inconclusive`"),
        "{report_md}"
    );
    assert!(
        report_md.contains("Cause remains uncertain from the available evidence."),
        "{report_md}"
    );
    assert!(fixture.status().contains("Status: inconclusive"));
}
