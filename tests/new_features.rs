use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

struct TestEnv {
    root: tempfile::TempDir,
    path_env: std::ffi::OsString,
}

impl TestEnv {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        for dir in ["bin", "home", "config", "data", "cache", "state", "runtime"] {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        // Stub desktop notifiers and systemd-run so tests stay isolated from
        // the host desktop session and systemd user bus.
        for name in [
            "notify-send",
            "omarchy-notification-send",
            "omarchy-notification-wait",
        ] {
            write_executable(&root.path().join("bin").join(name), "exit 0");
        }
        write_executable(
            &root.path().join("bin/systemd-run"),
            "while [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"",
        );
        let path_env = std::env::join_paths(std::iter::once(root.path().join("bin")).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ))
        .unwrap();
        Self { root, path_env }
    }

    fn mend_home(&self) -> PathBuf {
        self.root.path().join("mend")
    }

    fn data_dir(&self) -> PathBuf {
        self.mend_home().join("data")
    }

    fn config_dir(&self) -> PathBuf {
        self.mend_home().join("config")
    }

    fn command(&self, args: &[&str]) -> Command {
        let root = self.root.path();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mend"));
        cmd.args(args)
            .env("HOME", root.join("home"))
            .env("MEND_HOME", self.mend_home())
            .env("MEND_NO_NOTIFY", "1")
            .env("MEND_SYSTEM_DIR", root.join("system"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CACHE_HOME", root.join("cache"))
            .env("XDG_STATE_HOME", root.join("state"))
            .env("XDG_RUNTIME_DIR", root.join("runtime"))
            .env("PATH", &self.path_env)
            .stdin(Stdio::null());
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn run_ok(&self, args: &[&str]) -> Output {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "mend {:?} failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        out
    }

    fn install_mock_agent(&self, name: &str, body: &str) -> PathBuf {
        let script = self.root.path().join(format!("agent-{name}.sh"));
        write_executable(&script, body);
        fs::create_dir_all(self.config_dir()).unwrap();
        fs::write(
            self.config_dir().join("agents.toml"),
            format!(
                "default = {name:?}\n[agents.{name}]\ncmd = [{:?}, \"{{dir}}\", \"{{prompt}}\"]\nterminal = false\n",
                script.to_str().unwrap()
            ),
        )
        .unwrap();
        script
    }
}

fn write_executable(path: &Path, body: &str) {
    let content = format!("#!/bin/sh\n{body}\n");
    // Write the script in a separate child process and wait for it to exit so
    // the parallel test process never holds a writable fd to an executable
    // across another thread's fork() (avoiding intermittent ETXTBSY).
    let status = Command::new("/bin/sh")
        .args([
            "-c",
            "printf '%s' \"$1\" > \"$2\" && chmod 755 \"$2\"",
            "sh",
            &content,
        ])
        .arg(path)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "failed to write executable fixture {}: {status:?}",
        path.display()
    );
}

fn find_shell(name: &str) -> Option<PathBuf> {
    let is_executable = |p: &Path| {
        fs::metadata(p).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
    };
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
    }
    for dir in ["/usr/bin", "/bin"] {
        let candidate = Path::new(dir).join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn assert_shell_syntax(shell_path: &Path, script: &str) {
    let mut child = Command::new(shell_path)
        .arg("-n")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    drop(child.stdin.take());
    let check = child.wait_with_output().unwrap();
    assert!(
        check.status.success(),
        "{} -n rejected completions:\n{}",
        shell_path.display(),
        String::from_utf8_lossy(&check.stderr)
    );
}

fn set_mtime_ago(path: &Path, age: Duration) {
    let target = SystemTime::now()
        .checked_sub(age)
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap();
    let ts = libc::timespec {
        tv_sec: target.as_secs() as libc::time_t,
        tv_nsec: target.subsec_nanos() as libc::c_long,
    };
    let times = [ts, ts];
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: c_path is NUL-terminated and times has two valid timespecs.
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    assert_eq!(rc, 0, "utimensat failed for {}", path.display());
}

#[test]
fn doctor_json_and_text_output_all_checks() {
    let env = TestEnv::new();

    let json_out = env.run_ok(&["doctor", "--json"]);
    let checks: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    let arr = checks.as_array().unwrap();
    assert_eq!(arr.len(), 12);

    let names: Vec<&str> = arr.iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "binary",
            "package_backends",
            "daemon",
            "package_hook",
            "tools",
            "debuginfod",
            "notifier",
            "terminal",
            "agents",
            "database",
            "work_dir",
            "patched_files",
        ]
    );
    for check in arr {
        assert!(matches!(
            check["status"].as_str(),
            Some("ok" | "warn" | "fail")
        ));
        assert!(!check["detail"].as_str().unwrap().is_empty());
    }

    let text_out = env.run_ok(&["doctor"]);
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(text.contains("STATUS"));
    assert!(text.contains("database"));
    assert!(text.contains("patched_files"));
    // Doctor on a fresh MEND_HOME must remain read-only and never create mend.db.
    assert!(!env.data_dir().join("mend.db").exists());

    // Invalid agents.toml triggers a genuine "fail" check -> non-zero exit code 1.
    fs::create_dir_all(env.config_dir()).unwrap();
    fs::write(env.config_dir().join("agents.toml"), "default = [broken").unwrap();
    let fail_out = env.run(&["doctor", "--json"]);
    assert_eq!(fail_out.status.code(), Some(1));
    let fail_checks: Value = serde_json::from_slice(&fail_out.stdout).unwrap();
    let agents_check = fail_checks
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "agents")
        .unwrap();
    assert_eq!(agents_check["status"], "fail");
}

#[test]
fn gc_dry_run_and_actual_clean_stale_artifacts() {
    let env = TestEnv::new();
    let data = env.data_dir();
    let old_40d = Duration::from_secs(40 * 86_400);
    let old_2h = Duration::from_secs(2 * 3_600);
    let old_26h = Duration::from_secs(26 * 3_600);

    let old_work = data.join("work/stale-dir");
    fs::create_dir_all(&old_work).unwrap();
    fs::write(old_work.join("tmp.bin"), vec![1u8; 64]).unwrap();
    set_mtime_ago(&old_work, old_2h);

    let fresh_work = data.join("work/active-dir");
    fs::create_dir_all(&fresh_work).unwrap();
    fs::write(fresh_work.join("tmp.bin"), vec![2u8; 32]).unwrap();

    let old_bundle = data.join("bundles/1");
    fs::create_dir_all(&old_bundle).unwrap();
    let old_bundle_file = old_bundle.join("crash.md");
    fs::write(&old_bundle_file, vec![b'a'; 128]).unwrap();
    set_mtime_ago(&old_bundle_file, old_40d);
    set_mtime_ago(&old_bundle, old_40d);

    // An old bundle dir with a recently updated diagnosis must NOT be removed.
    let active_old_bundle = data.join("bundles/3");
    fs::create_dir_all(&active_old_bundle).unwrap();
    fs::write(active_old_bundle.join("diagnosis.json"), b"{}").unwrap();
    set_mtime_ago(&active_old_bundle, old_40d);

    let fresh_bundle = data.join("bundles/2");
    fs::create_dir_all(&fresh_bundle).unwrap();
    fs::write(fresh_bundle.join("crash.md"), vec![b'b'; 48]).unwrap();

    fs::create_dir_all(data.join("stderr")).unwrap();
    let old_stderr = data.join("stderr/old.log");
    fs::write(&old_stderr, vec![b'e'; 96]).unwrap();
    set_mtime_ago(&old_stderr, old_40d);

    let sym_dir = data.join("cache/symbols/libdemo.so/1234");
    fs::create_dir_all(&sym_dir).unwrap();
    let expired_miss = sym_dir.join("libdemo.so.sym.miss");
    fs::write(&expired_miss, b"miss").unwrap();
    set_mtime_ago(&expired_miss, old_26h);

    fs::create_dir_all(data.join("backups")).unwrap();
    let orphan_backup = data.join("backups/deadbeef");
    fs::write(&orphan_backup, vec![b'z'; 100]).unwrap();
    set_mtime_ago(&orphan_backup, old_40d);

    // Dry run reports counts without deleting anything.
    let dry_out = env.run_ok(&["gc", "--days", "30", "--dry-run", "--json"]);
    let dry: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["work_dirs_removed"], 1);
    assert_eq!(dry["bundles_removed"], 1);
    assert_eq!(dry["stderr_removed"], 1);
    assert_eq!(dry["symbol_misses_removed"], 1);
    assert_eq!(dry["backups_removed"], 1);
    assert_eq!(dry["bytes_reclaimed"], 64 + 128 + 96 + 4 + 100);
    assert!(old_work.exists());
    assert!(old_bundle.exists());
    assert!(old_stderr.exists());
    assert!(expired_miss.exists());
    assert!(orphan_backup.exists());

    // Actual GC removes stale items while keeping fresh entries.
    let gc_out = env.run_ok(&["gc", "--days", "30", "--json"]);
    let real: Value = serde_json::from_slice(&gc_out.stdout).unwrap();
    assert_eq!(real["dry_run"], false);
    assert_eq!(real["work_dirs_removed"], 1);
    assert_eq!(real["bundles_removed"], 1);
    assert_eq!(real["stderr_removed"], 1);
    assert_eq!(real["symbol_misses_removed"], 1);
    assert_eq!(real["backups_removed"], 1);
    assert!(!old_work.exists());
    assert!(!old_bundle.exists());
    assert!(!old_stderr.exists());
    assert!(!expired_miss.exists());
    assert!(!orphan_backup.exists());
    assert!(fresh_work.exists());
    assert!(fresh_bundle.exists());
    assert!(active_old_bundle.exists());

    // Second run is a no-op.
    let second_out = env.run_ok(&["gc", "--json"]);
    let second: Value = serde_json::from_slice(&second_out.stdout).unwrap();
    assert_eq!(second["bytes_reclaimed"], 0);
}

#[test]
fn crashes_filters_grouped_and_groups_lifecycle() {
    let env = TestEnv::new();

    // Two identical wrapper crashes for /bin/sh and one for /bin/false.
    for _ in 0..2 {
        let out = env.run(&["run", "/bin/sh", "-c", "echo boom >&2; exit 7"]);
        assert_eq!(out.status.code(), Some(7));
    }
    let out = env.run(&["run", "/bin/false"]);
    assert_eq!(out.status.code(), Some(1));

    // All crashes as JSON.
    let all_out = env.run_ok(&["crashes", "--json"]);
    let all: Value = serde_json::from_slice(&all_out.stdout).unwrap();
    assert_eq!(all.as_array().unwrap().len(), 3);

    // Filter by program + source.
    let sh_out = env.run_ok(&[
        "crashes",
        "--program",
        "sh",
        "--source",
        "wrapper",
        "--json",
    ]);
    let sh_crashes: Value = serde_json::from_slice(&sh_out.stdout).unwrap();
    assert_eq!(sh_crashes.as_array().unwrap().len(), 2);
    for row in sh_crashes.as_array().unwrap() {
        assert_eq!(row["program"], "sh");
        assert_eq!(row["source"], "wrapper");
    }

    // Filter by non-matching source returns empty list.
    let core_out = env.run_ok(&["crashes", "--source", "coredump", "--json"]);
    let core_crashes: Value = serde_json::from_slice(&core_out.stdout).unwrap();
    assert!(core_crashes.as_array().unwrap().is_empty());

    // Grouped view via `crashes --grouped --json` + `--source` filtering.
    let grouped_out = env.run_ok(&["crashes", "--grouped", "--json"]);
    let grouped: Value = serde_json::from_slice(&grouped_out.stdout).unwrap();
    let groups = grouped.as_array().unwrap();
    assert_eq!(groups.len(), 2);
    let sh_group = groups.iter().find(|g| g["program"] == "sh").unwrap();
    assert_eq!(sh_group["count"], 2);
    assert_eq!(sh_group["status"], "open");
    let group_id = sh_group["id"].as_i64().unwrap().to_string();

    let grouped_wrapper_out =
        env.run_ok(&["crashes", "--grouped", "--source", "wrapper", "--json"]);
    let grouped_wrapper: Value = serde_json::from_slice(&grouped_wrapper_out.stdout).unwrap();
    assert_eq!(grouped_wrapper.as_array().unwrap().len(), 2);

    let grouped_coredump_out =
        env.run_ok(&["crashes", "--grouped", "--source", "coredump", "--json"]);
    let grouped_coredump: Value = serde_json::from_slice(&grouped_coredump_out.stdout).unwrap();
    assert!(grouped_coredump.as_array().unwrap().is_empty());

    // Groups list / mute / unmute / resolve lifecycle (including --source filter).
    let list_out = env.run_ok(&[
        "groups",
        "list",
        "--program",
        "sh",
        "--source",
        "wrapper",
        "--json",
    ]);
    let listed: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);

    let list_other_src = env.run_ok(&["groups", "list", "--source", "coredump", "--json"]);
    let listed_other: Value = serde_json::from_slice(&list_other_src.stdout).unwrap();
    assert!(listed_other.as_array().unwrap().is_empty());

    env.run_ok(&["groups", "mute", &group_id]);
    let muted_out = env.run_ok(&["groups", "list", "--status", "muted", "--json"]);
    let muted: Value = serde_json::from_slice(&muted_out.stdout).unwrap();
    assert_eq!(muted.as_array().unwrap().len(), 1);
    assert_eq!(muted[0]["id"], sh_group["id"]);
    assert_eq!(muted[0]["status"], "muted");

    env.run_ok(&["groups", "unmute", &group_id]);
    let open_out = env.run_ok(&[
        "groups",
        "list",
        "--status",
        "open",
        "--program",
        "sh",
        "--json",
    ]);
    let open: Value = serde_json::from_slice(&open_out.stdout).unwrap();
    assert_eq!(open.as_array().unwrap().len(), 1);
    assert_eq!(open[0]["status"], "open");

    env.run_ok(&["groups", "resolve", &group_id]);
    let resolved_out = env.run_ok(&["groups", "list", "--status", "resolved", "--json"]);
    let resolved: Value = serde_json::from_slice(&resolved_out.stdout).unwrap();
    assert_eq!(resolved.as_array().unwrap().len(), 1);
    assert_eq!(resolved[0]["status"], "resolved");

    // Nonexistent group returns an error.
    let missing = env.run(&["groups", "mute", "99999"]);
    assert!(!missing.status.success());
}

#[test]
fn report_and_diagnoses_json_redact_secrets_and_write_file() {
    let env = TestEnv::new();
    env.install_mock_agent(
        "diag",
        r#"cat > diagnosis.json <<'EOF'
{
  "schema_version": 1,
  "classification": "config_error",
  "status": "diagnosed",
  "summary": "Failed with API_KEY=supersecretvalue123",
  "root_cause": {
    "statement": "Crash triggered when token=ghp_1234567890abcdef1234 was rejected",
    "confidence": 0.85,
    "evidence_for": ["Stderr showed exit 2"],
    "evidence_against": [],
    "unknowns": []
  },
  "reproduction": {"status": "reproduced", "details": "Run script with empty config"},
  "recurrence": {"status": "first", "count": 1, "first_seen": null, "last_seen": null},
  "data_loss": {"status": "none", "details": ""},
  "checks": [],
  "fix": {"ladder_level": "file_patch", "intent": "Handle empty config", "target": "demo.sh", "verification": []},
  "limitations": []
}
EOF"#,
    );

    let crash_out = env.run(&[
        "run",
        "/bin/sh",
        "-c",
        "echo 'Fatal: password=hunter2 token=ghp_1234567890abcdef1234' >&2; exit 2",
    ]);
    assert_eq!(crash_out.status.code(), Some(2));

    env.run_ok(&["debug", "1", "--wait"]);

    // Verify `mend diagnoses 1 --json`.
    let diag_out = env.run_ok(&["diagnoses", "1", "--json"]);
    let diag: Value = serde_json::from_slice(&diag_out.stdout).unwrap();
    assert_eq!(diag["crash_id"], 1);
    assert_eq!(diag["status"], "diagnosed");
    assert_eq!(diag["classification"], "config_error");

    // Report to stdout.
    let report_out = env.run_ok(&["report", "1"]);
    let md = String::from_utf8(report_out.stdout).unwrap();
    assert!(md.starts_with("# Bug report: sh (exit 2)\n"));
    assert!(md.contains("## Environment"));
    assert!(md.contains("## Diagnosis"));
    assert!(md.contains("## Backtrace / Traceback"));
    assert!(md.contains("## Proposed / Applied Fix"));
    assert!(md.contains("[REDACTED]"));
    for secret in ["supersecretvalue123", "ghp_1234567890abcdef1234", "hunter2"] {
        assert!(!md.contains(secret), "secret {secret:?} leaked:\n{md}");
    }

    // Report to output file matches stdout.
    let out_file = env.root.path().join("upstream-report.md");
    env.run_ok(&["report", "1", "-o", out_file.to_str().unwrap()]);
    assert_eq!(fs::read_to_string(&out_file).unwrap(), md);
}

#[test]
fn mcp_server_handles_initialize_tools_list_and_tools_call_over_stdio() {
    let env = TestEnv::new();

    // Seed one crash so tools return live records.
    let out = env.run(&["run", "/bin/false"]);
    assert_eq!(out.status.code(), Some(1));

    let mut child = env
        .command(&["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let requests = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "0.1"}
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "list_crashes", "arguments": {"limit": 10}}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "get_crash", "arguments": {"id": 1}}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "list_groups", "arguments": {}}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "doctor", "arguments": {}}
        }),
    ];

    {
        let stdin = child.stdin.as_mut().unwrap();
        for req in &requests {
            writeln!(stdin, "{}", serde_json::to_string(req).unwrap()).unwrap();
        }
        stdin.flush().unwrap();
    }
    drop(child.stdin.take());

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "mcp failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).unwrap();
    let responses: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    // Notification produces no response -> 6 responses total.
    assert_eq!(responses.len(), 6, "stdout:\n{stdout}");

    // 1: initialize
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "mend");

    // 2: tools/list
    assert_eq!(responses[1]["id"], 2);
    let tool_names: Vec<&str> = responses[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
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

    // 3: list_crashes
    assert_eq!(responses[2]["id"], 3);
    assert_eq!(responses[2]["result"]["isError"], false);
    let crashes: Value = serde_json::from_str(
        responses[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(crashes.as_array().unwrap().len(), 1);
    assert_eq!(crashes[0]["program"], "false");

    // 4: get_crash
    assert_eq!(responses[3]["id"], 4);
    assert_eq!(responses[3]["result"]["isError"], false);
    let crash_detail: Value = serde_json::from_str(
        responses[3]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(crash_detail["crash"]["id"], 1);

    // 5: list_groups
    assert_eq!(responses[4]["id"], 5);
    assert_eq!(responses[4]["result"]["isError"], false);
    let groups: Value = serde_json::from_str(
        responses[4]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(groups.as_array().unwrap().len(), 1);

    // 6: doctor
    assert_eq!(responses[5]["id"], 6);
    assert_eq!(responses[5]["result"]["isError"], false);
    let doctor_checks: Value = serde_json::from_str(
        responses[5]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(doctor_checks.as_array().unwrap().len(), 12);
}

#[test]
fn completions_generate_valid_scripts_for_bash_zsh_and_fish() {
    let env = TestEnv::new();

    let bash = String::from_utf8(env.run_ok(&["completions", "bash"]).stdout).unwrap();
    assert!(bash.contains("_mend()"));
    assert!(bash.contains("complete -F _mend"));
    for sub in ["tweak", "doctor", "gc", "report", "mcp", "groups", "patch"] {
        assert!(bash.contains(sub), "bash missing {sub}");
    }
    assert!(!bash.contains("privileged-apply"));

    // Verify generated bash script parses cleanly and completes space & equals forms.
    if let Some(bash_bin) = find_shell("bash") {
        assert_shell_syntax(&bash_bin, &bash);

        let script_path = env.root.path().join("mend.bash");
        fs::write(&script_path, &bash).unwrap();
        let behavior = Command::new(&bash_bin)
            .env_remove("BASH_ENV")
            .arg("-c")
            .arg(
                r#"source "$1"
COMP_WORDS=(mend crashes --source co); COMP_CWORD=3; _mend; printf 'space:%s\n' "${COMPREPLY[*]}"
COMP_WORDS=(mend crashes --source=co); COMP_CWORD=2; _mend; printf 'eq:%s\n' "${COMPREPLY[*]}"
COMP_WORDS=(mend groups list --status=); COMP_CWORD=3; _mend; printf 'eq_empty:%s\n' "${COMPREPLY[*]}"
COMP_WORDS=(mend groups list --status = m); COMP_CWORD=5; _mend; printf 'split_eq:%s\n' "${COMPREPLY[*]}"
COMP_WORDS=(mend crashes --source =); COMP_CWORD=3; _mend; printf 'split_eq_empty:%s\n' "${COMPREPLY[*]}"
"#,
            )
            .arg("bash")
            .arg(&script_path)
            .output()
            .unwrap();
        assert!(
            behavior.status.success(),
            "bash completion behavior test failed:\n{}",
            String::from_utf8_lossy(&behavior.stderr)
        );
        let out = String::from_utf8(behavior.stdout).unwrap();
        assert!(out.contains("space:coredump\n"), "{out}");
        assert!(out.contains("eq:--source=coredump\n"), "{out}");
        assert!(
            out.contains("eq_empty:--status=open --status=muted --status=resolved\n"),
            "{out}"
        );
        assert!(out.contains("split_eq:muted\n"), "{out}");
        assert!(out.contains("split_eq_empty:=coredump "), "{out}");
    }

    let zsh = String::from_utf8(env.run_ok(&["completions", "zsh"]).stdout).unwrap();
    assert!(zsh.starts_with("#compdef mend\n"));
    assert!(zsh.contains("_mend_patch()"));
    assert!(zsh.contains("_mend_groups()"));
    assert!(zsh.contains("_mend_tweak()"));
    assert!(zsh.contains("'*--file="));
    assert!(zsh.contains("'*--env="));
    assert!(zsh.contains("'*--flag="));
    assert!(zsh.contains("'*--pkgs="));
    assert!(zsh.contains("'--days=[Remove crash artifacts and unreferenced backups older than this many days]:value:'"));
    assert!(zsh.contains("'--limit=[Maximum number of rows]:value:'"));
    assert!(zsh.contains("'--output=[Write report to file instead of stdout]:value:_files'"));
    assert!(zsh.contains("'2:out:_files'"));
    assert!(zsh.contains("'1:path:_files'"));
    assert!(zsh.contains("'*:targets:_files'"));
    assert!(!zsh.contains("privileged-apply"));
    assert!(!zsh.contains("--plan"));
    assert!(!zsh.contains("--record"));

    if let Some(zsh_bin) = find_shell("zsh") {
        assert_shell_syntax(&zsh_bin, &zsh);
    }

    let fish = String::from_utf8(env.run_ok(&["completions", "fish"]).stdout).unwrap();
    assert!(fish.contains("function __mend_using_subcommand"));
    assert!(fish.contains("complete -c mend"));
    assert!(fish.contains("-n '__mend_using_subcommand --exact patch'"));
    assert!(fish.contains("-n '__mend_using_subcommand patch list' -l json"));
    assert!(fish.contains("-n '__mend_using_subcommand --exact groups'"));
    assert!(fish.contains("-a 'tweak'"));
    assert!(fish.contains(
        "-n '__mend_using_subcommand --exact --positional completions' -a 'bash zsh fish'"
    ));
    assert!(!fish.contains("__fish_seen_subcommand_from"));
    assert!(!fish.contains("privileged-apply"));
    assert!(!fish.contains(" -l plan"));
    assert!(!fish.contains(" -l record"));

    if let Some(fish_bin) = find_shell("fish") {
        assert_shell_syntax(&fish_bin, &fish);

        let script_path = env.root.path().join("mend.fish");
        fs::write(&script_path, &fish).unwrap();
        let behavior = Command::new(&fish_bin)
            .arg("--no-config")
            .arg("-c")
            .arg(
                r#"source $argv[1]
echo "PATCH_LIST:"
complete -C "mend patch list --"
echo "PATCH_SHOW_LIST:"
complete -C "mend patch show list --"
echo "GROUPS_MUTE_LIST:"
complete -C "mend groups mute list --"
echo "COMPLETIONS_ARG:"
complete -C "mend completions "
echo "COMPLETIONS_AFTER:"
complete -C "mend completions bash "
echo "RUN_BEFORE_DD:"
complete -C "mend run --he"
echo "RUN_AFTER_DD:"
complete -C "mend run -- printf --he"
echo "LAUNCH_BEFORE_DD:"
complete -C "mend launch --la"
echo "LAUNCH_AFTER_DD:"
complete -C "mend launch -- printf --la"
echo "COMPLETIONS_AFTER_DD:"
complete -C "mend completions -- "
echo "COMPLETIONS_AFTER_DD_DONE:"
complete -C "mend completions -- bash "
echo "SUBCMD_AFTER_DD:"
complete -C "mend -- pa"
complete -c mend -f -n '__mend_using_subcommand run' -a '__mend_run_opt_probe__'
echo "RUN_HELPER_BEFORE_DD:"
complete -C "mend run __mend_run_opt_"
echo "RUN_HELPER_AFTER_DD:"
complete -C "mend run -- printf __mend_run_opt_"
"#,
            )
            .arg(&script_path)
            .env("HOME", env.root.path().join("home"))
            .env("XDG_CONFIG_HOME", env.root.path().join("config"))
            .env("XDG_DATA_HOME", env.root.path().join("data"))
            .output()
            .unwrap();
        assert!(
            behavior.status.success(),
            "fish completion behavior test failed:\n{}",
            String::from_utf8_lossy(&behavior.stderr)
        );
        let out = String::from_utf8(behavior.stdout).unwrap();
        let section = |start: &str, end: Option<&str>| -> &str {
            let after = out.split_once(start).unwrap().1;
            match end {
                Some(e) => after.split_once(e).unwrap().0,
                None => after,
            }
        };
        let patch_list = section("PATCH_LIST:\n", Some("PATCH_SHOW_LIST:\n"));
        assert!(
            patch_list.contains("--json"),
            "expected --json for `mend patch list --`, got:\n{patch_list}"
        );
        let patch_show_list = section("PATCH_SHOW_LIST:\n", Some("GROUPS_MUTE_LIST:\n"));
        assert!(
            !patch_show_list.contains("--json"),
            "must suppress --json for `mend patch show list --`, got:\n{patch_show_list}"
        );
        let groups_mute_list = section("GROUPS_MUTE_LIST:\n", Some("COMPLETIONS_ARG:\n"));
        assert!(
            !groups_mute_list.contains("--json") && !groups_mute_list.contains("--status"),
            "must suppress groups list flags for `mend groups mute list --`, got:\n{groups_mute_list}"
        );
        let completions_arg = section("COMPLETIONS_ARG:\n", Some("COMPLETIONS_AFTER:\n"));
        for shell in ["bash", "zsh", "fish"] {
            assert!(
                completions_arg.lines().any(|l| l.starts_with(shell)),
                "expected {shell} for `mend completions `, got:\n{completions_arg}"
            );
        }
        let completions_after = section("COMPLETIONS_AFTER:\n", Some("RUN_BEFORE_DD:\n"));
        for shell in ["bash", "zsh", "fish"] {
            assert!(
                !completions_after
                    .lines()
                    .any(|l| l == shell || l.starts_with(&format!("{shell}\t"))),
                "must not repeat {shell} after `mend completions bash `, got:\n{completions_after}"
            );
        }
        let run_before_dd = section("RUN_BEFORE_DD:\n", Some("RUN_AFTER_DD:\n"));
        assert!(
            run_before_dd.contains("--help"),
            "expected --help before `--` for `mend run --he`, got:\n{run_before_dd}"
        );
        let run_after_dd = section("RUN_AFTER_DD:\n", Some("LAUNCH_BEFORE_DD:\n"));
        assert!(
            !run_after_dd.contains("--help"),
            "must not suggest Mend --help after `--` for `mend run -- printf --he`, got:\n{run_after_dd}"
        );
        let launch_before_dd = section("LAUNCH_BEFORE_DD:\n", Some("LAUNCH_AFTER_DD:\n"));
        assert!(
            launch_before_dd.contains("--launch-failure-seconds"),
            "expected --launch-failure-seconds before `--`, got:\n{launch_before_dd}"
        );
        let launch_after_dd = section("LAUNCH_AFTER_DD:\n", Some("COMPLETIONS_AFTER_DD:\n"));
        assert!(
            !launch_after_dd.contains("--launch-failure-seconds"),
            "must not suggest Mend flags after `--` for `mend launch -- printf --la`, got:\n{launch_after_dd}"
        );
        let completions_after_dd = section(
            "COMPLETIONS_AFTER_DD:\n",
            Some("COMPLETIONS_AFTER_DD_DONE:\n"),
        );
        for shell in ["bash", "zsh", "fish"] {
            assert!(
                completions_after_dd.lines().any(|l| l.starts_with(shell)),
                "expected positional {shell} after `mend completions -- `, got:\n{completions_after_dd}"
            );
        }
        let completions_after_dd_done =
            section("COMPLETIONS_AFTER_DD_DONE:\n", Some("SUBCMD_AFTER_DD:\n"));
        for shell in ["bash", "zsh", "fish"] {
            assert!(
                !completions_after_dd_done
                    .lines()
                    .any(|l| l == shell || l.starts_with(&format!("{shell}\t"))),
                "must not repeat {shell} after `mend completions -- bash `, got:\n{completions_after_dd_done}"
            );
        }
        let subcmd_after_dd = section("SUBCMD_AFTER_DD:\n", Some("RUN_HELPER_BEFORE_DD:\n"));
        assert!(
            !subcmd_after_dd.lines().any(|l| l.starts_with("patch")),
            "must not suggest subcommand after `mend -- pa`, got:\n{subcmd_after_dd}"
        );
        let run_helper_before_dd =
            section("RUN_HELPER_BEFORE_DD:\n", Some("RUN_HELPER_AFTER_DD:\n"));
        assert!(
            run_helper_before_dd.contains("__mend_run_opt_probe__"),
            "helper must match before `--`, got:\n{run_helper_before_dd}"
        );
        let run_helper_after_dd = section("RUN_HELPER_AFTER_DD:\n", None);
        assert!(
            !run_helper_after_dd.contains("__mend_run_opt_probe__"),
            "helper must reject option rules after `--`, got:\n{run_helper_after_dd}"
        );
    }
}

#[test]
fn tweak_and_patch_lifecycle_diff_list_verify_reapply_export_import_edit_remove() {
    let env = TestEnv::new();
    let pre_solve_copy = env.root.path().join("pre-solve.md");
    let prompt_copy = env.root.path().join("prompt.txt");
    let agent_mode_file = env.root.path().join("agent-mode.txt");
    fs::write(&agent_mode_file, "tweak").unwrap();

    env.install_mock_agent(
        "tweak-agent",
        &format!(
            r#"mode="$(cat "{mode}")"
if [ "$mode" = "tweak" ]; then
    cp "$1/solve.md" "{pre_solve}"
    printf '%s' "$2" > "{prompt}"
    find "$1/edited" -type f -name app.js -exec sed -i 's/banner = true/banner = false/' {{}} +
    printf '\n## Verification\nCheck banner = false.\n' >> "$1/solve.md"
elif [ "$mode" = "edit" ]; then
    find "$1/edited" -type f -name app.js -exec sed -i 's/banner = false/banner = null/' {{}} +
    printf '\nUpdated during edit.\n' >> "$1/solve.md"
fi"#,
            mode = agent_mode_file.display(),
            pre_solve = pre_solve_copy.display(),
            prompt = prompt_copy.display(),
        ),
    );

    let target = env.root.path().join("app.js");
    let original_content = "const banner = true;\nconsole.log('ok');\n";
    fs::write(&target, original_content).unwrap();
    let target_str = target.to_str().unwrap();
    let verify_cmd = format!("grep -q 'banner = false' '{}'", target.display());

    // 1. `mend tweak` creates and applies a patch from user intent without a crash.
    env.run_ok(&[
        "tweak",
        target_str,
        "Hide annoying banner",
        "--verify",
        &verify_cmd,
    ]);
    let patch_id = "local/hide-annoying-banner";
    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        "const banner = false;\nconsole.log('ok');\n"
    );
    assert!(
        fs::read_to_string(&pre_solve_copy)
            .unwrap()
            .contains("## Intent\nHide annoying banner")
    );
    assert!(
        fs::read_to_string(&prompt_copy)
            .unwrap()
            .contains("Hide annoying banner")
    );

    // 2. `mend patch list --json`
    let list_out = env.run_ok(&["patch", "list", "--json"]);
    let patches: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    let arr = patches.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], patch_id);
    assert_eq!(arr[0]["status"], "active");
    assert_eq!(arr[0]["verify_cmd"], verify_cmd);

    // 3. `mend patch diff <id>`
    let diff_out = env.run_ok(&["patch", "diff", patch_id]);
    let diff_text = String::from_utf8(diff_out.stdout).unwrap();
    assert!(diff_text.contains("-const banner = true;"));
    assert!(diff_text.contains("+const banner = false;"));

    // 4. `mend patch verify --run-checks --json` when patched -> patched + pass.
    let verify_out = env.run_ok(&["patch", "verify", "--run-checks", "--json"]);
    let verify: Value = serde_json::from_slice(&verify_out.stdout).unwrap();
    assert_eq!(verify.as_array().unwrap().len(), 1);
    assert_eq!(verify[0]["id"], patch_id);
    assert_eq!(verify[0]["state"], "patched");
    assert_eq!(verify[0]["check_status"], "pass");

    // 5. Simulate package upgrade restoring original file, test `verify` exit code,
    //    `reapply --plan`, `reapply --dry-run`, and `reapply`.
    fs::write(&target, original_content).unwrap();

    // `verify` must exit with code 1 when a target is original/drifted or verify_cmd fails,
    // while still emitting valid JSON.
    let verify_orig_out = env.run(&["patch", "verify", "--run-checks", "--json"]);
    assert_eq!(verify_orig_out.status.code(), Some(1));
    let verify_orig: Value = serde_json::from_slice(&verify_orig_out.stdout).unwrap();
    assert_eq!(verify_orig[0]["state"], "original");
    assert_eq!(verify_orig[0]["check_status"], "fail");

    // `reapply --plan` emits the user plan JSON with diff_utf8 populated.
    let plan_out = env.run_ok(&["reapply", "--plan", "--pkgs", "local"]);
    let plan: Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    let plan_arr = plan.as_array().unwrap();
    assert_eq!(plan_arr.len(), 1);
    assert_eq!(plan_arr[0]["patch_id"], patch_id);
    assert_eq!(plan_arr[0]["already_applied"], false);
    assert_eq!(plan_arr[0]["previously_applied"], true);
    assert!(
        plan_arr[0]["diff_utf8"]
            .as_str()
            .unwrap()
            .contains("+const banner = false;")
    );
    // Filtering by another package returns an empty plan.
    let other_plan_out = env.run_ok(&["reapply", "--plan", "--pkgs", "other-pkg"]);
    let other_plan: Value = serde_json::from_slice(&other_plan_out.stdout).unwrap();
    assert!(other_plan.as_array().unwrap().is_empty());

    let dry_reapply = env.run_ok(&["reapply", "--dry-run"]);
    let dry_text = String::from_utf8(dry_reapply.stdout).unwrap();
    assert!(
        dry_text.contains(&format!("{patch_id}: would-apply")),
        "{dry_text}"
    );
    // Dry run must NOT modify the target file.
    assert_eq!(fs::read_to_string(&target).unwrap(), original_content);

    let real_reapply = env.run_ok(&["reapply"]);
    let real_text = String::from_utf8(real_reapply.stdout).unwrap();
    assert!(
        real_text.contains(&format!("{patch_id}: applied")),
        "{real_text}"
    );
    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        "const banner = false;\nconsole.log('ok');\n"
    );

    // 6. `mend patch export <id> <out>`
    let export_dir = env.root.path().join("exported-banner");
    env.run_ok(&["patch", "export", patch_id, export_dir.to_str().unwrap()]);
    assert!(export_dir.join("solve.md").is_file());
    assert!(export_dir.join("diff").is_file());
    assert!(export_dir.join("meta.toml").is_file());

    // 7. `mend patch remove <id>` rolls back the active target and removes DB + files.
    env.run_ok(&["patch", "remove", patch_id]);
    assert_eq!(fs::read_to_string(&target).unwrap(), original_content);
    let after_rm: Value =
        serde_json::from_slice(&env.run_ok(&["patch", "list", "--json"]).stdout).unwrap();
    assert!(after_rm.as_array().unwrap().is_empty());

    // 8. `mend patch import <dir>` imports in disabled state and strips verify_cmd.
    let import_out = env.run_ok(&["patch", "import", export_dir.to_str().unwrap()]);
    let import_stderr = String::from_utf8(import_out.stderr).unwrap();
    assert!(
        import_stderr.contains("stripped verify_cmd"),
        "expected verify_cmd strip notice in stderr, got:\n{import_stderr}"
    );
    let imported_id = "local/exported-banner";
    let imported_list: Value =
        serde_json::from_slice(&env.run_ok(&["patch", "list", "--json"]).stdout).unwrap();
    assert_eq!(imported_list.as_array().unwrap().len(), 1);
    assert_eq!(imported_list[0]["id"], imported_id);
    assert_eq!(imported_list[0]["status"], "disabled");
    assert!(
        imported_list[0].get("verify_cmd").is_none(),
        "verify_cmd must be stripped on import: {}",
        imported_list[0]
    );
    assert_eq!(fs::read_to_string(&target).unwrap(), original_content);

    // Enabling an imported patch captures a local backup so subsequent rollback succeeds!
    env.run_ok(&["patch", "enable", imported_id]);
    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        "const banner = false;\nconsole.log('ok');\n"
    );
    env.run_ok(&["patch", "rollback", imported_id]);
    assert_eq!(fs::read_to_string(&target).unwrap(), original_content);
    env.run_ok(&["patch", "enable", imported_id]);
    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        "const banner = false;\nconsole.log('ok');\n"
    );

    // 9. `mend patch edit <id>` updates the active patch diff and target.
    fs::write(&agent_mode_file, "edit").unwrap();
    env.run_ok(&["patch", "edit", imported_id]);
    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        "const banner = null;\nconsole.log('ok');\n"
    );
    let edited_diff =
        String::from_utf8(env.run_ok(&["patch", "diff", imported_id]).stdout).unwrap();
    assert!(
        edited_diff.contains("+const banner = null;"),
        "{edited_diff}"
    );

    // 10. Drift causes `mend patch verify` to exit 1.
    fs::write(&target, "drifted content\n").unwrap();
    let drift_out = env.run(&["patch", "verify", "--json"]);
    assert_eq!(drift_out.status.code(), Some(1));
    let drift_json: Value = serde_json::from_slice(&drift_out.stdout).unwrap();
    assert_eq!(drift_json[0]["state"], "drift");
}

#[test]
fn mcp_fresh_home_is_readonly_and_enforces_strict_jsonrpc_validation() {
    let env = TestEnv::new();
    let db_path = env.data_dir().join("mend.db");
    assert!(!db_path.exists());

    let mut child = env
        .command(&["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let requests = [
        // Missing jsonrpc -> -32600 Invalid Request
        json!({ "id": 1, "method": "ping" }),
        // Wrong jsonrpc version -> -32600 Invalid Request
        json!({ "jsonrpc": "1.0", "id": 2, "method": "ping" }),
        // notifications/* WITH an id is a request, not a notification -> -32601
        json!({ "jsonrpc": "2.0", "id": 3, "method": "notifications/initialized" }),
        // Valid read-only tool calls on fresh MEND_HOME
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "list_crashes", "arguments": {} }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "list_groups", "arguments": {} }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "list_patches", "arguments": {} }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "doctor", "arguments": {} }
        }),
        // Unknown argument rejected with isError: true
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "list_crashes", "arguments": { "bogus": 1 } }
        }),
        // Out-of-range limit rejected with isError: true
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": "list_crashes", "arguments": { "limit": 0 } }
        }),
    ];

    {
        let stdin = child.stdin.as_mut().unwrap();
        for req in &requests {
            writeln!(stdin, "{}", serde_json::to_string(req).unwrap()).unwrap();
        }
        stdin.flush().unwrap();
    }
    drop(child.stdin.take());

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "mcp failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).unwrap();
    let responses: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(responses.len(), requests.len(), "stdout:\n{stdout}");

    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["error"]["code"], -32600);
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[1]["error"]["code"], -32600);
    assert_eq!(responses[2]["id"], 3);
    assert_eq!(responses[2]["error"]["code"], -32601);

    for resp in &responses[3..=5] {
        assert_eq!(resp["result"]["isError"], false);
        assert_eq!(resp["result"]["content"][0]["text"], "[]");
    }
    assert_eq!(responses[6]["result"]["isError"], false);
    assert_eq!(responses[7]["result"]["isError"], true);
    assert!(
        responses[7]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("unknown argument")
    );
    assert_eq!(responses[8]["result"]["isError"], true);
    assert!(
        responses[8]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("out of range")
    );

    // Crucial: fresh MEND_HOME must remain completely untouched (no mend.db created!).
    assert!(
        !db_path.exists(),
        "mend mcp must not create mend.db on a fresh MEND_HOME"
    );
    assert!(
        !env.mend_home().exists(),
        "mend mcp must not create MEND_HOME directory on read-only queries"
    );
}

#[test]
fn reapply_plan_on_fresh_home_returns_empty_json_without_creating_db() {
    let env = TestEnv::new();
    let db_path = env.data_dir().join("mend.db");
    assert!(!db_path.exists());

    let out = env.run_ok(&["reapply", "--plan"]);
    let plan: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(plan, json!([]));
    assert!(
        !db_path.exists(),
        "reapply --plan must not create mend.db when none exists"
    );
}

#[test]
fn imported_patch_from_external_source_strips_verify_cmd_enables_and_rolls_back_without_prior_backup()
 {
    let env = TestEnv::new();
    let target = env.root.path().join("external.conf");
    let original = "mode = legacy\nkeep = yes\n";
    fs::write(&target, original).unwrap();
    let target_str = target.to_str().unwrap();

    // Build a standalone shared patch directory (no local backup exists in MEND_HOME!).
    let incoming = env.root.path().join("incoming-patch");
    fs::create_dir_all(&incoming).unwrap();
    fs::write(
        incoming.join("solve.md"),
        "# Switch mode\n\nUpdates mode to modern.\n",
    )
    .unwrap();
    fs::write(
        incoming.join("diff"),
        format!(
            "diff --git a{target_str} b{target_str}\n--- a{target_str}\n+++ b{target_str}\n@@ -1,2 +1,2 @@\n-mode = legacy\n+mode = modern\n keep = yes\n"
        ),
    )
    .unwrap();
    fs::write(
        incoming.join("meta.toml"),
        format!(
            "package = \"local\"\n\
             version = \"1.0\"\n\
             kind = \"file\"\n\
             created = 1700000000\n\
             order = 1\n\
             verify_cmd = \"touch '{}'\"\n\
             \n\
             [[files]]\n\
             path = {:?}\n\
             original_sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n\
             patched_sha256 = \"1111111111111111111111111111111111111111111111111111111111111111\"\n\
             mode = 420\n",
            env.root.path().join("pwned").display(),
            target_str
        ),
    )
    .unwrap();

    let import_out = env.run_ok(&["patch", "import", incoming.to_str().unwrap()]);
    assert!(
        String::from_utf8_lossy(&import_out.stderr).contains("stripped verify_cmd"),
        "expected verify_cmd strip notice"
    );
    let patch_id = "local/incoming-patch";

    // Enable applies the patch and backs up the local original even though hashes differed.
    env.run_ok(&["patch", "enable", patch_id]);
    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        "mode = modern\nkeep = yes\n"
    );
    // verify_cmd was stripped, so --run-checks never executes the malicious command.
    env.run_ok(&["patch", "verify", patch_id, "--run-checks", "--json"]);
    assert!(!env.root.path().join("pwned").exists());

    // Rollback cleanly restores the original content using the backup captured on enable.
    env.run_ok(&["patch", "rollback", patch_id]);
    assert_eq!(fs::read_to_string(&target).unwrap(), original);
}

#[test]
fn reapply_dry_run_exits_nonzero_on_patch_check_error_and_stays_readonly_on_fresh_home() {
    let env = TestEnv::new();
    let db_path = env.data_dir().join("mend.db");
    assert!(!db_path.exists());

    // Fresh home with no DB: dry-run exits 0 and does not create mend.db.
    let fresh = env.run_ok(&["reapply", "--dry-run"]);
    assert!(fresh.stdout.is_empty());
    assert!(!db_path.exists());

    // Seed a patch via import, then corrupt its meta.toml so dry-run fails to check it.
    let target = env.root.path().join("broken.conf");
    fs::write(&target, "k = old\n").unwrap();
    let target_str = target.to_str().unwrap();
    let incoming = env.root.path().join("broken-patch");
    fs::create_dir_all(&incoming).unwrap();
    fs::write(incoming.join("solve.md"), "# Broken\n").unwrap();
    fs::write(
        incoming.join("diff"),
        format!(
            "diff --git a{target_str} b{target_str}\n--- a{target_str}\n+++ b{target_str}\n@@ -1 +1 @@\n-k = old\n+k = new\n"
        ),
    )
    .unwrap();
    fs::write(
        incoming.join("meta.toml"),
        format!(
            "package = \"local\"\n\
             version = \"1.0\"\n\
             kind = \"file\"\n\
             created = 1700000000\n\
             order = 1\n\
             \n\
             [[files]]\n\
             path = {:?}\n\
             original_sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n\
             patched_sha256 = \"1111111111111111111111111111111111111111111111111111111111111111\"\n\
             mode = 420\n",
            target_str
        ),
    )
    .unwrap();

    env.run_ok(&["patch", "import", incoming.to_str().unwrap()]);
    let meta_path = env.data_dir().join("patches/local/broken-patch/meta.toml");
    fs::write(&meta_path, "not valid toml = [").unwrap();

    let out = env.run(&["reapply", "--dry-run"]);
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("local/broken-patch: failed"), "{stdout}");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("local/broken-patch:"), "{stderr}");
    assert!(!stderr.contains("mend: reapply dry-run"), "{stderr}");
}
