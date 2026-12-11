use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output};

#[test]
fn override_launch_preserves_environment_and_argument_boundaries() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("mend");
    let data = home.join("data");
    let apps = data.join("applications");
    fs::create_dir_all(&apps).unwrap();
    let bin = root.path().join("bin");
    fs::create_dir(&bin).unwrap();
    for name in [
        "notify-send",
        "omarchy-notification-send",
        "omarchy-notification-wait",
    ] {
        let path = bin.join(name);
        fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path = std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();
    let fixture = root.path().join("fixture.sh");
    fs::write(
        &fixture,
        "#!/bin/sh\nset -u\nprintf '%s\\0' \"$MEND_TEST_0\" \"$MEND_TEST_1\" \"$MEND_TEST_2\" \"$MEND_TEST_3\" \"$MEND_TEST_4\" \"$MEND_TEST_5\"\nfor arg in \"$@\"; do\n    printf '%s\\0' \"$arg\"\ndone\n",
    )
    .unwrap();
    fs::set_permissions(&fixture, fs::Permissions::from_mode(0o755)).unwrap();
    let desktop = apps.join("mend-override-quoting-fixture.desktop");
    let template = format!(
        "[Desktop Entry]\nType=Application\nName=Fixture\nExec={} \"Work Space\" \"\" 100%% %U\n",
        fixture.display()
    );
    fs::write(&desktop, &template).unwrap();

    let run = |args: &[&str]| -> Output {
        let output = Command::new(env!("CARGO_BIN_EXE_mend"))
            .args(args)
            .env("PATH", &path)
            .env("MEND_HOME", &home)
            .env("MEND_NO_NOTIFY", "1")
            .env("XDG_DATA_HOME", &data)
            .env("XDG_CONFIG_HOME", root.path().join("config"))
            .env("XDG_CACHE_HOME", root.path().join("cache"))
            .env("XDG_STATE_HOME", root.path().join("state"))
            .env("MEND_SYSTEM_DIR", root.path().join("system"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        output
    };
    let values = [
        "hello world",
        "say \"hello\"",
        r"C:\new\test\",
        "",
        "'<>~|&;$*?#()`%U%%",
        "line one\nline two\tend\r",
    ];
    let flags = ["--profile=Other Space", "", "%U", r#"quote\""#, "dollar$`"];
    let assignments: Vec<_> = values
        .iter()
        .enumerate()
        .map(|(i, value)| format!("MEND_TEST_{i}={value}"))
        .collect();
    let mut args = vec![
        "patch",
        "override",
        "mend-override-quoting-fixture",
        "--name",
        "quoted",
    ];
    for assignment in &assignments {
        args.extend(["--env", assignment]);
    }
    for flag in &flags {
        args.extend(["--flag", flag]);
    }
    run(&args);
    let rewritten = fs::read_to_string(&desktop).unwrap();
    let check_launch = || {
        let output = run(&["launch", "mend-override-quoting-fixture"]);
        let fields: Vec<String> = output
            .stdout
            .strip_suffix(&[0])
            .expect("NUL-terminated fixture output")
            .split(|&b| b == 0)
            .map(|chunk| String::from_utf8(chunk.to_vec()).unwrap())
            .collect();
        let (observed_env, observed_args) = fields.split_at(values.len());
        let mut expected_args = vec!["Work Space", "", "100%"];
        expected_args.extend(flags);
        assert_eq!(observed_env, values);
        assert_eq!(observed_args, expected_args);
    };
    check_launch();
    assert!(rewritten.contains("\"MEND_TEST_0=hello world\""));
    assert!(rewritten.contains(" %%U "));
    assert!(rewritten.contains(" %U\n"));
    assert_eq!(rewritten.lines().count(), 4, "newlines must be escaped");

    run(&["reapply"]);
    assert_eq!(fs::read_to_string(&desktop).unwrap(), rewritten);
    check_launch();
    let id = "mend-override-quoting-fixture/quoted";
    run(&["patch", "disable", id]);
    assert_eq!(fs::read_to_string(&desktop).unwrap(), template);
    run(&["patch", "enable", id]);
    check_launch();
    run(&["patch", "rollback", id]);
    assert_eq!(fs::read_to_string(&desktop).unwrap(), template);
}

#[test]
fn desktop_launch_and_patch_use_xdg_user_precedence() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("mend");
    let data = home.join("data");
    let apps = data.join("applications");
    let system = root.path().join("system");
    fs::create_dir_all(&apps).unwrap();
    fs::create_dir_all(system.join("applications")).unwrap();
    let desktop_id = "mend-xdg-precedence-fixture.desktop";
    let system_desktop = system.join("applications").join(desktop_id);
    let system_template =
        "[Desktop Entry]\nType=Application\nName=Fixture\nExec=/bin/echo system\n";
    fs::write(&system_desktop, system_template).unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_mend"))
            .args(args)
            .env("MEND_HOME", &home)
            .env("MEND_NO_NOTIFY", "1")
            .env("XDG_DATA_HOME", &data)
            .env("XDG_DATA_DIRS", &system)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    assert_eq!(run(&["launch", desktop_id]), "system\n");
    let desktop = apps.join(desktop_id);
    let user_template = system_template.replace("system", "user");
    fs::write(&desktop, &user_template).unwrap();
    assert_eq!(run(&["launch", desktop_id]), "user\n");
    run(&[
        "patch",
        "override",
        desktop_id,
        "--name",
        "flags",
        "--flag",
        "--patched",
    ]);
    assert_eq!(run(&["launch", desktop_id]), "user --patched\n");
    run(&["reapply"]);
    assert_eq!(run(&["launch", desktop_id]), "user --patched\n");
    run(&["patch", "disable", "mend-xdg-precedence-fixture/flags"]);
    assert_eq!(fs::read_to_string(desktop).unwrap(), user_template);
    assert_eq!(fs::read_to_string(system_desktop).unwrap(), system_template);
}

#[test]
fn desktop_override_preserves_each_action_command() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("mend");
    let data = home.join("data");
    let apps = data.join("applications");
    fs::create_dir_all(&apps).unwrap();
    let desktop = apps.join("mend-action-fixture.desktop");
    let template = "[Desktop Entry]\nType=Application\nName=Fixture\nExec=/bin/echo main %U\nActions=Other;\n\n[Desktop Action Other]\nName=Other\nExec=/bin/echo other %u\n";
    fs::write(&desktop, template).unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_mend"))
            .args(args)
            .env("MEND_HOME", &home)
            .env("MEND_NO_NOTIFY", "1")
            .env("XDG_DATA_HOME", &data)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
    };
    run(&[
        "patch",
        "override",
        "mend-action-fixture",
        "--name",
        "flags",
        "--flag",
        "--patched",
    ]);
    let expected = template
        .replace("main %U", "main --patched %U")
        .replace("other %u", "other --patched %u");
    assert_eq!(fs::read_to_string(&desktop).unwrap(), expected);
    run(&["reapply"]);
    assert_eq!(fs::read_to_string(&desktop).unwrap(), expected);
    run(&["patch", "disable", "mend-action-fixture/flags"]);
    assert_eq!(fs::read_to_string(&desktop).unwrap(), template);
}

#[test]
fn reapply_refreshes_capture_only_desktop_after_upstream_update() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("mend");
    let data = home.join("data");
    let apps = data.join("applications");
    let system = root.path().join("system");
    fs::create_dir_all(&apps).unwrap();
    fs::create_dir_all(system.join("applications")).unwrap();
    let desktop_id = "mend-capture-only-fixture.desktop";
    let system_desktop = system.join("applications").join(desktop_id);
    fs::write(
        &system_desktop,
        "[Desktop Entry]\nType=Application\nName=CaptureOnly v1\nExec=/bin/echo v1\n",
    )
    .unwrap();

    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_mend"))
            .args(args)
            .env("MEND_HOME", &home)
            .env("MEND_NO_NOTIFY", "1")
            .env("XDG_DATA_HOME", &data)
            .env("XDG_DATA_DIRS", &system)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        output
    };

    run(&["capture", "enable", desktop_id]);
    let user_desktop = apps.join(desktop_id);
    let initial = fs::read_to_string(&user_desktop).unwrap();
    assert!(initial.contains("Name=CaptureOnly v1"), "{initial}");
    assert!(initial.contains(" launch -- /bin/echo v1"), "{initial}");

    // Simulate an upstream package update modifying the system .desktop file.
    fs::write(
        &system_desktop,
        "[Desktop Entry]\nType=Application\nName=CaptureOnly v2\nExec=/bin/echo v2\n",
    )
    .unwrap();

    // User-space `mend reapply` refreshes capture-only desktop entries.
    run(&["reapply"]);
    let updated = fs::read_to_string(&user_desktop).unwrap();
    assert!(updated.contains("Name=CaptureOnly v2"), "{updated}");
    assert!(updated.contains(" launch -- /bin/echo v2"), "{updated}");

    // Also verify `mend reapply --record <empty>` refreshes capture-only entries.
    fs::write(
        &system_desktop,
        "[Desktop Entry]\nType=Application\nName=CaptureOnly v3\nExec=/bin/echo v3\n",
    )
    .unwrap();
    let empty_record = root.path().join("empty-record.json");
    fs::write(&empty_record, "[]").unwrap();
    run(&["reapply", "--record", empty_record.to_str().unwrap()]);
    let updated_v3 = fs::read_to_string(&user_desktop).unwrap();
    assert!(updated_v3.contains("Name=CaptureOnly v3"), "{updated_v3}");
    assert!(
        updated_v3.contains(" launch -- /bin/echo v3"),
        "{updated_v3}"
    );

    // Disable capture removes the generated user override cleanly.
    run(&["capture", "disable", desktop_id]);
    assert!(!user_desktop.exists());
}
