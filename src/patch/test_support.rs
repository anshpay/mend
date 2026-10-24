use super::*;
use std::os::unix::fs::PermissionsExt;
use std::sync::Mutex;

pub(super) static ENV_LOCK: Mutex<()> = Mutex::new(());

pub(super) struct MendHomeGuard(Option<std::ffi::OsString>);
impl Drop for MendHomeGuard {
    fn drop(&mut self) {
        unsafe {
            if let Some(value) = self.0.take() {
                std::env::set_var("MEND_HOME", value);
            } else {
                std::env::remove_var("MEND_HOME");
            }
        }
    }
}

pub(super) fn configure_test_home(home: &Path) -> (MendHomeGuard, tempfile::TempDir) {
    let previous = std::env::var_os("MEND_HOME");
    unsafe {
        std::env::set_var("MEND_HOME", home);
    }
    let guard = MendHomeGuard(previous);
    let temp = tempfile::tempdir().unwrap();
    let agent = temp.path().join("agent.sh");
    fs::write(&agent, r#"#!/bin/sh
find "$1/edited" -type f -name demo.js -exec sed -i 's/before/after/' {} +
printf '# Repair demo\n\nIntent: fix demo.\nReason: regression.\nHow to verify: run demo.\n' > "$1/solve.md"
"#).unwrap();
    let mut permissions = fs::metadata(&agent).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&agent, permissions).unwrap();
    fs::create_dir_all(paths::config_dir()).unwrap();
    fs::write(paths::agents_toml(), format!(
        "default = \"fixture\"\n[agents.fixture]\ncmd = [\"{}\", \"{{dir}}\"]\nterminal = false\n",
        agent.display()
    )).unwrap();
    (guard, temp)
}
