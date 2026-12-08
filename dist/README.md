# mend distribution notes

## Building

Default build (links `libsystemd` for direct journal reading):

```sh
cargo build --release
```

Build without `libsystemd` (for non-systemd systems or minimal build environments;
the daemon falls back to spawning `journalctl` if available):

```sh
cargo build --release --no-default-features
```

## Installing

### Arch Linux

Install from source with `dist/PKGBUILD`, or manually install the binary, pacman
hook, and user unit:

```sh
install -Dm755 target/release/mend /usr/bin/mend
install -Dm644 dist/mend.hook /etc/pacman.d/hooks/mend.hook
install -Dm644 dist/mendd.service /usr/lib/systemd/user/mendd.service
systemctl --user enable --now mendd.service
```

### Debian / Ubuntu (APT / dpkg)

```sh
install -Dm755 target/release/mend /usr/bin/mend
install -Dm644 dist/mend-apt.conf /etc/apt/apt.conf.d/99mend
install -Dm644 dist/mendd.service /usr/lib/systemd/user/mendd.service
systemctl --user enable --now mendd.service
```

`dist/mend-apt.conf` registers a `DPkg::Post-Invoke` hook that runs
`/usr/bin/mend reapply || true` so mend failures never abort APT transactions.

### Fedora / RHEL (DNF4 / RPM)

```sh
install -Dm755 target/release/mend /usr/bin/mend
DNF_PLUGIN_DIR="$(python3 -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')/dnf-plugins"
install -Dm644 dist/mend-dnf.py "$DNF_PLUGIN_DIR/mend.py"
printf '[main]\nenabled = 1\n' | sudo tee /etc/dnf/plugins/mend.conf >/dev/null
install -Dm644 dist/mendd.service /usr/lib/systemd/user/mendd.service
systemctl --user enable --now mendd.service
```

`dist/mend-dnf.py` is a **DNF4** Python plugin (`import dnf`) that feeds changed
package names over stdin to `/usr/bin/mend reapply --stdin` with a 60-second
timeout and `check=False`, logging warnings instead of failing DNF.

> **DNF5 note:** Fedora 41+ defaults to DNF5, which uses a native C++
> (`libdnf5`) plugin API instead of Python `dnf-plugins`. On DNF5 systems, run
> `mend reapply` after upgrades (or configure a `libdnf5` actions hook) until
> native DNF5 plugin support is added.

### Shell completions

Generate completion scripts directly from the `mend` binary:

```sh
mend completions bash > ~/.local/share/bash-completion/completions/mend
mend completions zsh  > ~/.zsh/completions/_mend
mend completions fish > ~/.config/fish/completions/mend.fish
```

### Health check

Run `mend doctor` (or `mend doctor --json`) after installing to verify the
binary, detected package backends (pacman, dpkg, rpm, flatpak), package hook,
daemon status, helper tools, debuginfod, notifier, terminal, agents, and SQLite
database.

## Patch capture & lifecycle

Package-name captures snapshot regular files up to 200 MiB whose first 8 KiB
contain no NUL byte, plus Electron `.asar` archives. Package scans skip
documentation, translations, and icon collections under `/usr/share`, and can
be narrowed with repeatable `--file <GLOB|SUBSTR>` filters. ASAR patches edit
an extracted tree and repack the archive with updated integrity data.

- `mend tweak <target> <intent>` creates a customization patch without needing a crash.
- `mend patch new --order N <target>` sets stable application order when multiple patches for one package touch the same file (smaller numbers run first; ties fall back to creation time and patch ID).
- `mend patch new --verify "<cmd>"` attaches a non-interactive post-apply verification command (checked by `mend patch verify --run-checks` and logged during user-space `mend reapply`).
- `mend patch diff`, `edit`, `remove`, `export`, and `import` manage the full patch lifecycle; imported patches start disabled until reviewed and enabled.
- `mend reapply --dry-run` previews what would apply, remain applied, or need rebase without writing files or database events.
- `mend gc [--days N] [--dry-run]` prunes stale work directories, expired symbol misses, old crash artifacts, and unreferenced backups.

## Security model

- File diffs touching package-owned targets need an interactive `pkexec` approval.
- Root verifies every diff target against the explicit absolute target list and system package ownership (pacman, dpkg, rpm, or flatpak).
- Privileged targets must also live below root-owned, non-group/world-writable directories.
- Approval markers and original backups live under root-owned `/var/lib/mend`.
- Root stages patches privately and atomically replaces only validated targets.
- Package manager hooks skip diffs without a root approval marker and never launch agents or `verify_cmd` as root.
- Hooks never open user SQLite databases or read user home files as root; instead, root invokes an unprivileged user-context planner (`reapply --plan`), validates approved diffs and targets, applies privileged changes, and delegates metadata, history, notifications, and overrides to a separate user-context recorder (`reapply --record`).
- Override files remain in user space; user-writable file targets are applied directly.
- All package hooks (pacman `mend.hook`, APT `mend-apt.conf`, DNF `mend-dnf.py`) ensure mend failures cannot abort system package transactions.
- `mend mcp` runs a strictly read-only MCP server over stdio and never modifies files, patches, or database rows.
