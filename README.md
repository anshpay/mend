<img src="assets/icon.svg" width="64" height="64" alt="">

# mend

A patch layer for your whole computer. When an app crashes — or just annoys
you — an AI agent of your choice debugs or tweaks it locally, and whatever it
changes is kept as a patch that survives the app's next update. See
[PLAN.md](PLAN.md) for the design, [dist/README.md](dist/README.md) for
multi-distro installation, and [SECURITY.md](SECURITY.md) for the security model.

## Quickstart

```sh
# 1. Build and install (requires Rust 1.89+ / Edition 2024; see dist/README.md for distro hooks)
cargo build --release
sudo install -Dm755 target/release/mend /usr/bin/mend

# 2. Verify your environment and pick your default AI agent
mend doctor
mend agents --init

# 3. Enable the background crash watcher
sudo install -Dm644 dist/mendd.service /usr/lib/systemd/user/mendd.service
systemctl --user enable --now mendd.service

# 4. Try a safe tweak or debug a recorded crash
mend crashes
mend debug <id>
```

> Tip: set `MEND_HOME=/tmp/mend-sandbox` to isolate CLI commands in a scratch
> directory. Note that `mendd.service` runs under `systemd --user` with the
> default state directory unless you also set `Environment=MEND_HOME=...` on
> the unit (via `systemctl --user edit mendd.service` followed by
> `systemctl --user restart mendd.service`) or run
> `MEND_HOME=/tmp/mend-sandbox mend daemon` directly.

## Commands

```
mend daemon                                       # crash watcher (systemd user unit: dist/mendd.service)
mend crashes [--program P] [--source S] [--grouped] [--json]
mend groups list|mute|unmute|resolve              # manage deduplicated crash groups
mend debug <id> [--agent NAME] [--fix | --auto-fix] [--wait]  # build context bundle, launch agent
mend diagnoses <id> [--json]                      # show/validate saved diagnosis
mend report <id> [-o FILE]                        # redacted Markdown upstream bug report
mend run <cmd...>                                 # record Python/Node/etc. failures with stderr
mend launch <desktop-id|cmd...>                   # opt-in GUI app crash capture
mend capture enable|disable <desktop-id>
mend tweak <target> <intent> [--name N] [--verify CMD] [--file '*.js' --file '*.css']
mend patch new <pkg|path> [--name N] [--order N] [--verify CMD] [--file '*.js' --file '*.css']
mend patch override <target> --name N --env K=V --flag X
mend patch list [--json] | show | diff | edit | disable | enable | rollback | remove
mend patch verify [<id>] [--run-checks] [--json]  # check applied/original/drifted state
mend patch export <id> <out-dir>                  # share a patch directory
mend patch import <in-dir>                        # import a patch (disabled until reviewed)
mend reapply [--pkgs ...] [--dry-run]             # re-apply patches (--dry-run: run as user)
mend rebase <patch-id> [--agent NAME] [--manual]  # re-derive a broken patch from solve.md
mend agents [--init]                              # list/configure agents (~/.config/mend/agents.toml)
mend doctor [--json]                              # system & configuration health checks
mend gc [--days 30] [--dry-run] [--json]          # clean stale work dirs, old bundles & backups
mend mcp                                          # read-only MCP server over stdio
mend completions bash|zsh|fish                    # generate shell completion scripts
```

> Note: root cannot preview reapply with `--dry-run` in package-hook mode (when
> `MEND_HOME` is unset) because `mend reapply` rejects `--dry-run` before
> checking patches. Run `mend reapply --dry-run` as the affected user instead.

## Building

Requires **Linux** and **Rust 1.89+** (Rust Edition 2024). Prebuilt release
binaries are published on the GitHub Releases page for each tagged release.

```sh
cargo build --release
```

To build without `libsystemd` (falling back to `journalctl` if present):

```sh
cargo build --release --no-default-features
```

Set `MEND_HOME=<dir>` to keep all state in a scratch directory while
experimenting. Run `./scripts/ci.sh` to execute the full CI matrix (fmt, clippy,
tests, and MSRV `1.89.0`) inside a clean Ubuntu 24.04 container.

## Uninstalling cleanly

Before removing `mend`, roll back any active patches so modified system files
are restored to their package originals:

```sh
mend patch list
mend patch rollback <patch-id>   # repeat for each active patch
systemctl --user disable --now mendd.service
```

Then remove the binary, service unit, package hook, and (if desired) root-owned
backups under `/var/lib/mend` and user state under `~/.local/share/mend` and
`~/.config/mend`.

## Multi-distro package support

`mend` automatically detects installed package managers (`pacman`, `dpkg`/`apt`,
`rpm`/`dnf`, and `flatpak`) for file ownership, version tracking, and package
file scanning. Post-transaction hooks and packaging live under `dist/`:

- Arch Linux: `dist/mend.hook` (`/etc/pacman.d/hooks/mend.hook`) and `dist/PKGBUILD`
- Debian / Ubuntu: `dist/mend-apt.conf` (`/etc/apt/apt.conf.d/99mend`)
- Fedora / RHEL: `dist/mend-dnf.py` (DNF post-transaction plugin)

See [dist/README.md](dist/README.md) for install steps.

## MCP server

`mend mcp` runs a lightweight, read-only Model Context Protocol server over
stdio (JSON-RPC 2.0, protocol `2024-11-05`) exposing `list_crashes`,
`get_crash`, `list_groups`, `get_diagnosis`, `list_patches`, `show_patch`, and
`doctor`. Example client configuration:

```json
{
  "mcpServers": {
    "mend": {
      "command": "mend",
      "args": ["mcp"]
    }
  }
}
```
