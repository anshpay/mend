# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- Filtered non-actionable background noise in `mend daemon` by default
  (`SIGQUIT`/`SIGXFSZ` coredumps, transient non-app systemd units and
  `systemd-run` jobs, headless browser runs, detached-mount AppImage `SIGBUS`,
  confirmed duplicate `unit` failures for recorded `core-dump`/`oom-kill`
  companions and non-OOM `.scope` units, and confirmed transient/container
  cgroup OOMs), with opt-in `record_background_noise = true` /
  `MEND_RECORD_BACKGROUND_NOISE=1` to record everything.
- Normalized AppImage FUSE mount paths (`<tmp>/.mount_<app>XXXXXX/...`) and
  instance-suffixed desktop scope/service names in crash signatures, group
  names, grouped filters, and recurrence counts while carrying forward
  pre-upgrade `muted`/`resolved` group state.

## [0.1.0] - 2026-12-11

### Added
- Multi-source Linux crash daemon (`mend daemon`) watching `systemd-coredump`,
  Chromium/Electron Crashpad minidumps, kernel OOM / `systemd-oomd`, GPU hangs,
  failed user units, and `mend run` / `mend launch` wrappers.
- First-run AI CLI auto-detection and interactive agent picker (`mend agents`),
  supporting Claude Code, Codex, OpenCode, Gemini CLI, Antigravity/AGY, and
  custom command templates.
- Context bundle generation (`mend debug`), local symbolization (`gdb` /
  `debuginfod` and parallel Breakpad minidump fetching), secret redaction, and
  upstream Markdown bug reports (`mend report`).
- Patch lifecycle (`mend patch new|override|list|show|diff|edit|verify|disable|enable|rollback|remove|export|import`),
  `mend tweak`, Electron `.asar` archive patching with integrity updates, and
  intent-based AI rebasing (`mend rebase`) via `solve.md`.
- Multi-distro package manager integration (`pacman`, `dpkg`/`apt`, `rpm`/`dnf`,
  `flatpak`) with privilege-separated post-transaction reapply (`mend reapply`).
- Read-only stdio MCP server (`mend mcp`), health diagnostics (`mend doctor`),
  garbage collection (`mend gc`), crash group management (`mend groups`), and
  shell completions (`mend completions`).
- GitHub Actions CI and release workflows, hermetic Ubuntu 24.04 local CI script
  (`scripts/ci.sh`), MIT `LICENSE`, and `SECURITY.md`.

### Fixed
- Detached `notify-send` crash-notification actions into their own systemd user
  scope and raised `mendd.service` memory bounds (`MemoryHigh=64M`,
  `MemoryMax=256M`) to avoid OOM-killing launched terminals, agents, or Crashpad
  symbolization.
- Hardened `mend debug --auto-fix` with strict target validation, explicit
  interactive `[y/N]` confirmation, and safe handling of `override` proposals;
  kept daemon crash notifications strictly read-only with core-dump consent
  intact.
- Disabled GPG commit signing and global git hooks when committing internal
  patch store snapshots (`src/patch/store.rs`), and isolated `git apply` from
  enclosing git repositories via `GIT_CEILING_DIRECTORIES`.
- Fixed `dist/PKGBUILD` source directory extraction (`mend-$pkgver`) and
  installed `LICENSE` under `/usr/share/licenses/mend/LICENSE`.
- Replaced the `/usr/bin/python3` test fixture in `tests/override_exec.rs` with
  a POSIX `/bin/sh` fixture so the test suite passes in minimal Linux
  environments without Python.
