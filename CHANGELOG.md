# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
- GitHub Actions CI and release workflows, MIT `LICENSE`, and `SECURITY.md`.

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
- Fixed `dist/PKGBUILD` source directory extraction (`mend-v2-$pkgver`) and
  installed `LICENSE` under `/usr/share/licenses/mend/LICENSE`.
