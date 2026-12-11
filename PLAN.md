# mend — plan

> `mend` is a working name.

A patch layer for your whole computer. When an app crashes (or just annoys you),
an AI agent of your choice debugs it locally, and whatever it changes is kept as
a patch that survives the app's next update.

## Why this, and not just crash → AI

Omarchy already ships crash → notification → agent diagnosis
(`/usr/bin/omarchy-crash-watch`, `/usr/bin/omarchy-agent-crash`, the
`diagnose-crash` skill). Diagnosis alone is a commodity. What nobody has is the
other half: **fixes that persist across updates**, with a history of every
change made to every app. Crash detection is how people find the product; the
patch layer is the product.

## Core loop

1. **Detect** — a crash, from more sources than core dumps.
2. **Debug** — hand a context bundle to the user's chosen agent.
3. **Capture** — whatever the agent changes becomes a patch: a diff plus a
   `solve.md` describing intent.
4. **Persist** — after every package update, re-apply. If the diff no longer
   applies, the agent re-derives it from `solve.md`, shows the new diff, and
   applies it only after the user approves.

### Why `solve.md`

Line diffs break when upstream refactors, and minified Electron bundles change
completely between builds. An intent ("stop the sidebar re-rendering on every
keystroke; verify by typing in a large doc") can be re-applied by an agent to
any version. Diffs make the common case fast; `solve.md` keeps patches working
across versions.

## What is actually fixable

| Target | Diagnose | Fix | Persists via |
|---|---|---|---|
| Closed native binaries | yes | workarounds only | env/flag/config overrides in user space |
| Electron apps (`app.asar`) | yes | yes, readable JS even if minified | re-apply after update |
| Python / Node / shell apps & CLIs | yes | yes | re-apply after update |
| Open-source packages | yes | yes, in source | rebuild with patch (post-MVP) |

Fix ladder, cheapest first: **flag/env/config override → file patch → source
rebuild.** Overrides survive updates for free and fix many real crashes (e.g.
Electron GPU/Wayland issues).

## Decisions

- **Platform:** Arch / Omarchy first. Pacman hooks make persistence clean, and
  Omarchy users already have the crash → agent habit. Improved detection may be
  upstreamed to Omarchy.
- **Language:** Rust. One static binary for daemon and CLI.
- **No AI in the daemon.** Agents start only on user action.
- **No GUI in MVP.** Notification + terminal; the agent is the UI.

## Architecture

### Daemon — `mendd`

A systemd user service. Only reacts to events and never polls.

Budget: < 5 MB RSS, zero wakeups when idle, < 2 s from crash to notification.

Crash sources:

| Source | Mechanism | Catches |
|---|---|---|
| systemd-coredump | journald, `MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1` | native SIGSEGV/SIGABRT/etc. |
| Chromium Crashpad | inotify on `~/.config/*/Crashpad/{pending,completed}` | Electron/Chromium renderer and GPU crashes |
| OOM killer | kernel journal messages | processes killed for memory (not a bug in the app) |
| Failed user units | journald / `systemctl --user` unit state | services that exit non-zero |
| `mend run <cmd>` wrapper | captures exit code + stderr ring buffer | Python/Node tracebacks; installable via `.desktop` overrides |

Filtering (same rules as Omarchy's watcher): only the current UID, a
per-program dedupe window, a user ignore pattern, never its own processes.
On a crash, record it in history and send a notification with an action that
opens `mend debug <id>`.

### CLI — `mend`

```
mend crashes                    # crash history
mend debug <id> [--agent NAME]  # build context bundle, launch agent
mend patch new <pkg|path>       # snapshot targets, agent edits, capture patch
mend patch list|show|disable|enable|rollback <id>
mend reapply [--pkgs ...]       # called by the pacman hook
mend rebase <patch-id>          # agent re-derives a broken patch from solve.md
mend agents                     # list/configure agents
```

### History — SQLite

`~/.local/share/mend/mend.db`

- `crashes` — time, source, program, exe, pid, signal/exit code, package +
  version, bundle path
- `diagnoses` — crash id, agent, summary, outcome
- `patches` — id, package, kind (override | file | source), status
  (active | disabled | needs-rebase)
- `patch_events` — patch id, package version, action (applied | failed |
  rebased | rolled-back), time

### Patches — a git repo

```
~/.local/share/mend/patches/            # git repo: versioned, dotfile-syncable
  obsidian/fix-sidebar-lag/
    solve.md     # intent, reason, how to verify
    diff         # exact change, against the version in meta.toml
    meta.toml    # package, version, target paths, sha256 of originals
```

Before applying, originals are backed up by hash so rollback is always possible.
Files under `/usr` need root: apply goes through `pkexec` interactively, and
through the pacman hook (already root) during updates.

### Persistence — pacman hook

`/etc/pacman.d/hooks/mend.hook`, run after any transaction touching a patched
package, calls `mend reapply --pkgs <targets>`. For each patch:

1. Original hashes match the version recorded in `meta.toml` → apply the diff.
2. New version → `git apply --check`; if clean, apply and record the new version.
3. Otherwise → mark `needs-rebase` and notify: "Obsidian update broke 1 patch.
   Rebase with agent?"

Agents never run as root or without the user. The hook only applies diffs.

### Agent handoff

`~/.config/mend/agents.toml` has a command template per agent:

```toml
default = "claude"

[agents.claude]
cmd = ["claude", "{prompt}"]

[agents.codex]
cmd = ["codex", "{prompt}"]

[agents.opencode]
cmd = ["opencode", "--prompt", "{prompt}"]

[agents.gemini]
cmd = ["gemini", "-i", "{prompt}"]
```

`mend debug` writes a bundle directory and launches the agent in a terminal
with that directory as cwd:

- `crash.md` — metadata, backtrace (symbolized via Arch debuginfod when
  possible), journal excerpt around the crash, stderr tail, package and version,
  recent pacman updates
- `INSTRUCTIONS.md` — investigation method (adapted from `diagnose-crash`), the
  fix ladder, and how to hand back a patch (`mend patch new`)

### Security

- Core dumps can contain passwords and tokens. They stay local and are written to
  `mktemp` paths that get deleted. They go into a bundle only with explicit
  consent.
- Redact obvious secrets (env vars, tokens) from bundles before a cloud agent
  sees them.
- Pass crash fields as argv, never through a shell, so a hostile process name
  can't inject commands.
- `pacman -Qkk` will report patched files as modified. That's expected; `mend`
  can explain it.

## Milestones

### M0 — Spike (1–2 days)

Confirm each detection source on this machine and record the real payloads:

- [x] native segfault (`sleep 100 & kill -SEGV $!`) → journald coredump entry
- [x] Electron renderer crash → Crashpad dump appears
- [x] Python traceback via a wrapper
- [x] OOM kill → kernel journal message
- [x] check that Omarchy's own watcher and ours can coexist without duplicate
      notifications

### M1 — Daemon and history

- [x] Rust workspace, single binary, `mendd` systemd user unit
- [x] journald coredump subscription
- [x] Crashpad inotify watcher
- [x] dedupe, UID filter, ignore pattern
- [x] SQLite schema and `mend crashes`
- [x] desktop notification with an action
- [x] measure the resource budget

### M2 — Agent handoff

- [x] `agents.toml` and `mend agents`
- [x] context bundle (`crash.md`, `INSTRUCTIONS.md`), debuginfod symbolization
- [x] `mend debug` launches the agent in a terminal
- [x] consent + redaction before core-dump-derived data enters a bundle

### M3 — Patch capture

- [x] `mend patch new`: snapshot + hash targets, agent edits, diff captured
- [x] agent writes `solve.md`; patch committed to the patches repo
- [x] `list` / `show` / `disable` / `enable` / `rollback`
- [x] override-kind patches (env/flags/`.desktop` overrides)

### M4 — Persistence

- [x] pacman hook and `mend reapply`
- [x] `needs-rebase` state and notification
- [x] `mend rebase`: agent re-derives from `solve.md`, user approves the diff
- [x] `patch_events` history

### M5 — Dogfood

- [ ] real patches on 2–3 apps in daily use, at least one Electron app
- [ ] get through at least one real upstream update

## Definition of done

A patch to a real Electron app survives a real `pacman -Syu`. When its diff
breaks, the agent re-derives it from `solve.md` and the user approves it.

## Out of scope for the MVP

GUI or tray, macOS and Windows, Flatpak/AppImage, source-rebuild patches, the
patch registry, and auto-filing upstream PRs.

## Later

- **"I don't like this" hotkey** — describe an annoyance and get a patch, no crash needed
- **AI-rebasing patch-package** for npm/pip/cargo — same engine, developer mode
- **Fork keeper** — scheduled upstream merge with agent conflict resolution
- **Patch registry** — "47 people fixed this crash in Obsidian 1.9 — apply?";
  patches → upstream PRs
- **Fleet crash triage** — the enterprise version
