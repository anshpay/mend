# M0 detection spike

Date: 2026-10-22

## Machine observations

- `journalctl` is installed. The Omarchy notification sender and wait helper are installed.
- `coredump_notify = "auto"` checks `systemctl --user is-active
  omarchy-crash-watch.service` for each coredump. We skip our coredump
  notification only when that watcher is active and `omarchy-default-agent`
  returns a non-empty agent name, matching Omarchy's watcher. Set
  `coredump_notify = "always"` to override, or `"never"` to disable coredump
  notifications.
- `~/.config/Slack/Crashpad/{pending,completed}` exists; both directories were
  empty at inspection. No other matching Crashpad paths were listed.
- `journalctl` is systemd 262 and supports `--grep`. The primary listener uses
  one `sd_journal` handle with OR matches for the coredump message ID, kernel
  transport, and user-unit failure message ID. It waits for journal events
  without timer polling and only iterates entries selected by those matches.
  `sd_journal_wait` can still wake on unrelated journal appends. If opening or
  reading the journal fails, the fallback starts three event-driven followers:
  `journalctl -f -n 0 -o json MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1`,
  `journalctl -k -f -n 0 -o json --grep 'Killed process'`, and
  `journalctl --user -f -n 0 -o json
  MESSAGE_ID=d9b373ed55a64feb8242e02dbe79a49c`. A follower restart can leave a
  small gap because `-n 0` starts at the current end of the journal.
- No retained OOM was available during the spike. Unit tests use the full
  `Out of memory: Killed process ... UID:1000 ...` kernel line and the
  `Memory cgroup out of memory: Killed process ...` form. The `oom-kill:` line
  lacks `Killed process`, so the journal grep also filters out that duplicate.

## Failed user-unit payload

Created the requested transient failing unit with
`systemd-run --user --unit=mend-spike-fail false`, then read the newest failure
with `journalctl --user -o json MESSAGE_ID=d9b373ed55a64feb8242e02dbe79a49c -n 1`.
The trimmed real entry is:

```json
{"MESSAGE":"mend-spike-fail.service: Failed with result 'exit-code'.","MESSAGE_ID":"d9b373ed55a64feb8242e02dbe79a49c","USER_UNIT":"mend-spike-fail.service","UNIT_RESULT":"exit-code","_UID":"1000"}
```

`USER_UNIT` contains the failed service; `_SYSTEMD_UNIT` was
`user@1000.service`, and `UNIT` was absent. This same trimmed JSON is the
daemon parser's unit-test fixture. The `--user` follower filters by this
`MESSAGE_ID` in journalctl, so only unit-failure records reach the daemon.
After capture, `systemctl --user reset-failed mend-spike-fail` cleared the
transient unit's failed state.

## Crash payload and end-to-end capture

Ran `sleep 100 & kill -SEGV $!`. The matching journald JSON entry contained
these fields (the entry also had large environment and mount-info fields,
omitted here):

```json
{
  "MESSAGE_ID": "fc2e22bc6ee647b6b90729ab34a250b1",
  "COREDUMP_OWNER_UID": "1000",
  "COREDUMP_UID": "1000",
  "_UID": "1000",
  "COREDUMP_COMM": "bash",
  "COREDUMP_EXE": "/usr/bin/bash",
  "COREDUMP_PID": "2575341",
  "COREDUMP_SIGNAL_NAME": "SIGSEGV",
  "COREDUMP_FILENAME": "/var/lib/systemd/coredump/core.bash.1000.…zst",
  "COREDUMP_CMDLINE": "…"
}
```

The daemon parser prefers `COREDUMP_UID`, then `COREDUMP_OWNER_UID`, then
`_UID`; it stores all raw JSON fields, including `COREDUMP_CMDLINE`, in crash
details. A user journal entry also confirmed the unit failure message ID
`d9b373ed55a64feb8242e02dbe79a49c` and `UNIT_RESULT=exit-code` format.

The Round 1 release end-to-end run used a temporary `MEND_HOME`, started
`target/release/mend daemon`, launched a `sleep 100` child, and sent it SIGSEGV.
`mend crashes` showed a `coredump`, `sleep`, `SIGSEGV` row for package
`coreutils 9.12-2`. A notification send was initiated through the Omarchy
notifier, but delivery was not independently observable from this shell
session.

Python traceback capture belongs to the agent module's `mend run` wrapper and
was not exercised by this daemon spike.

When a journal listener or a `journalctl` child exits, it is restarted with
exponential backoff from 1 to 60 seconds; the delay resets after a listener has
run for more than a minute. A missing `journalctl` binary therefore cannot spin
the fallback. The Crashpad inotify watcher uses the same retry policy for init,
watch-registration, and read errors.

Daemon configuration is read from `config/config.toml` under the mend config
directory. Supported keys are `dedupe_seconds` (default 60), `ignore` (list of
substring or `*` wildcard patterns), `coredump_notify` (`auto`, `always`, or
`never`), `daemon_core_symbolize` (default `false`; opt-in core-dump
symbolization for background crash grouping), and `record_background_noise`
(default `false`; when `false`, the daemon drops non-crash signals like
`SIGQUIT`/`SIGXFSZ`, transient non-app units and `systemd-run` jobs, headless
browser runs, detached-mount AppImage `SIGBUS`, duplicate `unit` failures for
recorded `core-dump`/`oom-kill` companions and non-OOM `.scope` units, and
confirmed transient/container cgroup OOMs). `MEND_DEDUPE_SECONDS`, comma-separated `MEND_IGNORE`, and boolean
`MEND_RECORD_BACKGROUND_NOISE` override the corresponding file settings.

## Resource measurements

The previous daemon-only measurement reported 4652 kB `VmRSS` and excluded its
three `journalctl` children. Summing `/proc/<pid>/smaps_rollup` for the daemon
and those children gave 37700 kB RSS and 16172 kB PSS. With the Round 2
`sd_journal` listener, there are no journal child processes: the final release
run measured 14568 kB RSS and 6919 kB PSS for the daemon. That is a 57%
reduction in process-tree PSS from the three-follower baseline, though PSS
remains above a 5 MB target. The service's initial `MemoryMax=24M` (since raised
to `MemoryHigh=64M` / `MemoryMax=256M` for symbolization and notification
headroom) left headroom over this observed RSS; PSS and cgroup memory accounting
are different measures.
The `journalctl` fallback has three children and will use more memory when
active.

## Phase 4 findings

Checked 2026-10-22 on Hyprland 0.56.2 (commit
`efb50993780079460b0cbed1363e2166a2de1d9f`). `hyprctl version` confirmed the
running version, and `.socket2.sock` exists for this instance. Hyprland's
documented socket2 event list includes window open/close and `kill` (the latter
means a window was killed with `hyprctl kill`), but no ANR or unresponsive
window event. Hyprland does have an ANR manager/dialog, controlled by
`misc:enable_anr_dialog`; that is a compositor UI signal, not a documented
socket2 event carrying the app identity. Mend therefore does not infer hangs
from it or add a hang source. See the [IPC event list](https://wiki.hypr.land/ipc/),
[ANR manager source](https://github.com/hyprwm/Hyprland/blob/v0.56.2/src/managers/ANRManager.cpp),
and [ANR setting](https://wiki.hypr.land/Configuring/Basics/Variables/).

The systemd catalog on this machine identifies oomd's unit notification with
`MESSAGE_ID=d989611b15e44c9dbf31e3c81256e4ed`. `journalctl -u systemd-oomd -n
20` contained only service lifecycle records; no actual process-kill record was
retained, so the oomd payload could not be verified locally. The kernel GPU
journal query returned normal amdgpu initialization/resume messages, with no
ring timeout, reset, hang, or Xid incident. No real oomd or GPU incident fixture
was available from this machine during the Phase 4 check.

## Round 2 release SIGSEGV run

Command used a temporary `MEND_HOME`, launched `target/release/mend daemon`,
sent SIGSEGV to a `sleep 100` child, then queried `mend crashes`:

```text
MEND_HOME /tmp/mend-round2-final-62xavdys
daemon_pid 2653956
rss_kb 14568 pss_kb 6919
sigsegv_pid 2654056 returncode -11
mend_crashes_exit 0
mend_crashes_stdout:
   ID  TIME                  SOURCE     PROGRAM                   REASON      PACKAGE
    3  2026-10-22 12:28:11Z  coredump   sleep                     SIGSEGV     coreutils 9.12-2
    2  2026-10-22 12:28:10Z  unit       77290a65a17fffcea2eca12…  -           -
    1  2026-10-22 12:28:10Z  unit       f5e7f9c25b0772d1072d8f3…  -           -
mend_crashes_stderr:
daemon_exit -15
```

The two unit rows were separate transient user services created by the command
runner during the measurement; the SIGSEGV target was captured as the coredump
row. Notification delivery was not independently observable from this shell
session.
