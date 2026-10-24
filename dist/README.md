# mend distribution notes

Install the binary, pacman hook, and user unit:

```sh
install -Dm755 target/release/mend /usr/bin/mend
install -Dm644 dist/mend.hook /etc/pacman.d/hooks/mend.hook
install -Dm644 dist/mendd.service /usr/lib/systemd/user/mendd.service
systemctl --user enable --now mendd.service
```

Package-name captures snapshot regular files up to 200 MiB whose first 8 KiB
contain no NUL byte, plus Electron `.asar` archives. Package scans skip
documentation, translations, and icon collections under `/usr/share`. ASAR
patches edit an extracted tree and repack the archive with updated integrity
data.

## Security model

- File diffs touching package-owned targets need an interactive `pkexec` approval.
- Root verifies every diff target against the explicit absolute target list and pacman ownership.
- Privileged targets must also live below root-owned, non-group/world-writable directories.
- Approval markers and original backups live under root-owned `/var/lib/mend`.
- Root stages patches privately and atomically replaces only validated targets.
- The pacman hook skips diffs without a root approval marker and never launches agents.
- The hook reads user databases and patch files without writing in user homes.
- It runs a separate user-context recorder for metadata, history, notifications, and overrides.
- Override files remain in user space; user-writable file targets are applied directly.
- The PostTransaction hook uses `NeedsTargets` to pass changed package names and omits `AbortOnFail`, so mend failures do not fail pacman transactions.

Use `mend patch new --order N <target>` to set stable application order when
patches for one package touch the same file. Smaller numbers run first; ties
fall back to creation time and patch ID. Rollback unwinds later dependent
patches first. `mend patch verify [<id>]` checks active targets without writing
to them, and `mend patch list` shows target and installed versions plus the
latest apply result.
