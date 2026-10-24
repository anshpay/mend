<img src="assets/icon.svg" width="64" height="64" alt="">

# mend

A patch layer for your whole computer. When an app crashes, an AI agent of your
choice debugs it locally, and whatever it changes is kept as a patch that
survives the app's next update. See [PLAN.md](PLAN.md) for the design and
[dist/README.md](dist/README.md) for installation and the security model.

```
mend daemon                     # crash watcher (systemd user unit: dist/mendd.service)
mend crashes                    # crash history
mend debug <id> [--agent NAME]  # build context bundle, launch agent
mend run <cmd...>               # record Python/Node/etc. failures with stderr
mend launch <desktop-id|cmd...> # opt-in GUI app crash capture
mend capture enable|disable <desktop-id>
mend patch new <pkg|path>       # snapshot targets, agent edits, capture patch
mend patch override <target> --name N --env K=V --flag X
mend patch list|show|disable|enable|rollback <id>
mend reapply [--pkgs ...]       # called by the pacman hook (dist/mend.hook)
mend rebase <patch-id>          # agent re-derives a broken patch from solve.md
mend agents [--init]            # list/configure agents (~/.config/mend/agents.toml)
```

Build: `cargo build --release`. Set `MEND_HOME=<dir>` to keep all state in a
scratch directory while experimenting.
