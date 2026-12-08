"""Lightweight DNF4 post-transaction plugin that re-applies active mend patches.

Compatible with DNF4 (`import dnf`). DNF5 uses a native C++ (`libdnf5`) plugin
API and is not supported by this Python plugin.

Install into your DNF4 plugins directory (for example,
`$(python3 -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')/dnf-plugins/mend.py`)
and enable it in /etc/dnf/plugins/mend.conf:

    [main]
    enabled = 1
"""

import logging
import os
import subprocess

import dnf

logger = logging.getLogger("dnf.plugin.mend")

MEND_BIN = "/usr/bin/mend"
REAPPLY_TIMEOUT_SECS = 60


def _changed_packages(transaction):
    """Return sorted RPM package names installed or upgraded in a transaction."""
    if transaction is None:
        return []
    pkgs = set()
    install_set = getattr(transaction, "install_set", None)
    if install_set is not None:
        for pkg in install_set:
            name = getattr(pkg, "name", None)
            if name and not name.startswith("-"):
                pkgs.add(name)
        return sorted(pkgs)
    for item in transaction:
        pkg = getattr(item, "pkg", item)
        name = getattr(pkg, "name", None)
        if name and not name.startswith("-"):
            pkgs.add(name)
    return sorted(pkgs)


class MendPlugin(dnf.Plugin):
    name = "mend"

    def __init__(self, base, cli):
        super().__init__(base, cli)
        self.base = base

    def transaction(self):
        if not os.path.isfile(MEND_BIN) or not os.access(MEND_BIN, os.X_OK):
            return

        pkgs = _changed_packages(getattr(self.base, "transaction", None))
        if not pkgs:
            return

        # Pass changed package names via stdin to avoid argv length limits on large upgrades.
        cmd = [MEND_BIN, "reapply", "--stdin"]
        try:
            result = subprocess.run(
                cmd,
                input="\n".join(pkgs) + "\n",
                text=True,
                check=False,
                timeout=REAPPLY_TIMEOUT_SECS,
            )
            if result.returncode != 0:
                logger.warning(
                    "mend reapply exited with status %s", result.returncode
                )
        except subprocess.TimeoutExpired:
            logger.warning(
                "mend reapply timed out after %ss", REAPPLY_TIMEOUT_SECS
            )
        except OSError as exc:
            logger.warning("failed to execute mend reapply: %s", exc)
