# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Because `mend` interacts with privileged package-manager hooks, `pkexec`, system
files under `/usr`, and crash/core-dump artifacts, please report potential
vulnerabilities privately using **GitHub Security Advisories**
(`Security` → `Advisories` → `Report a vulnerability` on this repository).

Please include:
- Affected command or component (e.g. `reapply`, `privileged-apply`, `asar`, `redact`, `daemon`, `mcp`)
- Steps to reproduce or a minimal proof of concept
- Distro, package manager, and `mend --version`

## Security Model Summary

- **Privilege boundary:** Package-manager hooks run as root only to validate
  previously approved diffs and atomically replace verified package-owned
  targets. Hooks never open user SQLite databases or read user home files as
  root, and never run AI agents or `verify_cmd` as root.
- **Explicit approval:** Privileged file patches require interactive `pkexec`
  approval, creating root-owned approval markers and backups under
  `/var/lib/mend`. Imported patches start disabled until reviewed and enabled.
- **Core-dump privacy:** Core-dump-derived data requires explicit user consent
  (`--include-core` or interactive prompt) before entering a context bundle, and
  bundles/reports pass through secret redaction before reaching an AI agent.
- **Read-only MCP:** `mend mcp` exposes read-only tools only and never modifies
  system files, patches, or database records.

See [dist/README.md](dist/README.md#security-model) for full details.
