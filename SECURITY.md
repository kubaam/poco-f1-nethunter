# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `2.x` (Defensive Workbench) | Yes |
| `1.x` (Legacy Prototype) | No — upgrade to `2.x` |

## Security Model & Guardrails

1. **Loopback Default:** `nh-panel/app.py` binds to `127.0.0.1:8777` by default. Non-loopback bindings are rejected unless `NH_PANEL_TOKEN` is set and presented via `Authorization: Bearer <token>`.
2. **Explicit Target Allowlists:** Any network or TLS audit validates targets against a user-managed allowlist (`TargetAllowlist` / `AllowlistValidator`) and rejects shell metacharacters.
3. **Dry-Run Mode:** Enabled by default in both the Android APK and companion panel so users inspect planned read-only commands and rollback instructions before execution.
4. **No Unverified Auto-Downloads:** Optional external adapters (`adapters/manifest.json`) are pinned by version and SHA-256 checksum; missing binaries degrade gracefully to built-in parsers.
5. **Backup Hardening:** Android `android:allowBackup="false"` prevents audit logs or allowlists from leaking into cloud backups.

## Reporting a Vulnerability

Please report security issues privately using GitHub Security Advisories for `kubaam/poco-f1-nethunter` rather than opening a public issue. Include reproduction steps, affected files, and proposed remediation.
