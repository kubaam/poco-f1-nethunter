# Changelog

## v2.2.0 — Auto-Monitor & Web Path Hygiene
- **Added:** sequential Auto-Monitor loop, sensitive web path probe (`/.env`, `/.git/HEAD`, `/metrics`, …), Wi-Fi channel congestion, inventory transport filter, pipeline stages in the HTML report, and `verify-device --release` (this flag uninstalls the app first, which erases its data).
- **Added:** a new BSSID advertising an already known SSID is reported once as `WIFI-BSSID-DRIFT`.
- **Fixed:** WPA2/WPA3 networks were flagged as legacy because `iw` prints the `Privacy` capability before `RSN`.
- **Fixed:** redirects and servers that answer 200 to every path are no longer reported as exposed files.
- **Fixed:** Auto-Monitor no longer switches to the Findings tab after each cycle.

## v2.0.0 — Defensive Security Assessment & Device-Readiness Workbench
- **Android APK (`app/`):** Rebuilt as a standalone Material 3 / Jetpack Compose workbench (`Readiness`, `Checks`, `Pipeline`, `Reports`, `Audit` tabs) with ViewModel state management, explicit target allowlists, Dry-Run default guardrail, guided check cards (`what it checks`, `risk context`, `safe rollback`), 5-stage normalization pipeline, JSON/Markdown/SARIF 2.1.0 exporters, JVM unit tests, and Compose instrumentation tests.
- **Companion Panel (`nh-panel/`):** Hardened loopback-first HTTP server (`127.0.0.1:8777`), bearer-token guard for non-loopback binds, `TargetAllowlist` + UTC JSONL `AuditLogger`, 5-stage pipeline (`pipeline.py`), and pinned adapter SHA-256 verifier (`adapters.py`).
- **GPT Tool (`gpt/fix_gpt.py`):** Added read-only `audit`, `--dry-run` `repair`, `verify`, and SHA-256 rollback manifest generation with deterministic `pytest` coverage.
- **Automation & QA:** Removed offensive scripts, hardened idempotent `postinstall/*.sh`, added `scripts/verify-device.{sh,ps1}` with `REAL_HARDWARE` vs `MOCKED_FIXTURE` provenance reporting, and added GitHub Actions CI/CD workflows.

## v1.0.0 — Initial Poco F1 NetHunter Prototype
- Initial LineageOS 22.2 kernel build scripts, GPT repair script, and prototype Kotlin control panel.
