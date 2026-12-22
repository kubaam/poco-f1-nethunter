# NH Commander Android Workbench (`app/`)

Standalone Material 3 / Jetpack Compose security assessment and device-readiness console (`com.ambry.nhcommander`).

## Key Capabilities

- **Zero-CLI Guided UI (5 Tabs):**
  - **Readiness:** Kernel, encryption (`ro.crypto.state`), SELinux, chroot/service dots, explicit target allowlist manager, and pinned optional adapter statuses.
  - **Checks:** Guided diagnostic cards showing **What it checks**, **Risk context**, and **Safe rollback**, with **Preview Dry-Run** and **Run** actions.
  - **Pipeline:** 5-stage pipeline (`inventory -> posture_audit -> normalize -> deduplicate -> export`) with built-in sample Nmap/ZAP/SARIF presets or custom pasted reports.
  - **Reports:** Severity filters, prioritized remediation queue, and one-tap **JSON / Markdown / SARIF 2.1.0** copy or save-to-file export.
  - **Audit:** Live structured command output and UTC audit ledger showing `ALLOWED`, `BLOCKED`, `PREVIEWED`, and `COMPLETED` decisions.
- **Graceful Fallback:** Works on non-rooted devices and without a Kali chroot via `FixtureCommandExecutor` (`DEMO FIXTURE` provenance badge) and built-in report normalization.

## Build & Test

```bash
./setup-sdk.sh
./build-apk.sh --with-android-test
```

Outputs:
- `app/build/outputs/apk/debug/app-debug.apk`
- `app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk`
- `app/build/test-results/testDebugUnitTest/*.xml`
