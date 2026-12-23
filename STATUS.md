# Poco F1 (`beryllium`) Device Readiness & Workbench Status

## Reference Hardware Baseline
- **Device:** Xiaomi Poco F1 (`beryllium`, Qualcomm SDM845, UFS LUN0 4096-byte sectors)
- **OS / Recovery / Root:** LineageOS 22.2 (Android 15), TWRP 3.7.0_9, Magisk 31.1
- **Kernel:** `4.9.337-perf-nethunter` (`kernel/build-kernel.sh`), built with `CONFIG_SYSVIPC=y`, `CONFIG_POSIX_MQUEUE=y`, and `modules.builtin` index in `/lib/modules/$(uname -r)` so `modprobe`/`depmod` succeed cleanly.
- **GPT LUN0 Partitioning:** Audited and repaired with `gpt/fix_gpt.py` (legacy `win` and `esp` entries removed, `userdata` expanded to 113 GiB). Original tables archived locally (gitignored) with SHA-256 rollback manifest support.
- **Storage Encryption (`ro.crypto.state`):** `unsupported` in lab configuration (ramdisk overlay + `postinstall/nofbe-vendor.sh` with `--dry-run` and 8 KiB backup). Flagged automatically as a `HIGH` posture finding in `NH Commander` so operators retain physical/PIN safeguards or restore FBE for non-lab use.

## Defensive Companion Stack
- **Android Workbench (`com.ambry.nhcommander` v2.3.0-nethunter-suite):** Standalone Material 3 / Jetpack Compose app with `CommandSanitizer.validateTargetSyntax`, One-Tap NetHunter Command Center (KeX VNC, chroot services, USB Arsenal, 28 Kali tools, packet capture, Nikto, Nmap deep recon), `AssessmentPipeline` (5-stage normalization + JSON/Markdown/SARIF 2.1.0/HTML export), and UTC audit log.
- **Web Companion (`nh-panel/app.py`):** Bound to `127.0.0.1:8777` by default (`NH_PANEL_TOKEN` required if non-loopback), defensive checks only, `TargetAllowlist` + JSONL audit log.
- **Chroot Services (`postinstall/start-services.sh`):** `dbus`, `apache2`, `dnsmasq`, `postgresql`, `ssh` (key-only `PasswordAuthentication no`), and `nh-panel` on loopback.
- **KeX / VNC (`postinstall/kex-setup.sh`, `postinstall/vnc-test.sh`):** Bound to `-localhost yes` (`127.0.0.1:5901`) for SSH-tunneled desktop access.

## Verification Provenance Policy
Every automated test run and on-device check explicitly reports provenance:
- `REAL_HARDWARE` — executed via ADB on a physical Android device (`scripts/verify-device.{sh,ps1}`).
- `MOCKED_FIXTURE` — executed against deterministic synthetic fixtures (`pytest`, JVM unit tests, or `--mock-if-no-device` CI mode).
