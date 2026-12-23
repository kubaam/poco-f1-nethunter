# NH Commander — Defensive Security Assessment & Device-Readiness Workbench

[![CI](https://github.com/kubaam/poco-f1-nethunter/actions/workflows/ci.yml/badge.svg)](https://github.com/kubaam/poco-f1-nethunter/actions/workflows/ci.yml)
[![Release](https://github.com/kubaam/poco-f1-nethunter/actions/workflows/release.yml/badge.svg)](https://github.com/kubaam/poco-f1-nethunter/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/kubaam/poco-f1-nethunter?label=NH%20Commander)](https://github.com/kubaam/poco-f1-nethunter/releases/latest)
[![Stars](https://img.shields.io/github/stars/kubaam/poco-f1-nethunter?style=flat)](https://github.com/kubaam/poco-f1-nethunter/stargazers)

**NH Commander** is a standalone, defensive-first Android security assessment & device-readiness workbench (`com.ambry.nhcommander`) evolved from `kubaam/poco-f1-nethunter`. It combines a zero-CLI Material 3 / Jetpack Compose Android APK, a loopback-hardened companion web panel (`nh-panel/`), a read-only/dry-run UFS GPT storage auditor (`gpt/fix_gpt.py`), idempotent device readiness scripts (`postinstall/`), and a scripted on-device verification harness (`scripts/verify-device.{sh,ps1}`).

> **Legal:** this repo is for your own authorized security testing only. Attacking networks or
> devices you don't own or have written permission to test is illegal.
>
> **Flashing risk — read before you start.** Unlocking the bootloader, repartitioning the GPT,
> flashing a custom kernel and disabling encryption **erase all data** and can hard-brick the
> phone if a step goes wrong. Every script here is specific to the Poco F1 (beryllium) on the
> exact firmware, ROM and tool versions pinned in [`STATUS.md`](STATUS.md) — do not run them
> blindly on another device or build. Keep a full backup and a tested recovery path. You do this
> entirely at your own risk.

> **Strict White-Hat & Lab-Scoped Policy:** Every module enforces explicit target allowlists, dry-run previews, permission pre-checks, and UTC audit logs. Exploit payloads, credential crackers, rogue AP / deauth floods, and evasion tooling are explicitly excluded. See [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) and [SECURITY.md](SECURITY.md).

---

## Architecture

```mermaid
flowchart TD
    User["Operator (Zero-CLI UI)"] --> APK["NH Commander APK (Compose + ViewModel)"]
    User --> WebUI["nh-panel Web UI (127.0.0.1:8777)"]

    APK --> Guard["Guardrails: Allowlist + Dry-Run + Audit Log"]
    WebUI --> Guard

    Guard --> Checks["Guided Readiness & Posture Checks"]
    Checks --> Device["Device Probe (Kernel, FBE, SELinux, Chroot, Services)"]
    Checks --> GPT["gpt/fix_gpt.py (Read-Only Audit & Rollback Manifest)"]
    Checks --> Adapters["Pinned Adapters (adapters/manifest.json + SHA-256)"]

    Device --> Pipeline["5-Stage Pipeline"]
    Imports["Imported Reports (Nmap XML/gnmap, ZAP JSON, SARIF 2.1.0)"] --> Pipeline
    Pipeline --> Stages["inventory -> posture_audit -> normalize -> deduplicate -> export"]
    Stages --> Exports["Prioritized Exports: JSON / Markdown / SARIF 2.1.0"]
```

---

## 60-Second Quickstart

### 1. Run Python Unit Tests & 5-Stage Pipeline Locally
```bash
pytest -v tests/
python nh-panel/pipeline.py \
  --nmap-xml tests/fixtures/nmap_sample.xml \
  --zap-json tests/fixtures/zap_sample.json \
  --sarif-json tests/fixtures/sarif_sample.json \
  --format markdown
```

### 2. Start the Hardened Companion Panel (Loopback Only)
```bash
python nh-panel/app.py
# Open http://127.0.0.1:8777
```

### 3. Build & Test the Standalone Android APK
```bash
cd app
./setup-sdk.sh --dry-run   # inspect toolchain steps first
./setup-sdk.sh             # installs JDK 17, Android SDK 34, Gradle 8.7 (SHA-256 verified)
./build-apk.sh --release --with-android-test
```
> Produces both the debug APK (`app-debug.apk`) and the non-debuggable release APK (`app-release.apk`, signed via `RELEASE_STORE_FILE` env vars when provided or local keystore fallback for on-device testing).

### 4. Run On-Device Verification Harness (ADB)
```bash
./scripts/verify-device.sh                    # connected Android device
./scripts/verify-device.sh --mock-if-no-device # CI / offline provenance report
```

---

## Module Matrix

| Module | Purpose | Guardrails & Verification |
|---|---|---|
| [`app/`](app/README.md) | Standalone Material 3 / Jetpack Compose APK (`Status`, `Checks`, `Auto Report`, `Findings`, `History`) | Zero-CLI NetHunter Command Center (KeX VNC, 28 Kali tools, USB Arsenal, MAC/Packet/Web/Nmap checks), `CommandSanitizer`, `FixtureCommandExecutor`, JUnit + Compose `androidTest` |
| [`nh-panel/`](nh-panel/app.py) | Loopback companion API/UI (`app.py`), 5-stage pipeline (`pipeline.py`), guardrails (`guardrails.py`), adapter verifier (`adapters.py`) | `127.0.0.1` default, Bearer token for non-loopback, `shell=False`, UTC JSONL audit log, `pytest` suite |
| [`gpt/fix_gpt.py`](gpt/fix_gpt.py) | Read-only 4096B UFS GPT health auditor, `--dry-run` repair planner, SHA-256 rollback manifest generator | CRC32 validation, overlap check, zero-write audit/dry-run modes, synthetic UFS `pytest` tests |
| [`postinstall/`](postinstall/setup-all.sh) | Idempotent chroot mounter, service startup, passive wireless inventory helpers, readiness verifier | `bash -n` & `shellcheck` clean, `--dry-run` / `--unmount` / `--stop` rollback flags |
| [`kernel/`](kernel/build-kernel.sh) | Reproducible Poco F1 (`beryllium`) LineageOS 22.2 NetHunter kernel build + AnyKernel3 packaging | Portable path resolution, `CONFIG_SYSVIPC=y`, verified `modules.builtin` |
| [`adapters/manifest.json`](adapters/manifest.json) | Pinned optional companion tool versions, licenses, and SHA-256 checksums | No unverified live auto-downloads; graceful `FALLBACK_ACTIVE` when binaries are absent |
| [`scripts/`](scripts/verify-device.sh) | Scripted ADB install, `logcat`, `am instrument`, `uiautomator dump`, screenshot & artifact collector | Explicit `REAL_HARDWARE` vs `MOCKED_FIXTURE` provenance table |

---

## Assessment Pipeline & Metrics

NH Commander measures quality strictly by **diagnostic accuracy, deterministic parsing, duplicate/false-positive reduction, recovery reliability, and workflow completion**:

1. **`inventory`** — Captures kernel, crypto (`ro.crypto.state`), SELinux, chroot status, services, and listening sockets (explicitly tagging `REAL HARDWARE` vs `DEMO FIXTURE`).
2. **`posture_audit`** — Evaluates storage encryption, permissive MAC, GPT CRC health, SSH `PasswordAuthentication`, and wildcard (`0.0.0.0`) listeners.
3. **`normalize`** — Ingests Nmap XML / grepable (`-oG`), OWASP ZAP JSON, and SARIF 2.1.0 into one canonical `Finding` schema.
4. **`deduplicate`** — Computes canonical `SHA-256(rule_id | asset | port)` fingerprints, merges corroborating sources, and reports raw vs. deduplicated counts.
5. **`export`** — Ranks findings by `severity * confidence` and exports deterministic **JSON**, **Markdown**, and **SARIF 2.1.0**.

---

## Documentation

- [Android Workbench Guide (`app/README.md`)](app/README.md)
- [Hardware & Device Readiness Status (`STATUS.md`)](STATUS.md)
- [Responsible Use Policy (`RESPONSIBLE_USE.md`)](RESPONSIBLE_USE.md)
- [Security Policy (`SECURITY.md`)](SECURITY.md)
- [Contributing Guide (`CONTRIBUTING.md`)](CONTRIBUTING.md)
- [Changelog (`CHANGELOG.md`)](CHANGELOG.md)
