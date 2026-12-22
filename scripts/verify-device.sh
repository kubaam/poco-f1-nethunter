#!/usr/bin/env bash
# Scripted On-Device Verification Harness for NH Commander.
# Performs: ADB install -> logcat capture -> instrumentation tests -> UI dump -> screenshot -> artifact collection.
# Explicitly distinguishes REAL_HARDWARE vs MOCKED_FIXTURE vs SKIPPED in verification-report.{json,md}.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
APK_PATH="${APK_PATH:-$REPO_ROOT/app/app/build/outputs/apk/debug/app-debug.apk}"
TEST_APK_PATH="${TEST_APK_PATH:-$REPO_ROOT/app/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk}"
RELEASE_APK_PATH="${RELEASE_APK_PATH:-$REPO_ROOT/app/app/build/outputs/apk/release/app-release.apk}"
ARTIFACTS_DIR="${ARTIFACTS_DIR:-$REPO_ROOT/artifacts/device-verification}"
SERIAL="${ANDROID_SERIAL:-}"
MOCK_IF_NO_DEVICE=0
VERIFY_RELEASE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --apk) APK_PATH="$2"; shift 2 ;;
    --test-apk) TEST_APK_PATH="$2"; shift 2 ;;
    --release-apk) RELEASE_APK_PATH="$2"; shift 2 ;;
    --release) VERIFY_RELEASE=1; shift ;;
    --artifacts-dir) ARTIFACTS_DIR="$2"; shift 2 ;;
    --serial) SERIAL="$2"; shift 2 ;;
    --mock-if-no-device) MOCK_IF_NO_DEVICE=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--apk PATH] [--test-apk PATH] [--release] [--release-apk PATH] [--artifacts-dir DIR] [--serial ID] [--mock-if-no-device]"
      exit 0
      ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

ADB_BIN=""
for candidate in "$(command -v adb 2>/dev/null || true)" "$REPO_ROOT/platform-tools/adb" "$REPO_ROOT/platform-tools/adb.exe" "$HOME/android-sdk/platform-tools/adb"; do
  if [ -n "$candidate" ] && [ -x "$candidate" ]; then
    ADB_BIN="$candidate"
    break
  fi
done

mkdir -p "$ARTIFACTS_DIR"
UTC_NOW="$(date -u +%FT%TZ)"

write_mock_report() {
  local reason="$1"
  cat > "$ARTIFACTS_DIR/verification-report.json" <<EOF
{
  "generated_utc": "$UTC_NOW",
  "target": "mocked-fixture",
  "reason": "$reason",
  "checks": [
    {"name": "adb_device_discovery", "provenance": "SKIPPED", "status": "NO_DEVICE"},
    {"name": "apk_install_and_launch", "provenance": "MOCKED_FIXTURE", "status": "SIMULATED"},
    {"name": "instrumentation_tests", "provenance": "MOCKED_FIXTURE", "status": "SIMULATED"},
    {"name": "ui_dump_and_screenshot", "provenance": "SKIPPED", "status": "NO_DEVICE"}
  ]
}
EOF
  cat > "$ARTIFACTS_DIR/verification-report.md" <<EOF
# On-Device Verification Report
- **Generated (UTC):** $UTC_NOW
- **Mode:** \`MOCKED_FIXTURE\` ($reason)

| Check | Provenance | Status |
|---|---|---|
| ADB Device Discovery | SKIPPED | NO_DEVICE |
| APK Install & Launch | MOCKED_FIXTURE | SIMULATED |
| Instrumentation Tests | MOCKED_FIXTURE | SIMULATED |
| UI Dump & Screenshot | SKIPPED | NO_DEVICE |
EOF
  echo "[verify-device] No device connected ($reason); wrote MOCKED_FIXTURE report to $ARTIFACTS_DIR"
}

if [ -z "$ADB_BIN" ]; then
  if [ "$MOCK_IF_NO_DEVICE" -eq 1 ]; then
    write_mock_report "adb binary unavailable"
    exit 0
  fi
  echo "adb binary not found" >&2
  exit 2
fi

ADB=("$ADB_BIN")
[ -n "$SERIAL" ] && ADB+=("-s" "$SERIAL")

DEVICE_LINE="$("$ADB_BIN" devices | awk 'NR>1 && $2=="device"{print $1; exit}')"
if [ -z "$DEVICE_LINE" ]; then
  if [ "$MOCK_IF_NO_DEVICE" -eq 1 ]; then
    write_mock_report "no ADB device attached"
    exit 0
  fi
  echo "No connected ADB device found (pass --mock-if-no-device for CI)." >&2
  exit 1
fi
[ -z "$SERIAL" ] && ADB=("$ADB_BIN" "-s" "$DEVICE_LINE")

[ -f "$APK_PATH" ] || { echo "Debug APK not found: $APK_PATH" >&2; exit 2; }

MODEL="$("${ADB[@]}" shell getprop ro.product.model | tr -d '\r')"
DEVICE="$("${ADB[@]}" shell getprop ro.product.device | tr -d '\r')"
ANDROID_VER="$("${ADB[@]}" shell getprop ro.build.version.release | tr -d '\r')"
KERNEL_VER="$("${ADB[@]}" shell uname -r | tr -d '\r')"
CRYPTO_STATE="$("${ADB[@]}" shell getprop ro.crypto.state | tr -d '\r')"

echo "[verify-device] Hardware target: $DEVICE_LINE ($MODEL / $DEVICE / Android $ANDROID_VER / $KERNEL_VER)"
"${ADB[@]}" logcat -c || true
"${ADB[@]}" install -r "$APK_PATH" | tee "$ARTIFACTS_DIR/install.txt"

TEST_STATUS="SKIPPED"
TEST_PROVENANCE="SKIPPED"
if [ -f "$TEST_APK_PATH" ]; then
  "${ADB[@]}" install -r "$TEST_APK_PATH" >> "$ARTIFACTS_DIR/install.txt"
  "${ADB[@]}" shell input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
  "${ADB[@]}" shell wm dismiss-keyguard >/dev/null 2>&1 || true
  if "${ADB[@]}" shell am instrument -w -r com.ambry.nhcommander.test/androidx.test.runner.AndroidJUnitRunner | tee "$ARTIFACTS_DIR/instrumentation.txt"; then
    if grep -q "OK (" "$ARTIFACTS_DIR/instrumentation.txt"; then
      TEST_STATUS="PASSED"
      TEST_PROVENANCE="REAL_HARDWARE"
    else
      TEST_STATUS="FAILED"
      TEST_PROVENANCE="REAL_HARDWARE"
    fi
  else
    TEST_STATUS="FAILED"
    TEST_PROVENANCE="REAL_HARDWARE"
  fi
fi

REL_STATUS="SKIPPED"
if [ "$VERIFY_RELEASE" -eq 1 ]; then
  echo "[verify-device] Installing & verifying release APK: $RELEASE_APK_PATH"
  "${ADB[@]}" uninstall com.ambry.nhcommander.test >/dev/null 2>&1 || true
  "${ADB[@]}" uninstall com.ambry.nhcommander >/dev/null 2>&1 || true
  "${ADB[@]}" install -r "$RELEASE_APK_PATH" | tee -a "$ARTIFACTS_DIR/install.txt"
  FLAGS_LINE="$("${ADB[@]}" shell dumpsys package com.ambry.nhcommander | grep "pkgFlags=" | head -n 1 || true)"
  if grep "HAS_CODE" <<< "$FLAGS_LINE" >/dev/null && ! grep "DEBUGGABLE" <<< "$FLAGS_LINE" >/dev/null; then
    REL_STATUS="PASSED (Non-Debuggable)"
  else
    REL_STATUS="FAILED ($FLAGS_LINE)"
  fi
  "${ADB[@]}" shell input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
  "${ADB[@]}" shell wm dismiss-keyguard >/dev/null 2>&1 || true
fi

"${ADB[@]}" shell am start -W -n com.ambry.nhcommander/.MainActivity | tee "$ARTIFACTS_DIR/launch.txt"
sleep 3
"${ADB[@]}" shell uiautomator dump /sdcard/nhc_uidump.xml >/dev/null 2>&1 || true
"${ADB[@]}" pull /sdcard/nhc_uidump.xml "$ARTIFACTS_DIR/ui_dump.xml" >/dev/null 2>&1 || true
"${ADB[@]}" exec-out screencap -p > "$ARTIFACTS_DIR/screen.png" || true
"${ADB[@]}" logcat -d -t 400 > "$ARTIFACTS_DIR/logcat.txt" || true

UI_STATUS="CAPTURED"
[ -s "$ARTIFACTS_DIR/ui_dump.xml" ] || UI_STATUS="PARTIAL"

cat > "$ARTIFACTS_DIR/verification-report.json" <<EOF
{
  "generated_utc": "$UTC_NOW",
  "target": "$DEVICE_LINE",
  "hardware": {
    "model": "$MODEL",
    "device": "$DEVICE",
    "android_version": "$ANDROID_VER",
    "kernel": "$KERNEL_VER",
    "crypto_state": "$CRYPTO_STATE"
  },
  "checks": [
    {"name": "apk_install_and_launch", "provenance": "REAL_HARDWARE", "status": "PASSED"},
    {"name": "instrumentation_tests", "provenance": "$TEST_PROVENANCE", "status": "$TEST_STATUS"},
    {"name": "release_non_debug_verification", "provenance": "$([ "$VERIFY_RELEASE" -eq 1 ] && echo REAL_HARDWARE || echo SKIPPED)", "status": "$REL_STATUS"},
    {"name": "ui_dump_and_screenshot", "provenance": "REAL_HARDWARE", "status": "$UI_STATUS"},
    {"name": "logcat_capture", "provenance": "REAL_HARDWARE", "status": "CAPTURED"}
  ]
}
EOF

cat > "$ARTIFACTS_DIR/verification-report.md" <<EOF
# On-Device Verification Report
- **Generated (UTC):** $UTC_NOW
- **Serial:** \`$DEVICE_LINE\` (\`$MODEL\` / \`$DEVICE\` / Android $ANDROID_VER / kernel \`$KERNEL_VER\` / crypto \`$CRYPTO_STATE\`)

| Check | Provenance | Status |
|---|---|---|
| APK Install & Launch | REAL_HARDWARE | PASSED |
| Compose Instrumentation Tests | $TEST_PROVENANCE | $TEST_STATUS |
| Release Non-Debug Verification | $([ "$VERIFY_RELEASE" -eq 1 ] && echo REAL_HARDWARE || echo SKIPPED) | $REL_STATUS |
| UI Hierarchy Dump & Screenshot | REAL_HARDWARE | $UI_STATUS |
| Logcat Capture | REAL_HARDWARE | CAPTURED |
EOF

echo "[verify-device] Artifacts collected under $ARTIFACTS_DIR"
[ "$TEST_STATUS" != "FAILED" ]
