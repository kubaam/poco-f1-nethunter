#!/usr/bin/env bash
# Stage 2: after LOS 22.2 is installed. Waits for fastboot, flashes TWRP,
# installs Magisk + NetHunter kernel (no-FBE overlay), formats /data, reboots.
set -uo pipefail
export MSYS_NO_PATHCONV=1
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${REPO_ROOT:-$SCRIPT_DIR}"
ADB="${ADB_BIN:-$ROOT/platform-tools/adb}"
[ -x "$ADB" ] || ADB="${ADB_BIN:-$ROOT/platform-tools/adb.exe}"
FB="${FASTBOOT_BIN:-$ROOT/platform-tools/fastboot}"
[ -x "$FB" ] || FB="${FASTBOOT_BIN:-$ROOT/platform-tools/fastboot.exe}"
TWRP="${TWRP_IMG:-$ROOT/dl/twrp.img}"
MAGISK="${MAGISK_ZIP:-$ROOT/dl/Magisk.apk}"
KZIP="$(find "$ROOT/kernel/out" -maxdepth 1 -name 'nethunter-kernel-*.zip' 2>/dev/null | head -n 1 || true)"

log() { echo "[$(date +%H:%M:%S)] $*"; }
die() { log "FAIL: $*"; exit 1; }

wait_for() {
  local end=$((SECONDS + $2))
  while [ "$SECONDS" -lt "$end" ]; do
    if [ "$1" = fastboot ]; then
      [ -n "$("$FB" devices 2>/dev/null)" ] && return 0
    else
      grep -q "recovery$" < <("$ADB" devices) && return 0
    fi
    sleep 3
  done
  return 1
}

[ -n "$KZIP" ] || die "Kernel zip missing in $ROOT/kernel/out"
if grep -q "recovery$" < <("$ADB" devices); then
  log "already in recovery, skip TWRP flash"
else
  log "waiting for fastboot"
  wait_for fastboot 3600 || die "no fastboot"
  "$FB" flash recovery "$TWRP" || die "flash TWRP"
  "$FB" boot "$TWRP" || die "boot TWRP"
  wait_for recovery 180 || die "TWRP adb not up"
fi
sleep 5
tw() { "$ADB" shell twrp "$@"; }

log "Magisk"
"$ADB" push "$MAGISK" /tmp/magisk.zip || die "push magisk"
tw install /tmp/magisk.zip || die "install magisk"

log "NetHunter kernel + no-FBE overlay"
"$ADB" push "$KZIP" /tmp/nhkernel.zip || die "push kernel"
tw install /tmp/nhkernel.zip || die "install kernel"

log "format data (ext4, no encryption)"
tw format data || die "format data"
"$ADB" reboot
log "done"
