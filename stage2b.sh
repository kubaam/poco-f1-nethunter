#!/usr/bin/env bash
# Stage 2b (phone in TWRP): Magisk-patch boot partition, flash NetHunter kernel AK3 zip, format /data, reboot.
set -uo pipefail
export MSYS_NO_PATHCONV=1
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
W="${REPO_ROOT:-$SCRIPT_DIR}"
ADB="${ADB_BIN:-$W/platform-tools/adb}"
[ -x "$ADB" ] || ADB="${ADB_BIN:-$W/platform-tools/adb.exe}"
MG="${MAGISK_UNPACKED:-$W/mg/x}"
KZIP="$(find "$W/kernel/out" -maxdepth 1 -name 'nethunter-kernel-*.zip' -printf '%f\n' 2>/dev/null | head -n 1 || true)"

log() { echo "[$(date +%H:%M:%S)] $*"; }
die() { log "FAIL: $*"; exit 1; }
sh_() { "$ADB" shell "$@"; }

grep -q "recovery$" < <("$ADB" devices) || die "phone not in TWRP"
[ -n "$KZIP" ] || die "Kernel zip missing"

log "stage Magisk files"
sh_ 'rm -rf /tmp/mg && mkdir -p /tmp/mg' || die mkdir
for pair in libmagiskboot.so:magiskboot libmagiskinit.so:magiskinit libmagisk.so:magisk libinit-ld.so:init-ld; do
  "$ADB" push "$MG/lib/arm64-v8a/${pair%%:*}" "/tmp/mg/${pair##*:}" >/dev/null || die "push $pair"
done
for f in boot_patch.sh util_functions.sh; do
  "$ADB" push "$MG/assets/$f" "/tmp/mg/$f" >/dev/null || die "push $f"
done
sh_ 'chmod 755 /tmp/mg/*'

log "backup stock LOS boot"
sh_ 'dd if=/dev/block/bootdevice/by-name/boot of=/tmp/mg/boot.img 2>/dev/null' || die "dump boot"
"$ADB" pull /tmp/mg/boot.img "$W/dl/boot-los-installed.img" >/dev/null || die "pull boot backup"

log "Magisk patch"
out="$(sh_ 'cd /tmp/mg && KEEPVERITY=false KEEPFORCEENCRYPT=false sh boot_patch.sh /tmp/mg/boot.img 2>&1; echo RC=$?')"
echo "$out" | tail -n 15
grep -q "RC=0" <<< "$out" || die "boot_patch.sh"
sh_ '[ -s /tmp/mg/new-boot.img ]' || die "no new-boot.img"
sh_ 'dd if=/tmp/mg/new-boot.img of=/dev/block/bootdevice/by-name/boot 2>&1 && sync' || die "flash patched boot"

log "NetHunter kernel AK3"
"$ADB" push "$W/kernel/out/$KZIP" /tmp/nhkernel.zip >/dev/null || die "push kernel"
out="$(sh_ twrp install /tmp/nhkernel.zip 2>&1)"
echo "$out" | tail -n 12
grep -qiE "Error installing|Updater process ended with ERROR" <<< "$out" && die "AK3 install"

log "format data"
sh_ twrp format data 2>&1 | tail -n 5
"$ADB" reboot
log "done"
