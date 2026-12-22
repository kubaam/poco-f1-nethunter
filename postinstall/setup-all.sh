#!/system/bin/sh
# Idempotent defensive device setup for NH Commander companion environment.
# Installs read-only diagnostic helpers, hardened loopback nh-panel, and boot service.
# Usage: sh setup-all.sh [--dry-run]
# Rollback: remove /data/adb/service.d/nethunter-boot.sh and /data/local/nhsystem/kali-arm64/usr/local/bin/nh-panel.py
set -u

TMP=/data/local/tmp
C=/data/local/nhsystem/kali-arm64
DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1

log(){ echo "[setup-all] $*"; }

if [ "$DRY_RUN" -eq 1 ]; then
  log "DRY-RUN: would verify root uid=0 and chroot $C/bin/bash"
  log "DRY-RUN: would copy defensive postinstall scripts into $C/root/"
  log "DRY-RUN: would install /data/adb/service.d/nethunter-boot.sh and start loopback services"
  exit 0
fi

[ "$(id -u)" = 0 ] || { echo "run as root (su)" >&2; exit 1; }
[ -x "$C/bin/bash" ] || { echo "Kali chroot missing at $C" >&2; exit 1; }

[ -f "$TMP/kali-chroot.sh" ] && chmod 755 "$TMP/kali-chroot.sh"

for s in kali-setup.sh kali-finish.sh wext-setup.sh kex-setup.sh \
         start-services.sh pg-start.sh app-config.sh extra-tools.sh verify.sh; do
  [ -f "$TMP/$s" ] && cp "$TMP/$s" "$C/root/$s" && chmod 755 "$C/root/$s"
done

for f in app.py models.py guardrails.py pipeline.py adapters.py; do
  if [ -f "$TMP/nh-panel/$f" ]; then
    mkdir -p "$C/opt/nh-panel"
    cp "$TMP/nh-panel/$f" "$C/opt/nh-panel/$f"
  fi
done

mkdir -p /data/adb/service.d
if [ -f "$TMP/boot-service.sh" ]; then
  cp "$TMP/boot-service.sh" /data/adb/service.d/nethunter-boot.sh
  chmod 755 /data/adb/service.d/nethunter-boot.sh
fi
[ -f "$TMP/modules.builtin" ] && cp "$TMP/modules.builtin" /data/local/nhsystem/modules.builtin

log "Running in-chroot defensive readiness setup"
sh "$TMP/kali-chroot.sh" bash -lc '
  for s in wext-setup.sh kex-setup.sh app-config.sh; do
    [ -f "/root/$s" ] && bash "/root/$s" kalinethunter 2>&1 | tail -5
  done
  [ -f /root/start-services.sh ] && bash /root/start-services.sh
'

K="$(uname -r)"
for base in / "$C"; do
  mkdir -p "$base/lib/modules/$K"
  [ -f /data/local/nhsystem/modules.builtin ] && cp /data/local/nhsystem/modules.builtin "$base/lib/modules/$K/modules.builtin"
  : > "$base/lib/modules/$K/modules.builtin.modinfo"
done

log "Setup complete. Install NH-Commander.apk and run Readiness check."
