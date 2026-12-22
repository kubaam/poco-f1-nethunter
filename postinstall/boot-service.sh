#!/system/bin/sh
# Magisk boot service (service.d): idempotently mounts the Kali chroot,
# initializes /lib/modules/<kver> metadata, and starts defensive services.
# Rollback: remove /data/adb/service.d/nethunter-boot.sh
{
  i=1
  while [ "$i" -le 60 ]; do
    [ -x /data/local/nhsystem/kali-arm64/bin/bash ] && break
    sleep 5
    i=$((i + 1))
  done
  [ -x /data/local/tmp/kali-chroot.sh ] || exit 0

  K="$(uname -r)"
  SRC=/data/local/nhsystem/modules.builtin
  for base in / /data/local/nhsystem/kali-arm64; do
    D="$base/lib/modules/$K"
    mkdir -p "$D" 2>/dev/null
    [ -f "$SRC" ] && cp "$SRC" "$D/modules.builtin" 2>/dev/null || true
    : > "$D/modules.builtin.modinfo" 2>/dev/null
    for f in modules.dep modules.alias modules.symbols modules.order \
             modules.dep.bin modules.alias.bin modules.symbols.bin; do
      [ -f "$D/$f" ] || : > "$D/$f" 2>/dev/null
    done
  done

  if [ -f /data/local/tmp/start-services.sh ]; then
    cp /data/local/tmp/start-services.sh /data/local/nhsystem/kali-arm64/root/start-services.sh 2>/dev/null || true
  fi
  sh /data/local/tmp/kali-chroot.sh bash -lc 'depmod -a 2>/dev/null || true; rfkill unblock all 2>/dev/null || true; bash /root/start-services.sh >/dev/null 2>&1 || true'
  log -t nethunter-boot "chroot mounted and defensive services initialized"
} &
