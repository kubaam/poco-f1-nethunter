#!/system/bin/sh
# Magisk boot service (service.d): at every boot mount the Kali chroot, start sshd,
# and rebuild the /lib/modules index (drivers are built-in =y; this stops modprobe/depmod
# "module not found" errors). Waits for decrypted /data (post-fs).
{
  for i in $(seq 1 60); do [ -x /data/local/nhsystem/kali-arm64/bin/bash ] && break; sleep 5; done
  [ -x /data/local/tmp/kali-chroot.sh ] || exit 0

  K=$(uname -r)
  SRC=/data/local/nhsystem/modules.builtin
  for base in / /data/local/nhsystem/kali-arm64; do
    D=$base/lib/modules/$K
    mkdir -p "$D" 2>/dev/null
    [ -f "$SRC" ] && cp "$SRC" "$D/modules.builtin" 2>/dev/null
    : > "$D/modules.builtin.modinfo" 2>/dev/null
    for f in modules.dep modules.alias modules.symbols modules.order \
             modules.dep.bin modules.alias.bin modules.symbols.bin; do
      [ -f "$D/$f" ] || : > "$D/$f" 2>/dev/null
    done
  done

  cp /data/local/tmp/start-services.sh /data/local/nhsystem/kali-arm64/root/start-services.sh 2>/dev/null
  sh /data/local/tmp/kali-chroot.sh bash -lc 'depmod -a 2>/dev/null; rfkill unblock all 2>/dev/null; bash /root/start-services.sh >/dev/null 2>&1'
  log -t nethunter-boot "chroot mounted, sshd started, modules index built"
} &
