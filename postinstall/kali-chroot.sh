#!/system/bin/sh
# Mount the NetHunter Kali chroot (idempotent) and run a command inside it as root.
# Usage (root): sh kali-chroot.sh <command...>
set -e
C=/data/local/nhsystem/kali-arm64
[ -x "$C/bin/bash" ] || { echo "no chroot at $C"; exit 1; }
mkdir -p "$C/dev" "$C/proc" "$C/sys" "$C/sdcard"
grep -q " $C/proc " /proc/mounts || mount -t proc proc "$C/proc"
grep -q " $C/sys " /proc/mounts || mount -t sysfs sysfs "$C/sys"
grep -q " $C/dev " /proc/mounts || mount -o bind /dev "$C/dev"
mkdir -p "$C/dev/pts" "$C/dev/shm"
grep -q " $C/dev/pts " /proc/mounts || mount -t devpts devpts "$C/dev/pts"
grep -q " $C/dev/shm " /proc/mounts || mount -t tmpfs tmpfs "$C/dev/shm"
grep -q " $C/sdcard " /proc/mounts || mount -o bind /data/media/0 "$C/sdcard"
printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "$C/etc/resolv.conf"
grep -q "^127.0.0.1" "$C/etc/hosts" 2>/dev/null || echo "127.0.0.1 localhost kali" >> "$C/etc/hosts"
# Android network groups so apt/_apt and non-root tools can open sockets.
grep -q "^aid_inet:" "$C/etc/group" || echo "aid_inet:x:3003:root,_apt" >> "$C/etc/group"
grep -q "^aid_net_raw:" "$C/etc/group" || echo "aid_net_raw:x:3004:root,_apt" >> "$C/etc/group"
unset LD_PRELOAD
exec chroot "$C" /usr/bin/env -i HOME=/root TERM=xterm-256color LANG=C.UTF-8 \
  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "$@"
