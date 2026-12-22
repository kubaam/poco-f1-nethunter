#!/bin/bash
# Start all NetHunter Kali services inside the chroot and report which come up.
# Run via kali-chroot.sh.
set -uo pipefail
# dbus first (bluetooth/others need it), then the rest.
service dbus start   >/dev/null 2>&1
service apache2 start >/dev/null 2>&1
service dnsmasq start >/dev/null 2>&1
service ssh start    >/dev/null 2>&1
service bluetooth start >/dev/null 2>&1
service networking start >/dev/null 2>&1
service gpsd start   >/dev/null 2>&1
# postgres cluster needs /run + explicit cluster start
mkdir -p /run/postgresql; chown postgres:postgres /run/postgresql 2>/dev/null
PV=$(ls /etc/postgresql 2>/dev/null | head -1)
[ -n "$PV" ] && pg_ctlcluster "$PV" main start >/dev/null 2>&1
sleep 2

# web control panel
pgrep -f nh-panel.py >/dev/null || nohup python3 /usr/local/bin/nh-panel.py >/tmp/nhpanel.log 2>&1 &
echo "=== status ==="
for pair in apache2 bluetoothd dbus-daemon dnsmasq gpsd postgres sshd; do
  if pgrep -x "$pair" >/dev/null 2>&1; then echo "UP   $pair"; else echo "DOWN $pair"; fi
done
