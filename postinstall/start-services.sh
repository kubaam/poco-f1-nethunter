#!/usr/bin/env bash
# Start defensive NetHunter Kali services inside the chroot and bind nh-panel to 127.0.0.1:8777.
# Usage: start-services.sh [--status | --stop]
# Rollback: run `start-services.sh --stop` to stop services cleanly.
set -uo pipefail

ACTION="${1:-start}"

if [ "$ACTION" = "--stop" ]; then
  pkill -f "/opt/nh-panel/app.py" 2>/dev/null || true
  for s in ssh postgresql dnsmasq apache2 bluetooth dbus; do
    service "$s" stop >/dev/null 2>&1 || true
  done
  echo "Stopped chroot services and nh-panel."
  exit 0
fi

if [ "$ACTION" != "--status" ]; then
  service dbus start >/dev/null 2>&1 || true
  service apache2 start >/dev/null 2>&1 || true
  service dnsmasq start >/dev/null 2>&1 || true
  service ssh start >/dev/null 2>&1 || true
  service bluetooth start >/dev/null 2>&1 || true
  service networking start >/dev/null 2>&1 || true
  service gpsd start >/dev/null 2>&1 || true

  mkdir -p /run/postgresql
  chown postgres:postgres /run/postgresql 2>/dev/null || true
  PV="$(find /etc/postgresql -maxdepth 1 -mindepth 1 -printf '%f\n' 2>/dev/null | head -n 1 || true)"
  if [ -n "$PV" ]; then
    pg_ctlcluster "$PV" main start >/dev/null 2>&1 || true
  fi
  sleep 1

  if [ -f /opt/nh-panel/app.py ]; then
    pgrep -f "/opt/nh-panel/app.py" >/dev/null 2>&1 || \
      NH_PANEL_HOST=127.0.0.1 nohup python3 /opt/nh-panel/app.py </dev/null >/tmp/nhpanel.log 2>&1 &
  fi
fi

echo "=== status ==="
for pair in apache2 bluetoothd dbus-daemon dnsmasq gpsd postgres sshd; do
  if pgrep -x "$pair" >/dev/null 2>&1; then echo "UP   $pair"; else echo "DOWN $pair"; fi
done
if pgrep -f "/opt/nh-panel/app.py" >/dev/null 2>&1; then
  echo "UP   nh-panel (127.0.0.1:8777)"
else
  echo "DOWN nh-panel"
fi
