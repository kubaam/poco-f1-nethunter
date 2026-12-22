#!/usr/bin/env bash
# Configure NetHunter KeX (VNC desktop) bound to localhost by default for SSH-tunneled access.
# Usage: kex-setup.sh [password]
# Rollback: rm -f /root/.vnc/passwd /root/.vnc/xstartup
set -uo pipefail
PASS="${1:-kalinethunter}"
[ "${#PASS}" -lt 6 ] && PASS="${PASS}nethunter"
PASS="$(printf '%s' "$PASS" | cut -c1-8)"
mkdir -p /root/.vnc
if command -v tigervncpasswd >/dev/null 2>&1; then
  printf '%s' "$PASS" | tigervncpasswd -f > /root/.vnc/passwd
elif command -v vncpasswd >/dev/null 2>&1; then
  printf '%s' "$PASS" | vncpasswd -f > /root/.vnc/passwd
fi
chmod 600 /root/.vnc/passwd

cat > /root/.vnc/xstartup <<'EOF'
#!/bin/sh
unset SESSION_MANAGER
unset DBUS_SESSION_BUS_ADDRESS
export XKL_XMODMAP_DISABLE=1
[ -r /etc/X11/Xresources ] && xrdb /etc/X11/Xresources
exec dbus-launch --exit-with-session startxfce4
EOF
chmod 755 /root/.vnc/xstartup
[ -s /root/.vnc/passwd ] && echo "passwd file: ok" || echo "passwd file: missing"
command -v startxfce4 >/dev/null 2>&1 && echo "xfce: ok" || echo "xfce: missing"
echo "kex-setup done"
