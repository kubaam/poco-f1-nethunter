#!/bin/bash
# Configure NetHunter KeX (VNC desktop) so it launches with one tap: set the VNC
# password and point xstartup at XFCE. Runs inside the Kali chroot as root.
set -uo pipefail
PASS="${1:-kalinethunter}"
# VNC requires 6..8 chars; truncate/pad into range.
[ ${#PASS} -lt 6 ] && PASS="${PASS}nethunter"
PASS="$(printf '%s' "$PASS" | cut -c1-8)"
mkdir -p /root/.vnc
# -f reads the password from stdin and writes the passwd file to stdout (no tty needed).
if command -v tigervncpasswd >/dev/null; then printf '%s' "$PASS" | tigervncpasswd -f > /root/.vnc/passwd
elif command -v vncpasswd >/dev/null; then printf '%s' "$PASS" | vncpasswd -f > /root/.vnc/passwd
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

echo "KeX password set to: $PASS"
[ -s /root/.vnc/passwd ] && echo "passwd file: ok ($(wc -c </root/.vnc/passwd) bytes)" || echo "passwd file: FAILED"
echo "xstartup -> XFCE"
command -v startxfce4 >/dev/null && echo "xfce: ok" || echo "xfce: MISSING"
echo "kex-setup done"
