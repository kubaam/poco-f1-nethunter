#!/usr/bin/env bash
# Verify KeX/VNC desktop server listens safely on localhost:5901.
export USER=root HOME=/root
vncserver -kill :1 >/dev/null 2>&1 || true
vncserver :1 -geometry 1280x720 -depth 24 -localhost yes >/tmp/vnc.log 2>&1
sleep 3
echo "=== listen ==="
(ss -tln 2>/dev/null || netstat -tln 2>/dev/null) | grep 5901 || echo "NOT LISTENING"
echo "=== xfce ==="
pgrep -x xfce4-session >/dev/null 2>&1 && echo "xfce4-session UP" || echo "xfce4-session down"
