#!/bin/bash
# Start the KeX/VNC XFCE desktop and confirm it listens on :1 (5901).
export USER=root HOME=/root
vncserver -kill :1 >/dev/null 2>&1
vncserver :1 -geometry 1280x720 -depth 24 -localhost no >/tmp/vnc.log 2>&1
sleep 5
echo "=== listen ==="
(ss -tln 2>/dev/null || netstat -tln 2>/dev/null) | grep 5901 || echo "NOT LISTENING"
echo "=== Xvnc ==="
pgrep -a Xtigervnc 2>/dev/null | head -1 || pgrep -a Xvnc 2>/dev/null | head -1
echo "=== log ==="
tail -4 /tmp/vnc.log
echo "=== xfce ==="
pgrep -x xfce4-session >/dev/null && echo "xfce4-session UP" || echo "xfce4-session down"
