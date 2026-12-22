#!/system/bin/sh
# Installs read-only passive wireless diagnostic helpers into the Kali chroot:
#  - wext : detects an external USB Wi-Fi interface (non-wlan0/wlan1)
#  - wscan: passive managed-mode scan on wlan0 (lists SSID, freq, signal, BSSID)
# Rollback: remove /usr/local/bin/wext /usr/local/bin/wscan and /data/local/userinit.d/50-wext.sh
set -e

C=/data/local/nhsystem/kali-arm64
UI=/data/local/userinit.d
BIN="$C/usr/local/bin"
mkdir -p "$BIN" "$UI"

cat > "$BIN/wext" <<'EOF'
#!/usr/bin/env bash
for i in $(find /sys/class/net -maxdepth 1 -name 'wlan*' -printf '%f\n' | sort); do
  case "$i" in wlan0|wlan1) ;; *) echo "$i"; exit 0;; esac
done
for i in /sys/class/net/wlan*; do
  [ -e "$i" ] || continue
  drv="$(basename "$(readlink -f "$i/device/driver" 2>/dev/null || true)")"
  case "$drv" in
    88XXAU|rtl8xxxu|rt2800usb|mt7601u|ath9k_htc|carl9170|rtl8187)
      basename "$i"; exit 0;;
  esac
done
exit 1
EOF

cat > "$BIN/wscan" <<'EOF'
#!/usr/bin/env bash
# Passive managed-mode scan on the internal interface (read-only posture inventory).
IF="${1:-wlan0}"
iw dev "$IF" scan 2>/dev/null | awk '
/^BSS/{b=$2} /SSID:/{s=substr($0,index($0,":")+2)} /signal:/{sig=$2}
/freq:/{f=$2} /SSID:/{printf "%-24s %-6s %sdBm  %s\n", s, f, sig, b}' | sort -u
EOF

chmod 755 "$BIN/wext" "$BIN/wscan"

cat > "$UI/50-wext.sh" <<'EOF'
#!/system/bin/sh
rfkill unblock all 2>/dev/null || true
for m in rtl8xxxu mac80211 cfg80211 rt2800usb mt7601u ath9k_htc; do
  modprobe "$m" 2>/dev/null || true
done
EOF
chmod 755 "$UI/50-wext.sh"
echo "wext-setup done"
