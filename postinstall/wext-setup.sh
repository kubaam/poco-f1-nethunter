#!/system/bin/sh
# Installs wireless helpers into the Kali chroot and NetHunter userinit.d:
#  - wext : prints the external USB Wi-Fi iface (anything that is not the internal wlan0/wlan1)
#  - wmon : puts the external adapter into monitor mode (airmon-ng) and prints the mon iface
#  - wscan: passive scan on the internal chip (managed-mode scan, the only thing it can do)
# Also auto-unblocks rfkill on boot so a freshly plugged adapter comes up usable.
set -e
C=/data/local/nhsystem/kali-arm64
UI=/data/local/userinit.d
BIN="$C/usr/local/bin"
mkdir -p "$BIN" "$UI"

cat > "$BIN/wext" <<'EOF'
#!/bin/bash
# First wlan* interface that is not the internal chip (wlan0/wlan1).
for i in $(ls /sys/class/net | grep '^wlan'); do
  case "$i" in wlan0|wlan1) ;; *) echo "$i"; exit 0;; esac
done
# Fall back to a device whose driver is a known external USB module.
for i in /sys/class/net/wlan*; do
  drv=$(basename "$(readlink -f "$i/device/driver" 2>/dev/null)")
  case "$drv" in 88XXAU|rtl8xxxu|rt2800usb|mt7601u|ath9k_htc|carl9170|rtl8187)
    echo "$(basename "$i")"; exit 0;; esac
done
echo "" >&2; exit 1
EOF

cat > "$BIN/wmon" <<'EOF'
#!/bin/bash
# Put the external adapter into monitor mode. Usage: wmon [channel]
set -e
IF=$(wext) || { echo "no external USB Wi-Fi adapter found (plug one in)"; exit 1; }
echo "[*] external adapter: $IF"
airmon-ng check kill >/dev/null 2>&1 || true
airmon-ng start "$IF" >/dev/null 2>&1 || { ip link set "$IF" down; iw dev "$IF" set type monitor; ip link set "$IF" up; }
MON=$(iw dev | awk '/Interface/{i=$2} /type monitor/{print i}' | head -1)
MON=${MON:-${IF}mon}
[ -n "${1:-}" ] && iw dev "$MON" set channel "$1" 2>/dev/null || true
echo "[+] monitor iface: $MON"; iw dev "$MON" info | grep -E "type|channel" || true
EOF

cat > "$BIN/wscan" <<'EOF'
#!/bin/bash
# Passive network scan on the INTERNAL chip (managed-mode scan; no injection/monitor).
IF=${1:-wlan0}
iw dev "$IF" scan 2>/dev/null | awk '
/^BSS/{b=$2} /SSID:/{s=substr($0,index($0,":")+2)} /signal:/{sig=$2}
/freq:/{f=$2} /SSID:/{printf "%-20s %-6s %sdBm  %s\n", s, f, sig, b}' | sort -u
EOF

chmod 755 "$BIN/wext" "$BIN/wmon" "$BIN/wscan"

# NetHunter userinit: unblock rfkill and preload external USB wifi drivers at boot.
cat > "$UI/50-wext.sh" <<'EOF'
#!/system/bin/sh
rfkill unblock all 2>/dev/null || true
for m in rtl8xxxu mac80211 cfg80211 rt2800usb mt7601u ath9k_htc; do
  modprobe $m 2>/dev/null || true
done
EOF
chmod 755 "$UI/50-wext.sh"
echo "wext-setup done"
