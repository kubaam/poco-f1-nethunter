#!/system/bin/sh
# Smoke-test: can the internal WCN3990 run hostapd AP mode? Brings a test AP up for 8s,
# checks hostapd reaches ENABLED state, then tears down and restores Android Wi-Fi.
set -u
C=/data/local/nhsystem/kali-arm64
cmd wifi set-wifi-enabled disabled
sleep 2
rfkill unblock wifi 2>/dev/null
ip link set wlan0 down 2>/dev/null
ip addr flush dev wlan0 2>/dev/null
ip link set wlan0 up 2>/dev/null
ip addr add 10.0.0.1/24 dev wlan0 2>/dev/null
cat > /data/local/tmp/ht.conf <<EOF
interface=wlan0
driver=nl80211
ssid=NH-APTEST
hw_mode=g
channel=6
auth_algs=1
EOF
cp /data/local/tmp/ht.conf "$C/tmp/ht.conf" 2>/dev/null || { mkdir -p "$C/tmp"; cp /data/local/tmp/ht.conf "$C/tmp/ht.conf"; }
# run hostapd inside chroot for 8s
sh /data/local/tmp/kali-chroot.sh bash -c 'timeout 8 hostapd -t /tmp/ht.conf 2>&1 | grep -E "ENABLED|AP-ENABLED|Could not|failed|nl80211|Interface|driver" | head -15'
echo "=== netdev type after test ==="
iw dev wlan0 info 2>/dev/null | grep -E "type|ssid"
ip link set wlan0 down 2>/dev/null
ip addr flush dev wlan0 2>/dev/null
cmd wifi set-wifi-enabled enabled
echo "wifi restored"
