#!/system/bin/sh
# Read-only hardware capability probe for internal wireless, Bluetooth, NFC, and GPS.
echo "=== Wi-Fi interface modes (internal) ==="
iw phy phy0 info 2>/dev/null | sed -n '/Supported interface modes/,/Band/p' | grep '\*' || true
echo "=== Bluetooth ==="
getprop | grep -iE 'bluetooth' | head -n 3 || true
ls /sys/class/bluetooth 2>/dev/null | tr '\n' ' '; echo
echo "=== NFC ==="
if [ -e /sys/class/nfc/nfc0 ]; then
  echo "NFC: present"
else
  (pm list features 2>/dev/null | grep -qi nfc && echo "NFC: feature present") || echo "NFC: none/unknown"
fi
echo "=== GPS ==="
pm list features 2>/dev/null | grep -i location.gps | head -n 1 || echo "gps feature unknown"
