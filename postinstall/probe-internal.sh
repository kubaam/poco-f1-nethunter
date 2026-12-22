#!/system/bin/sh
# Probe every internal-only attack surface on the device (no external hardware).
echo "=== Wi-Fi interface modes (internal) ==="
iw phy phy0 info 2>/dev/null | sed -n '/Supported interface modes/,/Band/p' | grep '\*'
echo "=== AP mode support (evil twin / hostapd-mana) ==="
iw phy phy0 info 2>/dev/null | grep -q '\* AP' && echo "AP: YES" || echo "AP: no"
echo "=== Bluetooth ==="
command -v hciconfig >/dev/null 2>&1 || true
getprop | grep -iE 'bluetooth' | head -3
ls /sys/class/bluetooth 2>/dev/null | tr '\n' ' '; echo
echo "=== NFC ==="
[ -e /sys/class/nfc/nfc0 ] && echo "NFC: present" || getprop ro.boot.product.hardware.sku >/dev/null; \
  (pm list features 2>/dev/null | grep -qi nfc && echo "NFC: feature present") || echo "NFC: none/unknown"
echo "=== USB gadget functions (HID/BadUSB, RNDIS, mass storage) ==="
ls /config/usb_gadget/g1/functions 2>/dev/null | tr '\n' ' '; echo
for f in hid.usb0 rndis.usb0 mass_storage.0; do
  if mkdir /config/usb_gadget/g1/functions/$f 2>/dev/null; then echo "can create: $f"; rmdir /config/usb_gadget/g1/functions/$f; else echo "exists/ok: $f"; fi
done
echo "=== HID keyboard tool ==="
ls -l /system/xbin/hid-keyboard /data/adb/modules/*/system/xbin/hid-keyboard 2>/dev/null | head -2
echo "=== GPS (wardriving) ==="
pm list features 2>/dev/null | grep -i location.gps | head -1 || echo "gps feature unknown"
