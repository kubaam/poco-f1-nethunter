#!/bin/bash
# Unpack LineageOS boot.img and show where userdata encryption is configured.
set -euo pipefail
cd /root
[ -d mkb ] || git clone -q --depth 1 https://android.googlesource.com/platform/system/tools/mkbootimg mkb
rm -rf bu rd && mkdir rd
python3 mkb/unpack_bootimg.py --boot_img "/mnt/c/Users/jakub/Desktop/nethunter+++/dl/boot.img" --out bu | head -12
cd rd
if lz4 -t ../bu/ramdisk 2>/dev/null; then lz4 -dc ../bu/ramdisk | cpio -id 2>/dev/null; else gzip -dc ../bu/ramdisk | cpio -id 2>/dev/null; fi
ls
find . -name 'fstab*'
for f in $(find . -name 'fstab*'); do echo "== $f"; grep -E 'userdata|metadata' "$f" || true; done
