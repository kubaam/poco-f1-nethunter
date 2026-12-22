#!/usr/bin/env bash
# Unpack LineageOS boot.img and show where userdata encryption is configured.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BOOT_IMG="${1:-$SCRIPT_DIR/../dl/boot.img}"
[ -f "$BOOT_IMG" ] || { echo "boot.img not found: $BOOT_IMG" >&2; exit 2; }
WORK="${HOME}/mkboot-inspect"
mkdir -p "$WORK"
cd "$WORK"
[ -d mkb ] || git clone -q --depth 1 https://android.googlesource.com/platform/system/tools/mkbootimg mkb
rm -rf bu rd && mkdir rd
python3 mkb/unpack_bootimg.py --boot_img "$BOOT_IMG" --out bu | head -n 12
cd rd
if lz4 -t ../bu/ramdisk 2>/dev/null; then
  lz4 -dc ../bu/ramdisk | cpio -id 2>/dev/null
else
  gzip -dc ../bu/ramdisk | cpio -id 2>/dev/null
fi
find . -name 'fstab*' | while IFS= read -r f; do
  echo "== $f"
  grep -E 'userdata|metadata' "$f" || true
done
