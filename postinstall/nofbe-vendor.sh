#!/system/bin/sh
# Disable FBE in vendor fstab in place (18-byte replacement).
# Supports --dry-run to inspect current bytes without modifying /dev/block/sde48.
# Rollback: dd if=/data/local/tmp/fstab-region.bak of=/dev/block/sde48 bs=1 seek=$((OFF - 4096)) count=8192
set -e
PHYS=/dev/block/sde48
OFF=$((2162464 * 512 + 28767813))
OLD="fileencryption=ice"
NEW="nofbe_____________"
DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1

[ "$(readlink -f /sys/dev/block/259:38)" != "" ] || { echo "no 259:38"; exit 1; }
cur="$(dd if="$PHYS" bs=1 skip="$OFF" count=18 2>/dev/null)"
if [ "$cur" = "$NEW" ]; then echo "already patched"; exit 0; fi
[ "$cur" = "$OLD" ] || { echo "unexpected bytes: '$cur'"; exit 1; }

if [ "$DRY_RUN" -eq 1 ]; then
  echo "DRY-RUN: matched '$OLD' at $PHYS+$OFF; would back up 8192B and write '$NEW'"
  exit 0
fi

dd if="$PHYS" bs=1 skip="$((OFF - 4096))" count=8192 of=/data/local/tmp/fstab-region.bak 2>/dev/null
blockdev --setrw "$PHYS"
printf '%s' "$NEW" | dd of="$PHYS" bs=1 seek="$OFF" count=18 2>/dev/null
sync
now="$(dd if="$PHYS" bs=1 skip="$OFF" count=18 2>/dev/null)"
[ "$now" = "$NEW" ] || { echo "write verify failed: '$now'"; exit 1; }
echo "patched at $PHYS+$OFF (backup: /data/local/tmp/fstab-region.bak)"
