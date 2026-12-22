#!/system/bin/sh
# Disable FBE in the vendor fstab by overwriting the 18-byte flag "fileencryption=ice"
# in place with an unknown flag of the same length (libfstab ignores unknown flags).
# Offsets come from: grep -obaF fileencryption=ice /dev/block/dm-1 and dmctl table vendor.
set -e
PHYS=/dev/block/sde48           # 259:38, backing device of dm-1 (vendor)
OFF=$((2162464 * 512 + 28767813))
OLD="fileencryption=ice"
NEW="nofbe_____________"        # 18 bytes
[ "$(readlink -f /sys/dev/block/259:38)" != "" ] || { echo "no 259:38"; exit 1; }
cur=$(dd if=$PHYS bs=1 skip=$OFF count=18 2>/dev/null)
if [ "$cur" = "$NEW" ]; then echo "already patched"; exit 0; fi
[ "$cur" = "$OLD" ] || { echo "unexpected bytes: '$cur'"; exit 1; }
dd if=$PHYS bs=1 skip=$((OFF - 4096)) count=8192 of=/data/local/tmp/fstab-region.bak 2>/dev/null
blockdev --setrw $PHYS
printf '%s' "$NEW" | dd of=$PHYS bs=1 seek=$OFF count=18 2>/dev/null
sync
now=$(dd if=$PHYS bs=1 skip=$OFF count=18 2>/dev/null)
[ "$now" = "$NEW" ] || { echo "write verify failed: '$now'"; exit 1; }
echo "patched at $PHYS+$OFF"
