#!/bin/bash
# Builds a Kali NetHunter kernel for Xiaomi Poco F1 (beryllium) on LineageOS 22.2
# and packs it as an AnyKernel3 flashable zip. Run inside WSL Ubuntu 24.04.
# Usage: ./build-kernel.sh [OUT_DIR]   (default OUT_DIR = script dir /out)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="${1:-$HERE/out}"
WORK="$HOME/nh-kernel"
KSRC="$WORK/android_kernel_xiaomi_sdm845"
CLANG_DIR="$WORK/clang-r522817"
NH_BUILDER="$WORK/kali-nethunter-kernel"
AK3="$WORK/AnyKernel3"
JOBS="$(nproc)"

log() { echo "[$(date -u +%H:%M:%S)] $*"; }

mkdir -p "$WORK" "$OUT_DIR"

log "apt deps"
sudo apt-get update -qq
sudo apt-get install -y -qq build-essential bc bison flex libssl-dev libelf-dev \
  libncurses-dev dwarves cpio xz-utils lz4 zstd python3 python-is-python3 git curl \
  zip unzip rsync ccache gcc-aarch64-linux-gnu gcc-arm-linux-gnueabi \
  binutils-aarch64-linux-gnu binutils-arm-linux-gnueabi device-tree-compiler

log "sources"
[ -d "$KSRC/.git" ] || git clone --depth 1 -b lineage-22.2 \
  https://github.com/LineageOS/android_kernel_xiaomi_sdm845 "$KSRC"
[ -d "$NH_BUILDER/.git" ] || git clone --depth 1 \
  https://gitlab.com/kalilinux/nethunter/build-scripts/kali-nethunter-kernel.git "$NH_BUILDER"
[ -d "$AK3/.git" ] || git clone --depth 1 https://github.com/osm0sis/AnyKernel3 "$AK3"
if [ ! -x "$CLANG_DIR/bin/clang" ]; then
  mkdir -p "$CLANG_DIR"
  curl -fL --retry 5 -o "$WORK/clang.tar.gz" \
    "https://android.googlesource.com/platform/prebuilts/clang/host/linux-x86/+archive/refs/heads/android15-release/clang-r522817.tar.gz"
  tar -xzf "$WORK/clang.tar.gz" -C "$CLANG_DIR"
  rm -f "$WORK/clang.tar.gz"
fi
"$CLANG_DIR/bin/clang" --version | head -1

log "NetHunter patches"
cd "$KSRC"
for p in "$NH_BUILDER"/patches/4.09/*.patch; do
  name="$(basename "$p")"
  if git apply --check -p1 "$p" 2>/dev/null; then
    git apply -p1 "$p" && log "applied $name"
  elif git apply --check -R -p1 "$p" 2>/dev/null; then
    log "already applied $name"
  else
    # Fail loudly: a half-patched tree gives a kernel without injection support.
    log "PATCH FAILED: $name"; git apply --check -v -p1 "$p" || true; exit 1
  fi
done

MAKE=(make -j"$JOBS" O=out ARCH=arm64 SUBARCH=arm64
  CC="ccache clang" HOSTCC=clang HOSTCXX=clang++
  CLANG_TRIPLE=aarch64-linux-gnu- CROSS_COMPILE=aarch64-linux-gnu-
  CROSS_COMPILE_ARM32=arm-linux-gnueabi-
  LOCALVERSION=-nethunter
  # Old ath6kl/ath9k USB drivers trip newer clang warnings that the tree turns into errors.
  KCFLAGS=-Wno-error)
export PATH="$CLANG_DIR/bin:$PATH"

log "config"
"${MAKE[@]}" vendor/xiaomi/mi845_defconfig vendor/xiaomi/beryllium.config
NH_SYMS=(
  SYSVIPC SYSVIPC_SYSCTL POSIX_MQUEUE
  CFG80211_WEXT MAC80211 MAC80211_MESH
  BT_RFCOMM BT_HCIBTUSB BT_HCIBTUSB_BCM BT_HCIBTUSB_RTL BT_HCIUART BT_HCIUART_H4
  BT_HCIBCM203X BT_HCIBPA10X BT_HCIBFUSB BT_HCIVHCI
  USB_RTL8150 USB_RTL8152 USB_NET_RNDIS_WLAN
  USB_CONFIGFS_F_HID USB_CONFIGFS_RNDIS USB_CONFIGFS_ECM USB_CONFIGFS_ACM
  WLAN_VENDOR_ATH ATH9K_HTC CARL9170 ATH6KL ATH6KL_USB
  WLAN_VENDOR_MEDIATEK MT7601U
  WLAN_VENDOR_RALINK RT2X00 RT2500USB RT73USB RT2800USB RT2800USB_RT33XX
  RT2800USB_RT35XX RT2800USB_RT3573 RT2800USB_RT53XX RT2800USB_RT55XX RT2800USB_UNKNOWN
  WLAN_VENDOR_REALTEK RTL8187 RTL_CARDS RTL8192CU RTL8XXXU RTL8XXXU_UNTESTED
  WLAN_VENDOR_ZYDAS USB_ZD1201 ZD1211RW
)
# rtl88xxau symbol comes from the Kali patch; name it if the patch defined it.
grep -rqs "config RTL8812AU" drivers/net/wireless && NH_SYMS+=(RTL8812AU)
grep -rqs "config 88XXAU" drivers/net/wireless && NH_SYMS+=(88XXAU)
for s in "${NH_SYMS[@]}"; do scripts/config --file out/.config -e "$s"; done
# 32-bit compat vDSO needs an arm32 clang/as pairing this 4.9 tree mis-wires (host `as -EL`).
# 64-bit kernel is unaffected; 32-bit apps fall back to real syscalls for gettimeofday.
scripts/config --file out/.config -d COMPAT_VDSO
"${MAKE[@]}" olddefconfig

missing=()
for s in CFG80211_WEXT MAC80211 USB_CONFIGFS_F_HID BT_HCIBTUSB RT2800USB RTL8187 ATH9K_HTC; do
  grep -q "^CONFIG_$s=y" out/.config || missing+=("$s")
done
[ ${#missing[@]} -eq 0 ] || { log "config missing: ${missing[*]}"; exit 1; }

log "build ($JOBS jobs)"
"${MAKE[@]}" 2>&1 | tee "$OUT_DIR/build.log" | grep -E "error|warning: unused|Image" || true
IMG="out/arch/arm64/boot/Image.gz-dtb"
[ -f "$IMG" ] || { log "no $IMG, see $OUT_DIR/build.log"; tail -40 "$OUT_DIR/build.log"; exit 1; }

log "AnyKernel3"
STAGE="$WORK/ak3-stage"; rm -rf "$STAGE"; cp -R "$AK3" "$STAGE"; rm -rf "$STAGE/.git"
cp "$IMG" "$STAGE/Image.gz-dtb"
# No-encryption overlay (needs Magisk in the ramdisk): ramdisk/ is merged into the boot ramdisk.
cp -R "$HERE/ramdisk/." "$STAGE/ramdisk/"
sed -i 's/\r$//' "$STAGE/ramdisk/overlay.d/nofbe.rc" "$STAGE/ramdisk/overlay.d/sbin/fstab.qcom"
cat > "$STAGE/anykernel.sh" <<'EOF'
### AnyKernel3 Ramdisk Mod Script
properties() { '
kernel.string=NetHunter kernel for Poco F1 (LineageOS 22.2)
do.devicecheck=1
do.modules=0
do.systemless=1
do.cleanup=1
do.cleanuponabort=0
device.name1=beryllium
device.name2=pocophonef1
supported.versions=
'; }
BLOCK=/dev/block/bootdevice/by-name/boot;
IS_SLOT_DEVICE=0;
RAMDISK_COMPRESSION=auto;
PATCH_VBMETA_FLAG=auto;
. tools/ak3-core.sh;
dump_boot;
# First-stage fstab in the ramdisk: drop FBE so /data is never encrypted.
for f in $RAMDISK/system/etc/fstab.qcom $RAMDISK/fstab.qcom; do
  [ -f $f ] && sed -i -E 's/fileencryption=[^,[:space:]]+,?//' $f;
done;
[ -f $RAMDISK/overlay.d/sbin/fstab.qcom ] || abort "overlay fstab missing";
set_perm 0 0 0644 $RAMDISK/overlay.d/nofbe.rc $RAMDISK/overlay.d/sbin/fstab.qcom;
write_boot;
EOF
VER="$(cat out/include/config/kernel.release)"
ZIP="$OUT_DIR/nethunter-kernel-beryllium-los22.2-$VER.zip"
(cd "$STAGE" && zip -r9 -q "$ZIP" . -x '*.md' 'LICENSE')
cp "$IMG" "$OUT_DIR/Image.gz-dtb"
# RAM-only test image: LOS 22.2 boot.img with our kernel swapped in, for `fastboot boot`.
LOS_BOOT="${LOS_BOOT:-$HERE/../dl/boot.img}"
if [ -f "$LOS_BOOT" ]; then
  MKB="$WORK/mkbootimg"
  [ -d "$MKB/.git" ] || git clone --depth 1 https://android.googlesource.com/platform/system/tools/mkbootimg "$MKB"
  UNP="$WORK/boot-unpacked"; rm -rf "$UNP"
  python3 "$MKB/unpack_bootimg.py" --boot_img "$LOS_BOOT" --out "$UNP" --format=mkbootimg > "$WORK/mkargs"
  cp "$IMG" "$UNP/kernel"
  eval "python3 $MKB/mkbootimg.py $(cat "$WORK/mkargs") --output $OUT_DIR/boot-nethunter-test.img"
  log "test image: $OUT_DIR/boot-nethunter-test.img"
else
  log "skip test image: $LOS_BOOT not found"
fi
sha256sum "$ZIP" "$OUT_DIR/Image.gz-dtb"
log "done: $ZIP"
