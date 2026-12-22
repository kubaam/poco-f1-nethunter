#!/bin/bash
# Build the morrownr 8821cu out-of-tree driver as a loadable module against the
# already-built LOS 22.2 NetHunter kernel, so cheap RTL8811CU/8821CU 5GHz dongles work.
set -euo pipefail
WORK="$HOME/nh-kernel"
KSRC="$WORK/android_kernel_xiaomi_sdm845"
KOUT="$KSRC/out"
CLANG="$WORK/clang-r522817/bin"
DRV="$WORK/8821cu"
OUT_DIR="${1:-/mnt/c/Users/jakub/Desktop/nethunter+++/kernel/out}"
log(){ echo "[$(date +%H:%M:%S)] $*"; }

[ -f "$KOUT/.config" ] || { echo "kernel not built yet"; exit 1; }
# Module loading must be enabled in the kernel we built.
grep -q "^CONFIG_MODULES=y" "$KOUT/.config" || { echo "CONFIG_MODULES not set"; exit 1; }

[ -d "$DRV/.git" ] || git clone --depth 1 https://github.com/morrownr/8821cu-20210916 "$DRV"

export PATH="$CLANG:$PATH"
MAKE=(make -j"$(nproc)" ARCH=arm64 O="$KOUT"
  CC=clang LD=ld.lld AR=llvm-ar NM=llvm-nm OBJCOPY=llvm-objcopy
  CLANG_TRIPLE=aarch64-linux-gnu- CROSS_COMPILE=aarch64-linux-gnu-
  KCFLAGS=-Wno-error)

log "prepare modules (modpost infra)"
( cd "$KSRC" && "${MAKE[@]}" modules_prepare )

log "build 8821cu.ko"
( cd "$DRV" && make -j"$(nproc)" \
    ARCH=arm64 KSRC="$KOUT" \
    CC=clang LD=ld.lld CLANG_TRIPLE=aarch64-linux-gnu- \
    CROSS_COMPILE=aarch64-linux-gnu- KCFLAGS="-Wno-error -Wno-unknown-warning-option" \
    CONFIG_RTL8821CU=m modules )

KO=$(find "$DRV" -name '8821cu.ko' | head -1)
[ -f "$KO" ] || { echo "8821cu.ko not produced"; exit 1; }
"$CLANG/llvm-strip" --strip-debug "$KO" || true
cp "$KO" "$OUT_DIR/8821cu.ko"
modinfo "$OUT_DIR/8821cu.ko" 2>/dev/null | grep -E "vermagic|filename" || true
sha256sum "$OUT_DIR/8821cu.ko"
log "done: $OUT_DIR/8821cu.ko"
