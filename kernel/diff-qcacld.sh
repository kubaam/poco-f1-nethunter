#!/bin/bash
cd /root/nh-kernel || exit 1
DX=dx4/drivers/staging/qcacld-3.0
MY=android_kernel_xiaomi_sdm845/drivers/staging/qcacld-3.0
echo "=== DX4 kernel version ==="; head -3 dx4/Makefile
echo "=== my kernel version ==="; head -3 android_kernel_xiaomi_sdm845/Makefile
echo "=== total qcacld files differing ==="
diff -rq "$DX" "$MY" 2>/dev/null | grep -c differ
echo "=== key monitor files ==="
for f in core/wma/src/wma_dev_if.c core/hdd/src/wlan_hdd_main.c \
         core/mac/src/pe/lim/lim_api.c core/wma/src/wma_utils.c \
         components/mlme/core/src/wlan_mlme_vdev_mgr_interface.c; do
  if [ ! -f "$DX/$f" ]; then echo "MISSING-IN-DX $f"
  elif diff -q "$DX/$f" "$MY/$f" >/dev/null 2>&1; then echo "SAME $f"
  else echo "DIFF $f  ($(diff "$DX/$f" "$MY/$f" | grep -c '^[<>]') lines)"; fi
done
