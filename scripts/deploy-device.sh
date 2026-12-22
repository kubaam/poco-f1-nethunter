#!/usr/bin/env bash
# Deploy hardened defensive companion files and restart services on connected device.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ADB="${ADB_BIN:-$REPO_ROOT/platform-tools/adb}"
[ -x "$ADB" ] || ADB="$(command -v adb || true)"
[ -n "$ADB" ] || { echo "adb not found" >&2; exit 2; }

echo "[deploy-device] Deploying companion to device..."
"$ADB" push "$REPO_ROOT/postinstall/kali-chroot.sh" /data/local/tmp/
"$ADB" push "$REPO_ROOT/postinstall/start-services.sh" /data/local/tmp/
"$ADB" push "$REPO_ROOT/postinstall/verify.sh" /data/local/tmp/
"$ADB" push "$REPO_ROOT/postinstall/setup-all.sh" /data/local/tmp/
"$ADB" push "$REPO_ROOT/postinstall/boot-service.sh" /data/local/tmp/
"$ADB" push "$REPO_ROOT/adapters/manifest.json" /data/local/tmp/adapters_manifest.json

"$ADB" shell 'rm -rf /data/local/tmp/nh-panel && mkdir -p /data/local/tmp/nh-panel'
for py in "$REPO_ROOT/nh-panel"/*.py; do
  "$ADB" push "$py" /data/local/tmp/nh-panel/
done

"$ADB" shell 'su -c "mkdir -p /data/local/nhsystem/kali-arm64/opt/nh-panel /data/local/nhsystem/kali-arm64/root"'
"$ADB" shell 'su -c "cp /data/local/tmp/nh-panel/* /data/local/nhsystem/kali-arm64/opt/nh-panel/"'
"$ADB" shell 'su -c "cp /data/local/tmp/adapters_manifest.json /data/local/nhsystem/kali-arm64/opt/adapters_manifest.json"'

"$ADB" shell 'su -c "rm -f /data/local/tmp/eviltwin /data/local/tmp/nh-auto /data/local/tmp/ap-test.sh /data/local/tmp/hid-test.sh /data/local/tmp/wpa3-tools.sh /data/local/nhsystem/kali-arm64/usr/local/bin/eviltwin /data/local/nhsystem/kali-arm64/usr/local/bin/nh-auto"'
"$ADB" shell 'su -c "chmod 755 /data/local/tmp/*.sh /data/local/nhsystem/kali-arm64/opt/nh-panel/*.py"'
"$ADB" shell 'su -c "cp /data/local/tmp/boot-service.sh /data/adb/service.d/nethunter-boot.sh && chmod 755 /data/adb/service.d/nethunter-boot.sh"'
"$ADB" shell 'su -c "cp /data/local/tmp/start-services.sh /data/local/nhsystem/kali-arm64/root/start-services.sh && chmod 755 /data/local/nhsystem/kali-arm64/root/start-services.sh"'
"$ADB" shell 'su -c "cp /data/local/tmp/verify.sh /data/local/nhsystem/kali-arm64/root/verify.sh && chmod 755 /data/local/nhsystem/kali-arm64/root/verify.sh"'
"$ADB" shell 'su -c "pkill -f nh-panel 2>/dev/null || true; sh /data/local/tmp/kali-chroot.sh bash /root/start-services.sh"'
sleep 2
"$ADB" shell 'su -c "curl -s http://127.0.0.1:8777/api/health"'
echo "[deploy-device] Deployment complete."
