#!/system/bin/sh
# Configure NetHunter companion SQLite database with defensive-only diagnostic presets
# and build a clean /lib/modules/<kver> index so modprobe/depmod never fail on built-in drivers.
# Rollback: DELETE FROM CustomCommandsFragment WHERE id>=100; DELETE FROM KaliServicesFragment WHERE id>=100;
set -u

APP=com.offsec.nethunter
DBC="/data/data/$APP/databases/CustomCommandsFragment"
DBS="/data/data/$APP/databases/KaliServicesFragment"
KVER="$(uname -r)"

if [ -d "/data/data/$APP/databases" ] && command -v sqlite3 >/dev/null 2>&1; then
  am force-stop "$APP" 2>/dev/null || true
  sleep 1

  sqlite3 "$DBC" "DELETE FROM CustomCommandsFragment WHERE id>=100;" 2>/dev/null || true
  add_cmd() {
    esc="$(printf '%s' "$3" | sed "s/'/''/g")"
    sqlite3 "$DBC" "INSERT INTO CustomCommandsFragment(id,CommandLabel,Command,RuntimeEnv,ExecutionMode,RunOnBoot) VALUES($1,'$2','$esc','$4','interactive',0);" 2>/dev/null || true
  }
  add_cmd 100 "Device Readiness Check"   "clear; bash /root/verify.sh; read -r -p 'Press Enter' _" kali
  add_cmd 101 "Passive Wi-Fi Posture"    "clear; wscan wlan0; read -r -p 'Press Enter' _" kali
  add_cmd 102 "Listener & Socket Audit"  "clear; ss -tulnp; read -r -p 'Press Enter' _" kali
  add_cmd 103 "Start Companion Services" "clear; bash /root/start-services.sh; read -r -p 'Press Enter' _" kali

  sqlite3 "$DBS" "DELETE FROM KaliServicesFragment WHERE id>=100;" 2>/dev/null || true
  sqlite3 "$DBS" "INSERT INTO KaliServicesFragment(id,ServiceName,CommandforStartService,CommandforStopService,CommandforCheckServiceStatus,RunOnChrootStart) VALUES(100,'SSH','service ssh start','service ssh stop','pgrep sshd',1);" 2>/dev/null || true
  sqlite3 "$DBS" "INSERT INTO KaliServicesFragment(id,ServiceName,CommandforStartService,CommandforStopService,CommandforCheckServiceStatus,RunOnChrootStart) VALUES(101,'NH-Panel (Loopback)','NH_PANEL_HOST=127.0.0.1 python3 /opt/nh-panel/app.py >/tmp/nhpanel.log 2>&1 &','pkill -f /opt/nh-panel/app.py','pgrep -f /opt/nh-panel/app.py',0);" 2>/dev/null || true
fi

for base in / /data/local/nhsystem/kali-arm64; do
  D="$base/lib/modules/$KVER"
  mkdir -p "$D" 2>/dev/null || true
  for f in modules.dep modules.alias modules.symbols modules.builtin modules.order \
           modules.dep.bin modules.alias.bin modules.symbols.bin; do
    : > "$D/$f" 2>/dev/null || true
  done
done

if [ -r /proc/config.gz ]; then
  zcat /proc/config.gz 2>/dev/null | grep -E '=y' | grep -iE 'mac80211|cfg80211|8812|rtl8187|rt2800|ath9k|mt7601|configfs' \
    > "/data/local/nhsystem/kali-arm64/lib/modules/$KVER/builtin-drivers.txt" 2>/dev/null || true
fi
echo "app-config (defensive) done"
