#!/system/bin/sh
# Configure the NetHunter app: add custom commands + Kali services, and create an empty
# /lib/modules/<kver> index so modprobe/depmod never error (drivers are built-in =y).
set -u
APP=com.offsec.nethunter
DBC=/data/data/$APP/databases/CustomCommandsFragment
DBS=/data/data/$APP/databases/KaliServicesFragment
KVER=$(uname -r)

am force-stop $APP
sleep 1

sqlrun(){ sqlite3 "$1" "$2"; }

# ---- custom commands (RuntimeEnv kali|android, ExecutionMode interactive) ----
# wipe our previously added rows (id>=100) to stay idempotent
sqlrun "$DBC" "DELETE FROM CustomCommandsFragment WHERE id>=100;"
add_cmd(){ # id label command env
  esc=$(printf '%s' "$3" | sed "s/'/''/g")
  sqlrun "$DBC" "INSERT INTO CustomCommandsFragment(id,CommandLabel,Command,RuntimeEnv,ExecutionMode,RunOnBoot) VALUES($1,'$2','$esc','$4','interactive',0);"
}
add_cmd 100 "NH Auto Menu"            "clear; nh-auto" kali
add_cmd 101 "WiFi sken (interni)"     "clear; wscan wlan0; read -p enter x" kali
add_cmd 102 "Evil Twin (WPA3 bypass)" "clear; read -p 'cil SSID: ' s; eviltwin \"\$s\"" kali
add_cmd 103 "airgeddon"               "clear; airgeddon" kali
add_cmd 104 "wifite"                  "clear; wifite" kali
add_cmd 105 "Recon lokalni sit"       "clear; gw=\$(ip route|awk '/default/{print \$3;exit}'); nmap -sn \${gw%.*}.0/24; read -p enter x" kali
add_cmd 106 "Bettercap MITM"          "clear; bettercap" kali
add_cmd 107 "BLE sken"                "clear; (echo 'scan on'; sleep 15; echo quit)|bluetoothctl; read -p enter x" kali
add_cmd 108 "Monitor (ext adapter)"   "clear; wmon" kali
add_cmd 109 "Metasploit"              "clear; msfconsole" kali

# ---- services (RunOnChrootStart=1 autostarts with chroot) ----
sqlrun "$DBS" "DELETE FROM KaliServicesFragment WHERE id>=100;"
sqlrun "$DBS" "INSERT INTO KaliServicesFragment(id,ServiceName,CommandforStartService,CommandforStopService,CommandforCheckServiceStatus,RunOnChrootStart) VALUES(100,'SSH','service ssh start','service ssh stop','pgrep sshd',1);"
sqlrun "$DBS" "INSERT INTO KaliServicesFragment(id,ServiceName,CommandforStartService,CommandforStopService,CommandforCheckServiceStatus,RunOnChrootStart) VALUES(101,'Bettercap','bettercap -no-colors -eval \"net.probe on\" >/tmp/bettercap.log 2>&1 &','pkill bettercap','pgrep bettercap',0);"

echo "cmds:"; sqlrun "$DBC" "SELECT id,CommandLabel FROM CustomCommandsFragment WHERE id>=100;"
echo "svcs:"; sqlrun "$DBS" "SELECT id,ServiceName,RunOnChrootStart FROM KaliServicesFragment WHERE id>=100;"

# ---- empty kernel module index so modprobe/depmod never error ----
for base in / /data/local/nhsystem/kali-arm64; do
  D="$base/lib/modules/$KVER"
  mkdir -p "$D" 2>/dev/null
  : > "$D/modules.dep" 2>/dev/null
  : > "$D/modules.alias" 2>/dev/null
  : > "$D/modules.symbols" 2>/dev/null
  : > "$D/modules.builtin" 2>/dev/null
  : > "$D/modules.order" 2>/dev/null
  : > "$D/modules.dep.bin" 2>/dev/null
  : > "$D/modules.alias.bin" 2>/dev/null
  : > "$D/modules.symbols.bin" 2>/dev/null
done
# list built-in wifi/HID drivers into modules.builtin for reference
( zcat /proc/config.gz 2>/dev/null | grep -E '=y' | grep -iE 'mac80211|cfg80211|8812|rtl8187|rt2800|ath9k|mt7601|hid|configfs' ) \
  > /data/local/nhsystem/kali-arm64/lib/modules/$KVER/builtin-drivers.txt 2>/dev/null
echo "modules dir: $(ls /lib/modules/$KVER 2>/dev/null | wc -l) files (android), chroot ok"
echo "app-config done"
