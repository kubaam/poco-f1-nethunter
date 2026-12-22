# Poco F1 (beryllium): LineageOS 22.2 + vlastní NetHunter kernel

## Stav telefonu (2026-12-21)
- Stock firmware MIUI V12.0.3.0 (všechny oddíly kromě GPT přepsané stock obrazy).
- GPT LUN0 opravená: odstraněné `win` a `esp` (pozůstatek Windows on ARM), `userdata` má 113 GiB. Původní tabulka: `gpt\primary_orig.bin` a `gpt\backup_orig.bin`, oprava `gpt\fix_gpt.py`.
- LineageOS 22.2-20261215 (Android 15). OTA updater vypnutý (`pm disable org.lineageos.updater`), protože OTA by přepsalo kernel.
- Recovery: TWRP 3.7.0_9. Neumí dynamické oddíly, takže LOS zipy se flashují přes LOS recovery: `fastboot boot dl\recovery.img`.
- Kernel 4.9.337-perf-nethunter: `kernel\build-kernel.sh` ve WSL, flashuje se AnyKernel3 zipem z `kernel\out\`. Obsahuje Wi-Fi injection (mac80211, 88XXAU, RTL8187, RT2800USB, ATH9K_HTC, MT7601U) a HID gadget.
- Magisk 31.1 (root). Kernel s HID gadgetem ověřený přes configfs.
- Šifrování vypnuté: `ro.crypto.state=unsupported`.
  - Ramdisk fstab bez `fileencryption` (AK3).
  - Vendor fstab je opravený přímo na disku přes `postinstall\nofbe-vendor.sh`: `fileencryption=ice` je přepsané na `nofbe_____________`, záloha je v `gpt\vendor-fstab-region.bak`.
  - Vendor fstab se mění jen OTA updatem nebo reflashem LOS. Pak je potřeba znovu pustit `nofbe-vendor.sh` (offsety se mohou změnit, najdi je přes `grep -obaF`) a naformátovat data.
- NetHunter 2026.3 jako Magisk modul (`dl\nh-nokernel.zip`, bez LOS21 kernelu). Kali chroot je v `/data/local/nhsystem/kali-arm64`.

## Skripty
- `postinstall\kali-chroot.sh`: připojí chroot a spustí v něm příkaz (`su -c "sh /data/local/tmp/kali-chroot.sh bash"`).
- `postinstall\kali-setup.sh`: full-upgrade, nástroje, msfdb, SSH s přihlášením jen klíčem, týdenní cron `nh-update`. Log je v `/data/local/tmp/kali-setup.out`.

## Interní arzenál (bez externího HW) — ověřeno 2026-12-22
- **Evil twin / rogue AP (bypass WPA2 i WPA3):** interní čip umí AP mode — `hostapd: wlan0 AP-ENABLED` ověřeno. Nástroje: airgeddon, eaphammer (WPA-Enterprise cred theft), wifiphisher, hostapd-mana (KARMA auto-lure). Helper `eviltwin <SSID> [kanál]` v chrootu: naklonuje AP, captive portal phishne heslo → `/tmp/eviltwin/creds.log`. Bypass WPA3, protože krade heslo od uživatele, ne kryptem.
  - Limit: vykopnout klienta z reálného AP na twin chce deauth = injekce = externí adaptér. Bez něj spoléhá na KARMA/MANA auto-lure (hostapd-mana), nové/restartující klienty nebo silnější signál.
- **HID / BadUSB:** `/system/bin/hid-keyboard`, configfs HID ověřeno (HID_OK). Telefon jako klávesnice do cílového PC (DuckHunter v NetHunter app).
- **USB gadget:** hid.usb0, rndis.usb0 (síťový MITM), mass_storage — vytvořitelné.
- **Bluetooth:** interní BT, bettercap BLE, bluetoothctl, hciconfig.
- **Síťové (přes Wi-Fi):** nmap, metasploit, netexec, responder, bettercap MITM, sqlmap, nuclei, hydra.
- **Wardriving:** GPS + kismet (interní sken).
- **WPA3 fakta:** SAE handshake NEJDE offline crackovat. Transition mode (WPA2/WPA3 mix) → downgrade na WPA2 + crack (chce injekci = adaptér). Evil twin phishing = jediný interní bypass WPA3.

## Helpery v chrootu (/usr/local/bin)
- `wext` / `wmon` / `wscan` — externí adaptér: najdi/monitor/sken.
- `eviltwin <SSID> [kanál]` — rogue AP + captive portal na interním čipu.

## Odloženo
- Monitor-mode patch kernelu (qcacld con_mode=4): vyžaduje ruční port commitů z 4.19 (DX4GREY) na 4.9, riziko firmware crash. Nepomáhá na WPA3 (SAE nejde crackovat), jen pasivní WPA2 handshake capture. Na požádání.

## App plně nakonfigurováno — ready to go (2026-12-22)
- **Kernel v2:** přidáno `CONFIG_SYSVIPC=y` (+POSIX_MQUEUE) — opravilo postgres (`shmget` ENOSYS). Flashnuto přes AK3, Magisk zachován. `modules.builtin` (648 vestavěných) v `/lib/modules/$kver` → `modprobe` vrací 0, žádné "module not found".
- **Služby autostart (6/7):** apache2, bluetooth, dbus, dnsmasq, postgres, ssh. gpsd chce Android GPS (NetHunter app → GPS sharing). Metasploit DB connectnutá (postgresql).
- **Custom commands (app):** 10 vlastních (nh-auto, WiFi sken, Evil Twin, airgeddon, wifite, Recon, Bettercap, BLE, Monitor, Metasploit) v DB `CustomCommandsFragment` id>=100.
- **KeX:** heslo nastavené, XFCE desktop, xstartup OK.
- **Boot služba** `/data/adb/service.d/nethunter-boot.sh`: mount chroot + depmod + rfkill unblock + start-services.sh. Vše samo po zapnutí.
- **Skripty:** `postinstall/{app-config,start-services,kex-setup,boot-service}.sh`.
- **CHROOT_INSTALLED_TAG=true** v app prefs (bez toho app visela na "checking encrypted /data").

## NH Commander APK + GitHub (2026-12-22)
- **Repo:** https://github.com/kubaam/poco-f1-nethunter (scripty + app zdroj, binárky gitignored)
- **APK release:** https://github.com/kubaam/poco-f1-nethunter/releases/tag/v1.0 (NH-Commander.apk)
- **App:** com.ambry.nhcommander, Kotlin/Compose + libsu. Ověřeno na mobilu: live status (kernel/crypto/wlan0/služby), ťuknutí tlačítka → tmux session útoku. Build: `cd app && gradle assembleDebug` (WSL, Android SDK v ~/android-sdk, gradle 8.7).
- **KeX:** xstartup opraven (`exec dbus-launch --exit-with-session startxfce4`), VNC :1 / 5901 ověřeno, XFCE desktop jede.
- **Extra tools:** bloodhound-python, certipy-ad, sliver, gophish, feroxbuster, chisel, ligolo-ng, hashcat, nikto, wpscan, pixiewps, katana, amass, gowitness, crackmapexec, evil-winrm aj.
