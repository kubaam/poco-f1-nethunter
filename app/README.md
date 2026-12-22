# NH Commander

Android control-panel app for a **rooted Poco F1 (beryllium)** running **Kali NetHunter** in a
chroot. One tap fires common Wi-Fi / network / BLE attacks inside the chroot, each in a detached
`tmux` session so long-running jobs survive even if the app is closed. A live status card shows
kernel, crypto state, `wlan0` IP and the state of the core services.

- **Package:** `com.ambry.nhcommander`
- **Label:** NH Commander
- **Min SDK 26 / Target SDK 34**, Kotlin 1.9.24, AGP 8.5.2
- **UI:** Jetpack Compose + Material 3, dark "hacker" theme (black background, green accents)
- **Root:** [topjohnwu libsu](https://github.com/topjohnwu/libsu) 5.2.2 (`Shell.cmd(...).exec()`)

## Device setup this app expects

Built and tested against this stack on the Poco F1:

- **LineageOS 22.2** (Android 15)
- **Kali NetHunter** installed on top (Magisk root)
- **Custom kernel with SYSVIPC enabled** (needed by PostgreSQL / Metasploit in the chroot)
- **No encryption** (`ro.crypto.state = unencrypted`) — the data partition is left unencrypted so
  the chroot and tmux sessions start without an unlock gate
- A helper script at **`/data/local/tmp/kali-chroot.sh`** that enters the chroot and runs its
  argument, e.g. `sh /data/local/tmp/kali-chroot.sh bash -lc "<cmd>"`
- **KeX / VNC** desktop available on display `:1` (password already set), reachable at
  `localhost:5901`

Every attack is launched as:

```sh
su -c 'sh /data/local/tmp/kali-chroot.sh bash -lc "<cmd>"'
```

and wrapped in tmux:

```sh
tmux kill-session -t <key> 2>/dev/null; tmux new-session -d -s <key> '<cmd>; exec bash'
```

### Actions

| Button | Command (inside chroot) |
| --- | --- |
| Wi-Fi Scan | `wscan wlan0` |
| Evil Twin (WPA2/WPA3) | `eviltwin "<SSID>" "<CH>"` |
| airgeddon | `airgeddon` |
| wifite | `wifite` |
| Recon LAN | `nmap -sn` of the default-route /24 |
| Bettercap MITM | `bettercap` |
| BLE Scan | `bettercap -eval 'ble.recon on'` |
| Metasploit | `msfconsole` |
| Monitor (ext adapter) | `wmon` |
| Start all services | `bash /root/start-services.sh` |

If root is denied, the app shows a **"Root denied"** snackbar.

## Build

Requires JDK 17 and the Android SDK (`compileSdk 34`).

```sh
./gradlew assembleDebug
```

APK output: `app/build/outputs/apk/debug/app-debug.apk`

> **Gradle wrapper note:** `gradle/wrapper/gradle-wrapper.jar` is intentionally **not** committed.
> `gradle-wrapper.properties` pins Gradle 8.7, so on a host that already has Gradle installed you
> can also build with `gradle assembleDebug`. To regenerate the wrapper jar, run once:
> `gradle wrapper --gradle-version 8.7`.

## Runtime requirements

- Root (Magisk) granted to the app.
- The `kali-chroot.sh` helper present at `/data/local/tmp/kali-chroot.sh` on the device.
- `tmux`, `nmap`, `bettercap`, `wifite`, `airgeddon`, `msfconsole` and the custom `wscan` / `wmon` /
  `eviltwin` wrappers installed inside the Kali chroot, plus `/root/start-services.sh`.

This app is for authorized security testing and lab use on hardware you own.
