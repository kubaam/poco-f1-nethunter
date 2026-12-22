# Poco F1 NetHunter — full build + NH Commander app

Turn a Xiaomi Poco F1 (beryllium, SDM845) into a self-contained Kali NetHunter pentest
phone, and drive it from a native Android app. Everything here is scripted and reproducible.

[![Latest release](https://img.shields.io/github/v/release/kubaam/poco-f1-nethunter?label=NH%20Commander)](https://github.com/kubaam/poco-f1-nethunter/releases/latest)
[![Stars](https://img.shields.io/github/stars/kubaam/poco-f1-nethunter?style=flat)](https://github.com/kubaam/poco-f1-nethunter/stargazers)

> **Legal:** this repo is for your own authorized security testing only. Attacking networks or
> devices you don't own or have written permission to test is illegal.
>
> **Flashing risk — read before you start.** Unlocking the bootloader, repartitioning the GPT,
> flashing a custom kernel and disabling encryption **erase all data** and can hard-brick the
> phone if a step goes wrong. Every script here is specific to the Poco F1 (beryllium) on the
> exact firmware, ROM and tool versions pinned in [`STATUS.md`](STATUS.md) — do not run them
> blindly on another device or build. Keep a full backup and a tested recovery path. You do this
> entirely at your own risk.

## What it does, and how it beats the usual builds

| | typical NetHunter guide | this build |
|---|---|---|
| Install | manual, many steps | scripted end-to-end (`postinstall/`) |
| Storage | left as-is | GPT fixed: old Windows-on-ARM `win`/`esp` removed, `userdata` grown to 113 GiB |
| Encryption | FBE on | off (vendor fstab patched in-place + Magisk overlay) |
| Kernel | stock LineageOS | custom: Wi-Fi injection drivers, USB HID gadget, **`CONFIG_SYSVIPC=y`** so PostgreSQL/`msfdb` actually run |
| Services | start by hand | autostart at boot (Magisk `service.d`) — apache2, postgres, ssh, dnsmasq, bluetooth |
| Control | app menus / web | **native app (`NH Commander`)** with live status + one-tap attacks |
| WPA3 | "can't" | evil twin on the **internal** chip (AP mode verified), no adapter needed |

## The stack

- **ROM:** LineageOS 22.2 (Android 15), single OS.
- **Recovery:** TWRP 3.7.
- **Root:** Magisk 31.
- **Kernel:** `4.9.337-perf-nethunter` built from LineageOS source + Kali patches
  (`kernel/build-kernel.sh`, WSL). Adds mac80211 + RTL8812AU/RTL8187/RT2800USB/ATH9K_HTC/MT7601U,
  USB HID gadget (BadUSB), and SysV IPC. No-encryption overlay baked into the AnyKernel3 zip.
- **NetHunter 2026.3** + full Kali chroot, all metapackages + extra offensive tooling.

## Internal-only capabilities (no external hardware)

- **Evil twin / rogue AP** (`eviltwin <SSID>`) — bypasses WPA2 **and WPA3** by phishing the
  passphrase; runs on the internal chip's AP mode (verified `AP-ENABLED`).
- **HID / BadUSB** — phone acts as a USB keyboard into a target PC (configfs HID verified).
- **Bluetooth, full network attacks over Wi-Fi** — nmap, metasploit (+DB), bettercap, responder, netexec…
- Internal Wi-Fi **monitor/injection is NOT possible** — the WCN3990 firmware is RSA-signed
  (TrustZone), so capture/injection needs a cheap USB adapter (RTL8812AU / RTL8821AU, e.g. D-Link DWA-172 rev A1).

## NH Commander app (`app/`)

Native Kotlin + Jetpack Compose + libsu. Live status card (kernel, encryption, wlan0,
service dots) and one-tap buttons that launch each attack in a detached `tmux` session.

Build:
```sh
cd app && ./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

## Layout

```
app/           NH Commander Android app (Kotlin/Compose)
postinstall/   on-device setup: chroot, services, evil twin, KeX, app config, extra tools
kernel/        kernel build + AnyKernel3 + no-FBE overlay (WSL)
gpt/           GPT repair tool (remove win/esp, grow userdata)
STATUS.md      full as-built state and recovery notes
```

Downloads, build outputs, images and signed blobs are gitignored — see `STATUS.md` for the
exact firmware/ROM/tool versions and SHA-256 hashes used.
