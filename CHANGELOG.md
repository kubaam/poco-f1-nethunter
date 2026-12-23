# Changelog

## v2.5.1 — Arsenal: WPA-Enterprise credential catcher

- New **Enterprise catcher** button: a fake 802.1X AP (hostapd-wpe) named after the chosen network. A device that tries to sign in leaks its username and MSCHAPv2 hash, which show live. AP mode, no monitor and no DHCP. Verified on device; Stop restores the adapter.

## v2.5.0 — Wi-Fi Arsenal (one-tap offensive tools, no AI)

- New **Arsenal** tab: pick the adapter, Scan, pick a target, attack. No typing, no AI.
- **Evil Twin captive portal** works on the POCO F1 internal chip (AP mode): a fake copy of the chosen network with a login page that records the Wi-Fi password clients type. Verified end-to-end on device; Stop tears it down and restarts the paused chroot dnsmasq.
- **Deauth**, **WPA handshake / PMKID capture** and **beacon flood** are built and ready, but the internal chip has no monitor/injection, so the app probes for it and keeps those disabled until a monitor-capable USB adapter is attached.
- Every attack previews its exact command in Preview Only mode and is logged in the audit history.

## v2.4.0 — Hack Kit: 75 Tools, One Tab Each

- New **Hack Kit** tab: AI & privacy, Secrets, Access, Supply chain and Recovery. Every tool has its own tab with a plain-English explanation, ready-made files and an AI prompt.
- **Do it for me** installs a tool in the Kali chroot and tries it with fictional data. One button sets up a whole category.
- Downloads are pinned to SHA-256 checksums or exact versions, demos stay on localhost and use throwaway databases.
- Tested on a POCO F1 (kernel 4.9). Tools that need a cluster, Docker or a newer kernel are marked **Needs a server**.

## v2.3.0 — Full NetHunter Suite & One-Tap Command Center
- **Added:** One-Tap **NetHunter Command Center** card in `NH Commander` (`app/`) and `nh-panel` (`nh-panel/app.py`) — start/stop KeX VNC (`127.0.0.1:5901`), toggle chroot services (`ssh`, `postgresql`, `apache2`, `dnsmasq`, `nh-panel`, or all), inspect USB Arsenal ConfigFS gadgets, and launch 1-tap NetHunter checks with zero typing.
- **Added:** 10 new automated, timeout-bounded guided NetHunter checks (`nh_chroot_tools`, `nh_kex_status`, `nh_usb_arsenal`, `nh_mac_inspect`, `nh_packet_capture`, `nh_wifi_suite`, `nh_mitm_msf_suite`, `nh_nikto_scan`, `nh_dir_discovery`, `nh_nmap_deep`) under the new `NetHunter`, `Web & DNS`, and `Network` tabs.
- **Added:** `nh-panel` API endpoints `/api/services/toggle`, `/api/kex/toggle`, and 6 NetHunter checks (`nh_tools_inventory`, `nh_kex_status`, `nh_usb_arsenal`, `nh_wifi_suite`, `nh_packet_summary`, `nh_nmap_recon`).
- **Updated:** Replaced rigid IP allowlist blocking with strict `CommandSanitizer.validateTargetSyntax` (any valid IP/CIDR/hostname allowed while blocking shell metacharacters) and expanded `postinstall/verify.sh` to audit all 28 Kali NetHunter suite binaries.

## v2.2.0 — Auto-Monitor & Web Path Hygiene
- **Added:** sequential Auto-Monitor loop, sensitive web path probe (`/.env`, `/.git/HEAD`, `/metrics`, …), Wi-Fi channel congestion, inventory transport filter, pipeline stages in the HTML report, and `verify-device --release` (this flag uninstalls the app first, which erases its data).
- **Added:** a new BSSID advertising an already known SSID is reported once as `WIFI-BSSID-DRIFT`.
- **Fixed:** WPA2/WPA3 networks were flagged as legacy because `iw` prints the `Privacy` capability before `RSN`.
- **Fixed:** redirects and servers that answer 200 to every path are no longer reported as exposed files.
- **Fixed:** Auto-Monitor no longer switches to the Findings tab after each cycle.

## v2.0.0 — Defensive Security Assessment & Device-Readiness Workbench
- **Android APK (`app/`):** Rebuilt as a standalone Material 3 / Jetpack Compose workbench (`Readiness`, `Checks`, `Pipeline`, `Reports`, `Audit` tabs) with ViewModel state management, explicit target allowlists, Dry-Run default guardrail, guided check cards (`what it checks`, `risk context`, `safe rollback`), 5-stage normalization pipeline, JSON/Markdown/SARIF 2.1.0 exporters, JVM unit tests, and Compose instrumentation tests.
- **Companion Panel (`nh-panel/`):** Hardened loopback-first HTTP server (`127.0.0.1:8777`), bearer-token guard for non-loopback binds, `TargetAllowlist` + UTC JSONL `AuditLogger`, 5-stage pipeline (`pipeline.py`), and pinned adapter SHA-256 verifier (`adapters.py`).
- **GPT Tool (`gpt/fix_gpt.py`):** Added read-only `audit`, `--dry-run` `repair`, `verify`, and SHA-256 rollback manifest generation with deterministic `pytest` coverage.
- **Automation & QA:** Removed offensive scripts, hardened idempotent `postinstall/*.sh`, added `scripts/verify-device.{sh,ps1}` with `REAL_HARDWARE` vs `MOCKED_FIXTURE` provenance reporting, and added GitHub Actions CI/CD workflows.

## v1.0.0 — Initial Poco F1 NetHunter Prototype
- Initial LineageOS 22.2 kernel build scripts, GPT repair script, and prototype Kotlin control panel.
