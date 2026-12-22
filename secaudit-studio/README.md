# SecAudit Studio

Complete, runnable, cross-platform **Authorized Security Auditing & White-Hat Testing Suite** with self-healing RF introspection, per-interface mutex scheduling, diff-first SQLite WAL inventory, deterministic JSON/HTML/PDF reporting, and a dual-mode (`Beginner` / `Expert`) React + TypeScript + Tailwind UI.

> **Disclaimer:** Provided strictly for authorized security auditing, isolated lab validation, and white-hat testing at the user's own risk. No HTTP 403 blocking or access gating is enforced; the operator is solely responsible for verifying legal authorization and compliance with local/national laws for every target, IP/MAC range, SSID, BLE device, frequency, and RF emission. Jobs without a recorded scope note persist and run with a `WARN_UNVERIFIED_SCOPE` tag.

---

## Repository Tree (`secaudit-studio/`)

```text
secaudit-studio/
├── README.md
├── scripts/
│   ├── autosetup.sh                  # Linux idempotent auto-setup, caps check, selftest & launcher
│   └── autosetup.ps1                 # Windows capability check, venv, frontend build & selftest
├── backend/
│   ├── __init__.py
│   ├── requirements.txt
│   ├── schemas.py                    # Pydantic v2 models + WS event schemas + normalized asset contract
│   ├── validation.py                 # Hostile-input validation (CIDRs, MACs, channels, URLs, HTML escaping)
│   ├── exec_runner.py                # Strictly shell=False argv runner, exponential backoff+jitter, circuit breaker
│   ├── db.py                         # SQLite WAL + schema migrations + SHA-256 + baseline drift diffing
│   ├── ws_hub.py                     # Async WebSocket event broadcaster
│   ├── rf_engine.py                  # Cross-platform antenna/driver/nl80211 capability & soft-reset engine
│   ├── orchestrator.py               # Per-interface mutex manager + 1-by-1 sequential Auto-Orchestrator
│   ├── main.py                       # FastAPI REST + WebSocket server + static frontend host
│   ├── selftest.py                   # Deterministic pre-launch self-test
│   ├── modules/
│   │   ├── __init__.py
│   │   ├── wifi_audit.py             # Multi-source Wi-Fi audit (WPA2/WPA3, PMF, WPS, congestion, BSSID drift)
│   │   ├── lab_rf_verify.py          # Opt-in rate-capped association/channel/beacon diagnostics
│   │   ├── ble_audit.py              # Read-only BlueZ BLE peripheral & pairing exposure audit
│   │   ├── lan_audit.py              # ARP/neighbor + bounded nmap/TCP connect LAN posture audit
│   │   ├── web_audit.py              # TLS protocol/cipher, security headers, CORS & debug path check
│   │   └── reporting.py              # Deterministic JSON & XSS-escaped print-ready HTML/PDF generator
│   └── tests/
│       └── test_secaudit.py          # Pytest integration & parser suite
└── frontend/
    ├── package.json
    ├── tsconfig.json
    ├── vite.config.ts
    ├── tailwind.config.cjs
    ├── postcss.config.cjs
    ├── index.html
    └── src/
        ├── main.tsx
        ├── index.css
        ├── types.ts
        ├── api.ts
        ├── App.tsx
        └── components/
            ├── WizardView.tsx
            ├── RfAntennaPanel.tsx
            ├── InventoryDiffView.tsx
            ├── LiveLogDrawer.tsx
            └── ReportViewer.tsx
```

---

## Linux Primary Runbook

1. **Auto-Setup Dependencies, Permissions, Build Frontend & Run Self-Test:**
   ```bash
   cd secaudit-studio
   chmod +x scripts/autosetup.sh
   ./scripts/autosetup.sh --start
   ```
   - Auto-detects `apt`, `dnf`, `pacman`, or `zypper` and installs `nmap`, `iw`, `iproute2`, `rfkill`, `tshark`, `tcpdump`, `bluez`, `python3-venv`, `nodejs`, `npm`.
   - Reports effective capabilities (`CAP_NET_RAW`, `CAP_NET_ADMIN`) and current `iw reg get` regulatory domain.
   - Builds `frontend/dist` and launches FastAPI + WebSockets on `http://127.0.0.1:8788`.

2. **Optional Non-Root Capability Grant (for `tcpdump`/`tshark`/`iw` capture):**
   ```bash
   sudo setcap cap_net_raw,cap_net_admin=eip "$(command -v dumpcap)"
   ```

3. **Development Hot-Reload Mode (Backend + Vite Dev Server):**
   ```bash
   # Terminal 1
   cd secaudit-studio && .venv/bin/uvicorn backend.main:app --reload --host 127.0.0.1 --port 8788
   # Terminal 2
   cd secaudit-studio/frontend && npm run dev
   ```

---

## Platform Limitations (Windows & macOS)

| Capability | Linux (`nl80211` / BlueZ) | Windows (NDIS / WDI) | macOS (CoreWLAN) |
|---|---|---|---|
| **External USB Antenna Monitor Mode & Channel Switch** | Full (`iw`, `mac80211` / `nl80211`) | **UNSUPPORTED** (`netsh` managed mode only) | **UNSUPPORTED** for `nl80211` channel injection |
| **802.11 Frame-Injection Flag Introspection** | Full (`iw list` TX frame types) | **UNSUPPORTED** (reported explicitly as `UNSUPPORTED`) | **UNSUPPORTED** (reported explicitly as `UNSUPPORTED`) |
| **Wi-Fi Encryption/Cipher/Signal Discovery** | `iw scan` + `nmcli` | `netsh wlan show networks mode=bssid` | `system_profiler` / `airport` (if available) |
| **Read-Only BLE GATT / Pairing Audit** | Full (`bluetoothctl` / `bluez`) | Adapter visibility via `Get-PnpDevice`; GATT scan **UNSUPPORTED** | **UNSUPPORTED** via CoreBluetooth CLI |
| **LAN ARP + Bounded Port / TLS / Web Hygiene** | Full (`ip neigh` + `nmap` / Python TLS) | Full (`arp -a` + `nmap` / Python TLS) | Full (`arp -a` + `nmap` / Python TLS) |
| **SQLite WAL, Drift Diffing, Reports & UI** | Full | Full | Full |

On Windows, run `.\scripts\autosetup.ps1 -Start` inside `secaudit-studio\` to verify local capabilities and launch on `http://127.0.0.1:8788`.
