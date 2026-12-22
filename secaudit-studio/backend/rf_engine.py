from __future__ import annotations

import os
import platform
import re
import time
from pathlib import Path
from typing import Any

from .db import utc_now_iso
from .exec_runner import InterfaceCircuitBreaker, run_argv, which_binary
from .schemas import CommandTrace, PreflightToolStatus, RfAdapterCapability, RfSelfTestResult
from .validation import sanitize_display_text, validate_channel, validate_interface_name


def parse_iw_dev(output: str) -> list[dict[str, str]]:
    """Parse `iw dev` output into a list of {phy, interface, ifindex, type, channel} dicts."""
    items: list[dict[str, str]] = []
    current_phy = "phy0"
    current_iface: dict[str, str] | None = None
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("phy#"):
            current_phy = "phy" + line.split("#", 1)[1].strip()
        elif line.startswith("Interface "):
            if current_iface:
                items.append(current_iface)
            current_iface = {"phy": current_phy, "interface": line.split(None, 1)[1].strip()}
        elif current_iface is not None:
            if line.startswith("type "):
                current_iface["type"] = line.split(None, 1)[1].strip()
            elif line.startswith("txpower "):
                current_iface["txpower"] = line.split(None, 1)[1].strip()
            elif line.startswith("channel "):
                current_iface["channel"] = line.split(None, 1)[1].strip()
    if current_iface:
        items.append(current_iface)
    return items


def parse_iw_list(output: str) -> dict[str, dict[str, Any]]:
    """Parse `iw list` Wiphy capabilities (bands, HT/VHT/HE/DFS, modes, TX/RX chains, frame injection)."""
    phys: dict[str, dict[str, Any]] = {}
    cur: dict[str, Any] | None = None
    section = ""

    for raw in output.splitlines():
        stripped = raw.strip()
        if not stripped:
            continue
        if stripped.startswith("Wiphy "):
            phy_name = stripped.split(None, 1)[1].strip()
            cur = {
                "phy": phy_name,
                "bands": set(),
                "ht": False,
                "vht": False,
                "he": False,
                "dfs": False,
                "modes": [],
                "tx_chains": None,
                "rx_chains": None,
                "monitor": False,
                "tx_frame_types": set(),
            }
            phys[phy_name] = cur
            section = ""
            continue
        if cur is None:
            continue

        if stripped.startswith("Supported interface modes:"):
            section = "modes"
            continue
        if stripped.startswith("Supported TX frame types:"):
            section = "tx_frames"
            continue
        if stripped.startswith("Supported RX frame types:"):
            section = "rx_frames"
            continue
        if stripped.startswith("Band "):
            section = "band"
            continue
        if section == "band" and stripped in {"Frequencies:", "Bitrates (non-HT):"}:
            continue
        if stripped.endswith(":") and not stripped.startswith("*") and section != "tx_frames":
            section = ""

        if section == "modes" and stripped.startswith("* "):
            mode = stripped[2:].strip()
            cur["modes"].append(mode)
            if mode == "monitor":
                cur["monitor"] = True
        elif section == "tx_frames":
            if "* monitor:" in stripped:
                # Following lines list injected/transmitted management/control/data frames in monitor mode
                cur["tx_frame_types"].add("monitor_header")
            elif stripped.startswith("* "):
                cur["tx_frame_types"].add(stripped[2:].strip())
        elif section == "band":
            if "Frequencies:" in stripped:
                continue
            freq_m = re.search(r"\*\s+(\d{4})\.?0*\s*MHz", stripped)
            if freq_m:
                mhz = int(freq_m.group(1))
                if 2400 <= mhz <= 2500:
                    cur["bands"].add("2.4")
                elif 5000 <= mhz <= 5900:
                    cur["bands"].add("5")
                elif 5925 <= mhz <= 7125:
                    cur["bands"].add("6")
            if "radar detection" in stripped or "DFS" in stripped:
                cur["dfs"] = True
            if stripped.startswith("HT"):
                cur["ht"] = True
            if stripped.startswith("VHT"):
                cur["vht"] = True
            if stripped.startswith("HE ") or "HE Iftypes" in stripped:
                cur["he"] = True

        # Available Antennas: TX 0x3 RX 0x3
        ant_m = re.search(r"Available Antennas:\s+TX\s+0x([0-9a-fA-F]+)\s+RX\s+0x([0-9a-fA-F]+)", stripped)
        if ant_m:
            cur["tx_chains"] = bin(int(ant_m.group(1), 16)).count("1")
            cur["rx_chains"] = bin(int(ant_m.group(2), 16)).count("1")

    for val in phys.values():
        val["bands"] = sorted(val["bands"])
        val["tx_frame_types"] = sorted(val["tx_frame_types"])
    return phys


def parse_netsh_wlan_interfaces(output: str) -> list[dict[str, str]]:
    """Parse Windows `netsh wlan show interfaces` output deterministically."""
    adapters: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for line in output.splitlines():
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        k = key.strip().lower()
        v = sanitize_display_text(val, max_len=160)
        if k == "name":
            if cur:
                adapters.append(cur)
            cur = {"interface": v}
        elif cur:
            cur[k] = v
    if cur:
        adapters.append(cur)
    return adapters


def parse_netsh_wlan_drivers(output: str) -> dict[str, str]:
    info: dict[str, str] = {}
    for line in output.splitlines():
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        key = k.strip().lower()
        val = sanitize_display_text(v, max_len=160)
        if key in {"interface name", "driver", "vendor", "provider", "radio types supported", "monitor mode supported"}:
            info[key] = val
    return info


def _linux_sysfs_device_info(iface: str) -> tuple[str, str, str]:
    """Read kernel driver, bus_id, and bus_type from /sys/class/net/<iface>/device."""
    dev_link = Path(f"/sys/class/net/{iface}/device")
    if not dev_link.exists():
        return ("unknown", "unknown", "unknown")
    resolved = dev_link.resolve()
    bus_id = resolved.name
    subsystem_link = dev_link / "subsystem"
    bus_type = subsystem_link.resolve().name if subsystem_link.exists() else "unknown"
    driver_link = dev_link / "driver"
    driver = driver_link.resolve().name if driver_link.exists() else "unknown"
    uevent = dev_link / "uevent"
    if driver == "unknown" and uevent.exists():
        for line in uevent.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("DRIVER="):
                driver = line.split("=", 1)[1].strip()
    return (driver, bus_id, bus_type)


def _check_linux_caps() -> tuple[bool, bool, str]:
    """Inspect effective Linux capabilities for CAP_NET_RAW (bit 13) and CAP_NET_ADMIN (bit 12)."""
    uid = getattr(os, "geteuid", lambda: -1)()
    if uid == 0:
        return (True, True, "root (euid=0)")
    status_path = Path("/proc/self/status")
    if status_path.exists():
        for line in status_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("CapEff:"):
                hex_val = line.split(":", 1)[1].strip()
                try:
                    eff = int(hex_val, 16)
                    net_admin = bool(eff & (1 << 12))
                    net_raw = bool(eff & (1 << 13))
                    mode = "capabilities" if (net_raw or net_admin) else f"unprivileged (uid={uid})"
                    return (net_raw, net_admin, mode)
                except ValueError:
                    pass
    return (False, False, f"unprivileged (uid={uid})")


class RfEngine:
    """Real cross-platform RF capability detection, latency check, and self-healing recovery."""

    def __init__(self, breaker: InterfaceCircuitBreaker | None = None) -> None:
        self.breaker = breaker or InterfaceCircuitBreaker()

    async def probe_tools(self) -> list[PreflightToolStatus]:
        specs = [
            ("nmap", "LAN port & service verification"),
            ("iw", "Linux nl80211 Wi-Fi driver/antenna probe"),
            ("ip", "Network interface & neighbor inspection"),
            ("rfkill", "RF soft/hard block state & recovery"),
            ("tshark", "802.11 / handshake health capture inspection"),
            ("tcpdump", "Fallback packet capture"),
            ("bluetoothctl", "BlueZ read-only BLE audit"),
            ("nmcli", "NetworkManager multi-source Wi-Fi fusion"),
        ]
        results: list[PreflightToolStatus] = []
        for bin_name, purpose in specs:
            found = which_binary(bin_name)
            results.append(
                PreflightToolStatus(
                    name=bin_name,
                    available=found is not None,
                    path=found,
                    required_for=purpose,
                )
            )
        return results

    async def discover_capabilities(self) -> tuple[RfSelfTestResult, list[CommandTrace]]:
        sys_name = platform.system().lower()
        traces: list[CommandTrace] = []
        tools = await self.probe_tools()
        adapters: list[RfAdapterCapability] = []
        notes: list[str] = []
        reg_domain = "UNKNOWN"
        cap_raw = False
        cap_admin = False
        priv_mode = sys_name

        if sys_name == "linux":
            cap_raw, cap_admin, priv_mode = _check_linux_caps()
            if which_binary("iw"):
                rc_reg, out_reg, _, tr_reg = await run_argv(["iw", "reg", "get"], timeout_sec=4.0, retries=0)
                traces.append(tr_reg)
                if rc_reg == 0:
                    m = re.search(r"country\s+([A-Z0-9]{2})", out_reg)
                    if m:
                        reg_domain = m.group(1)

                _, out_dev, _, tr_dev = await run_argv(["iw", "dev"], timeout_sec=4.0, retries=0)
                traces.append(tr_dev)
                _, out_list, _, tr_list = await run_argv(["iw", "list"], timeout_sec=5.0, retries=0)
                traces.append(tr_list)

                rfkill_blocked_phys: set[str] = set()
                if which_binary("rfkill"):
                    rc_rf, out_rf, _, tr_rf = await run_argv(["rfkill", "list", "wifi"], timeout_sec=3.0, retries=0)
                    traces.append(tr_rf)
                    if rc_rf == 0 and "yes" in out_rf.lower():
                        rfkill_blocked_phys.add("any")

                phys = parse_iw_list(out_list)
                devs = parse_iw_dev(out_dev)
                for dev in devs:
                    iface = dev["interface"]
                    phy = dev.get("phy", "phy0")
                    cap = phys.get(phy, {})
                    driver, bus_id, bus_type = _linux_sysfs_device_info(iface)
                    tx_pow: float | None = None
                    if "txpower" in dev:
                        pm = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*dBm", dev["txpower"])
                        if pm:
                            tx_pow = float(pm.group(1))

                    mon_supported = bool(cap.get("monitor", False))
                    mon_active = dev.get("type") == "monitor"
                    tx_frames = cap.get("tx_frame_types", [])
                    inj_capable = mon_supported and bool(tx_frames)
                    if mon_supported and tx_frames:
                        inj_reason = f"nl80211 TX frame types advertised ({len(tx_frames)})"
                    elif mon_supported:
                        inj_reason = "Monitor mode supported; nl80211 TX frame flags absent"
                    else:
                        inj_reason = "UNSUPPORTED by current kernel/driver"

                    remediation = None
                    posture = "pass"
                    if not mon_supported:
                        posture = "warn"
                        remediation = f"Driver '{driver}' does not expose nl80211 monitor mode; use an external USB adapter (e.g., mt76/rtl8812au/ath9k_htc) for passive monitor checks."
                    if not cap_raw or not cap_admin:
                        posture = "warn"
                        remediation = (remediation or "") + " Grant CAP_NET_RAW,CAP_NET_ADMIN or run with sudo for full nl80211 capture & probe operations."

                    adapters.append(
                        RfAdapterCapability(
                            interface=iface,
                            phy=phy,
                            transport="wifi",
                            driver=driver,
                            bus_id=bus_id,
                            bus_type=bus_type,
                            chipset=f"{driver} ({bus_type})",
                            bands_ghz=cap.get("bands", []),
                            tx_chains=cap.get("tx_chains"),
                            rx_chains=cap.get("rx_chains"),
                            ht_supported=bool(cap.get("ht", False)),
                            vht_supported=bool(cap.get("vht", False)),
                            he_supported=bool(cap.get("he", False)),
                            dfs_supported=bool(cap.get("dfs", False)),
                            monitor_mode_supported=mon_supported,
                            monitor_active=mon_active,
                            tx_power_dbm=tx_pow,
                            injection_capable=inj_capable,
                            injection_reason=inj_reason,
                            supported_modes=cap.get("modes", []),
                            rfkill_blocked=bool(rfkill_blocked_phys),
                            circuit_breaker_open=self.breaker.is_open(iface),
                            consecutive_faults=self.breaker.fault_count(iface),
                            posture=posture,  # type: ignore[arg-type]
                            remediation=remediation.strip() if remediation else None,
                        )
                    )
            else:
                notes.append("`iw` binary is not installed; install `iw` via scripts/autosetup.sh for nl80211 radio introspection.")

            # Bluetooth HCI detection via hciconfig / bluetoothctl
            if which_binary("bluetoothctl"):
                rc_bt, out_bt, _, tr_bt = await run_argv(["bluetoothctl", "list"], timeout_sec=4.0, retries=0)
                traces.append(tr_bt)
                if rc_bt == 0:
                    for idx, line in enumerate(out_bt.splitlines()):
                        if line.startswith("Controller "):
                            parts = line.split()
                            mac = parts[1] if len(parts) > 1 else "hci0"
                            adapters.append(
                                RfAdapterCapability(
                                    interface=f"hci{idx}",
                                    phy=mac,
                                    transport="ble",
                                    driver="btusb/bluez",
                                    bus_id=mac,
                                    bus_type="bluetooth",
                                    chipset=sanitize_display_text(line, max_len=80),
                                    bands_ghz=["2.4"],
                                    monitor_mode_supported=False,
                                    injection_capable=False,
                                    injection_reason="BLE GATT audit is strictly read-only",
                                    posture="pass",
                                )
                            )

        elif sys_name == "windows":
            priv_mode = "windows-user"
            notes.append("Windows NDIS/WDI restricts raw nl80211 monitor mode & frame injection; passive Wi-Fi/LAN/Web checks remain active.")
            if which_binary("netsh"):
                rc_if, out_if, _, tr_if = await run_argv(["netsh", "wlan", "show", "interfaces"], timeout_sec=5.0, retries=0)
                traces.append(tr_if)
                rc_dr, out_dr, _, tr_dr = await run_argv(["netsh", "wlan", "show", "drivers"], timeout_sec=5.0, retries=0)
                traces.append(tr_dr)
                driver_meta = parse_netsh_wlan_drivers(out_dr) if rc_dr == 0 else {}
                parsed_ifaces = parse_netsh_wlan_interfaces(out_if) if rc_if == 0 else []
                radio_types = driver_meta.get("radio types supported", "")
                bands = []
                if "802.11g" in radio_types or "802.11n" in radio_types or "802.11b" in radio_types:
                    bands.append("2.4")
                if "802.11ac" in radio_types or "802.11a" in radio_types or "802.11ax" in radio_types:
                    bands.append("5")
                if "802.11be" in radio_types:
                    bands.append("6")

                for idx, item in enumerate(parsed_ifaces):
                    iface_name = item.get("interface", f"wlan{idx}")
                    adapters.append(
                        RfAdapterCapability(
                            interface=iface_name,
                            phy=f"ndis{idx}",
                            transport="wifi",
                            driver=driver_meta.get("provider", item.get("description", "Windows NDIS WLAN")),
                            bus_id=item.get("guid", item.get("physical address", "unknown")),
                            bus_type="NDIS/WDI",
                            chipset=item.get("description", driver_meta.get("vendor", "Windows WLAN Adapter")),
                            bands_ghz=bands or ["2.4", "5"],
                            ht_supported="802.11n" in radio_types or "802.11ax" in radio_types,
                            vht_supported="802.11ac" in radio_types or "802.11ax" in radio_types,
                            he_supported="802.11ax" in radio_types,
                            monitor_mode_supported=False,
                            monitor_active=False,
                            injection_capable=False,
                            injection_reason="UNSUPPORTED on Windows NDIS/WDI (requires Linux nl80211/mac80211)",
                            supported_modes=["managed"],
                            posture="unsupported",
                            remediation="Run SecAudit Studio on Linux (bare metal or USB passthrough VM) with an nl80211 adapter for monitor-mode & frame-injection checks.",
                        )
                    )

            # Best-effort Bluetooth PnP check on Windows
            if which_binary("powershell"):
                ps_cmd = [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-PnpDevice -Class Bluetooth -Status OK -ErrorAction SilentlyContinue | Select-Object -First 4 -ExpandProperty FriendlyName",
                ]
                rc_bt, out_bt, _, tr_bt = await run_argv(ps_cmd, timeout_sec=6.0, retries=0)
                traces.append(tr_bt)
                if rc_bt == 0 and out_bt.strip():
                    first_bt = sanitize_display_text(out_bt.splitlines()[0], max_len=80)
                    adapters.append(
                        RfAdapterCapability(
                            interface="bt_win0",
                            phy="windows-bt",
                            transport="ble",
                            driver="Windows Bluetooth Stack",
                            bus_id="PnP",
                            bus_type="Bluetooth",
                            chipset=first_bt,
                            bands_ghz=["2.4"],
                            monitor_mode_supported=False,
                            injection_capable=False,
                            injection_reason="UNSUPPORTED raw HCI BLE sniffing on Windows (use Linux BlueZ)",
                            posture="unsupported",
                            remediation="Run on Linux with BlueZ (`bluetoothctl`/`btmgmt`) for live BLE peripheral/GATT auditing.",
                        )
                    )

        elif sys_name == "darwin":
            priv_mode = "macos-user"
            notes.append("macOS CoreWLAN blocks raw nl80211 frame injection; passive airport/system_profiler discovery only.")
            if which_binary("system_profiler"):
                rc_sp, out_sp, _, tr_sp = await run_argv(["system_profiler", "SPAirPortDataType"], timeout_sec=8.0, retries=0)
                traces.append(tr_sp)
                if rc_sp == 0 and out_sp.strip():
                    adapters.append(
                        RfAdapterCapability(
                            interface="en0",
                            phy="corewlan0",
                            transport="wifi",
                            driver="CoreWLAN",
                            bus_id="PCIe",
                            bus_type="CoreWLAN",
                            chipset="Apple/Broadcom Wi-Fi",
                            bands_ghz=["2.4", "5"],
                            monitor_mode_supported=False,
                            injection_capable=False,
                            injection_reason="UNSUPPORTED on macOS CoreWLAN (no nl80211 injection)",
                            posture="unsupported",
                            remediation="Use Linux nl80211 for monitor-mode & frame-injection testing.",
                        )
                    )

        overall: str = "pass"
        if not adapters:
            overall = "warn"
            notes.append("No active wireless/BLE hardware adapters reported by OS tools.")
        elif any(a.posture == "unsupported" for a in adapters):
            overall = "warn"

        return (
            RfSelfTestResult(
                timestamp_utc=utc_now_iso(),
                platform=platform.system(),
                os_release=platform.release(),
                privilege_mode=priv_mode,
                capabilities_net_raw=cap_raw,
                capabilities_net_admin=cap_admin,
                regulatory_domain=reg_domain,
                adapters=adapters,
                tools=tools,
                overall_posture=overall,  # type: ignore[arg-type]
                notes=notes,
            ),
            traces,
        )

    async def measure_channel_switch_latency(self, iface: str, channel: int) -> tuple[float | None, list[CommandTrace], str | None]:
        """Measure actual nl80211 channel switch latency only when monitor mode is active on Linux."""
        validate_interface_name(iface)
        validate_channel(channel)
        if platform.system().lower() != "linux" or not which_binary("iw"):
            return None, [], "UNSUPPORTED: Channel switching requires Linux + iw + active monitor interface."

        _, out_dev, _, tr_dev = await run_argv(["iw", "dev", iface, "info"], timeout_sec=3.0, retries=0)
        traces = [tr_dev]
        if "type monitor" not in out_dev:
            return None, traces, "UNSUPPORTED: Interface is not in monitor mode (avoiding disruption to managed association)."

        t0 = time.monotonic()
        rc, _, err, tr_set = await run_argv(["iw", "dev", iface, "set", "channel", str(channel)], timeout_sec=3.0, retries=0)
        traces.append(tr_set)
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        if rc != 0:
            self.breaker.record_fault(iface)
            return None, traces, f"Channel switch failed: {sanitize_display_text(err, 120)}"
        self.breaker.record_success(iface)
        return elapsed_ms, traces, None

    async def soft_reset_interface(self, iface: str) -> tuple[bool, list[CommandTrace], str]:
        """Perform bounded soft-reset recovery on USB/HCI/WLAN stalls."""
        validate_interface_name(iface)
        if self.breaker.is_open(iface):
            return False, [], f"Circuit breaker open for {iface} after repeated firmware faults; waiting cooldown."

        sys_name = platform.system().lower()
        traces: list[CommandTrace] = []
        if sys_name != "linux":
            return False, traces, f"Soft-reset via rfkill/ip/hciconfig is Linux-only (current OS: {sys_name})."

        if iface.startswith("hci"):
            if which_binary("hciconfig"):
                rc, _, err, tr = await run_argv(["hciconfig", iface, "reset"], timeout_sec=5.0, retries=0)
                traces.append(tr)
                if rc == 0:
                    self.breaker.record_success(iface)
                    return True, traces, f"Soft-reset {iface} via hciconfig succeeded."
                self.breaker.record_fault(iface)
                return False, traces, f"hciconfig reset failed: {sanitize_display_text(err, 120)}"
            return False, traces, "hciconfig not installed."

        # Wi-Fi interface recovery: rfkill unblock + ip link down/up
        if which_binary("rfkill"):
            _, _, _, tr_rf = await run_argv(["rfkill", "unblock", "wifi"], timeout_sec=3.0, retries=0)
            traces.append(tr_rf)
        if which_binary("ip"):
            rc1, _, err1, tr1 = await run_argv(["ip", "link", "set", iface, "down"], timeout_sec=4.0, retries=0)
            traces.append(tr1)
            rc2, _, err2, tr2 = await run_argv(["ip", "link", "set", iface, "up"], timeout_sec=4.0, retries=0)
            traces.append(tr2)
            if rc1 == 0 and rc2 == 0:
                self.breaker.record_success(iface)
                return True, traces, f"Soft-reset {iface} via ip link down/up succeeded."
            self.breaker.record_fault(iface)
            return False, traces, f"Interface soft-reset failed: {sanitize_display_text(err1 + ' ' + err2, 140)}"
        return False, traces, "`ip` command unavailable."
