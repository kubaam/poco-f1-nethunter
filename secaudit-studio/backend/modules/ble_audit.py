from __future__ import annotations

import platform
import re
from typing import Any

from ..db import compute_evidence_sha256
from ..exec_runner import run_argv, which_binary
from ..schemas import CommandTrace, RemediationItem
from ..validation import sanitize_display_text, validate_interface_name


def parse_bluetoothctl_devices(output: str) -> list[dict[str, Any]]:
    devices: list[dict[str, Any]] = []
    for line in output.splitlines():
        m = re.match(r"^Device\s+([0-9A-Fa-f:]{17})\s*(.*)$", line.strip())
        if m:
            devices.append(
                {
                    "mac": m.group(1).upper(),
                    "name": sanitize_display_text(m.group(2), max_len=64) or "<unnamed>",
                }
            )
    return devices


async def run_ble_audit(*, interface: str = "auto") -> dict[str, Any]:
    """Read-only BLE peripheral & GATT exposure audit (zero writes/exploits)."""
    validate_interface_name(interface)
    sys_name = platform.system().lower()
    traces: list[CommandTrace] = []
    observations: list[dict[str, Any]] = []
    remediations: list[RemediationItem] = []

    if sys_name == "linux" and which_binary("bluetoothctl"):
        rc_list, out_list, _, tr_list = await run_argv(["bluetoothctl", "devices"], timeout_sec=5.0, retries=0)
        traces.append(tr_list)
        if rc_list != 0 or "No default controller available" in out_list:
            reason = "UNSUPPORTED: No active BlueZ Bluetooth controller (hciX) detected."
            observations.append({"identifier": f"ble:{interface}", "security_posture": "unsupported", "metadata": {"reason": reason}})
            return {"observations": observations, "remediations": remediations, "traces": traces, "summary": reason}

        # Short passive discovery scan (4s bounded) followed by read-only `info <mac>`
        _, _, _, tr_scan = await run_argv(["bluetoothctl", "--timeout", "4", "scan", "on"], timeout_sec=7.0, retries=0)
        traces.append(tr_scan)
        _, out_devs, _, tr_devs = await run_argv(["bluetoothctl", "devices"], timeout_sec=4.0, retries=0)
        traces.append(tr_devs)

        parsed = parse_bluetoothctl_devices(out_devs)
        for dev in parsed[:25]:
            mac = dev["mac"]
            rc_info, out_info, _, tr_info = await run_argv(["bluetoothctl", "info", mac], timeout_sec=3.0, retries=0)
            traces.append(tr_info)
            uuids = re.findall(r"UUID:\s+(.+)", out_info) if rc_info == 0 else []
            rssi_m = re.search(r"RSSI:\s+(-?\d+)", out_info) if rc_info == 0 else None
            paired = "Paired: yes" in out_info
            legacy = "LegacyPairing: yes" in out_info
            trusted = "Trusted: yes" in out_info
            posture = "warn" if (legacy or (not paired and len(uuids) > 0)) else "pass"

            meta = {
                "mac": mac,
                "name": dev["name"],
                "rssi_dbm": int(rssi_m.group(1)) if rssi_m else None,
                "paired": paired,
                "trusted": trusted,
                "legacy_pairing": legacy,
                "advertised_uuids": [sanitize_display_text(u, 80) for u in uuids[:12]],
                "mode": "read_only",
            }
            ident = f"{dev['name']} ({mac})"
            observations.append({"identifier": ident, "security_posture": posture, "metadata": meta})
            if posture == "warn":
                remediations.append(
                    RemediationItem(
                        remediation_id=f"ble-{mac.replace(':', '').lower()}",
                        title=f"BLE Pairing / Service Exposure on {dev['name']} ({mac})",
                        transport="ble",
                        severity="medium" if legacy else "low",
                        cvss_score=5.3 if legacy else 3.1,
                        cvss_vector_summary="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        badge="WARN",
                        plain_english="Device advertises services without pairing or allows Legacy Pairing.",
                        technical_detail=f"LegacyPairing={legacy}, Paired={paired}, UUIDs={len(uuids)}",
                        fix_steps=[
                            "Require LE Secure Connections (numeric comparison/passkey) instead of Legacy Pairing.",
                            "Restrict sensitive GATT characteristics behind authenticated/encrypted links.",
                        ],
                        evidence_sha256=compute_evidence_sha256(meta),
                        asset_identifier=ident,
                    )
                )

        if not parsed:
            observations.append(
                {
                    "identifier": "ble:hci-scan",
                    "security_posture": "pass",
                    "metadata": {"reason": "BlueZ active; zero nearby BLE peripherals discovered during 4s passive window."},
                }
            )
        return {
            "observations": observations,
            "remediations": remediations,
            "traces": traces,
            "summary": f"Read-only BLE audit inspected {len(parsed)} peripheral(s).",
        }

    # Windows / macOS real adapter visibility check without fake BLE scans
    meta = {
        "reason": f"UNSUPPORTED: Direct BlueZ GATT/LE read-only scanning is not natively exposed on {sys_name} without external BLE dongle + Linux.",
        "remediation": "Run SecAudit Studio on Linux with BlueZ (`bluez` + `bluetoothctl`) for live BLE peripheral/GATT auditing.",
    }
    observations.append({"identifier": "ble:host-stack", "security_posture": "unsupported", "metadata": meta})
    remediations.append(
        RemediationItem(
            remediation_id="ble-platform-unsupported",
            title="BLE GATT Audit Unsupported on Current OS Stack",
            transport="ble",
            severity="info",
            cvss_score=0.0,
            cvss_vector_summary="N/A (Platform Capability)",
            badge="UNSUPPORTED",
            plain_english=meta["reason"],
            technical_detail=f"OS={sys_name}, bluetoothctl={'present' if which_binary('bluetoothctl') else 'absent'}",
            fix_steps=[meta["remediation"]],
            evidence_sha256=compute_evidence_sha256(meta),
            asset_identifier="ble:host-stack",
        )
    )
    return {"observations": observations, "remediations": remediations, "traces": traces, "summary": meta["reason"]}
