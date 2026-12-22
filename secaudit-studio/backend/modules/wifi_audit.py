from __future__ import annotations

import platform
import re
from collections import Counter
from typing import Any

from ..db import compute_evidence_sha256
from ..exec_runner import run_argv, which_binary
from ..schemas import CommandTrace, RemediationItem
from ..validation import sanitize_display_text, validate_interface_name, validate_mac


def _freq_to_channel(freq_mhz: int) -> int:
    if freq_mhz == 2484:
        return 14
    if 2412 <= freq_mhz <= 2472:
        return (freq_mhz - 2407) // 5
    if 5000 <= freq_mhz <= 5900:
        return (freq_mhz - 5000) // 5
    if 5955 <= freq_mhz <= 7115:
        return (freq_mhz - 5950) // 5
    return 0


def _evaluate_ap_posture(entry: dict[str, Any]) -> tuple[str, list[str]]:
    """Classify AP posture (pass|warn|fail) from cipher/AKM, PMF, and WPS metadata."""
    akms = {a.upper() for a in entry.get("akms", [])}
    ciphers = {c.upper() for c in entry.get("ciphers", [])}
    auth_str = str(entry.get("auth_raw", "")).upper()
    pmf = str(entry.get("pmf", "unknown")).lower()
    wps = bool(entry.get("wps", False))

    warnings: list[str] = []
    if "OPEN" in auth_str or (not akms and "WEP" not in auth_str and "WPA" not in auth_str and not ciphers):
        return "fail", ["Open / unencrypted network exposes traffic to passive eavesdropping"]
    if "WEP" in auth_str or "WEP" in ciphers:
        return "fail", ["Deprecated WEP encryption is trivially broken"]
    if "TKIP" in ciphers:
        return "fail", ["Legacy TKIP cipher weakens WPA/WPA2 confidentiality"]

    has_sae = "SAE" in akms or "WPA3" in auth_str
    has_psk = "PSK" in akms or "WPA2" in auth_str
    if has_sae and has_psk:
        warnings.append("WPA2/WPA3 transition mode allows downgrade to WPA2-PSK")
    if not has_sae and has_psk:
        warnings.append("WPA2-only (upgrade to WPA3-SAE if client fleet supports it)")
    if pmf in {"none", "disabled", "no"} and has_psk:
        warnings.append("802.11w Protected Management Frames (PMF) disabled/not required")
    if wps:
        warnings.append("WPS is enabled (disable WPS PIN to prevent offline/brute-force exposure)")

    if warnings:
        return "warn", warnings
    return "pass", ["Strong cipher (CCMP/GCMP) with WPA3/PMF posture"]


def parse_iw_scan(output: str) -> list[dict[str, Any]]:
    """Parse `iw dev <if> scan` (or scan dump) deterministically."""
    aps: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None

    for raw in output.splitlines():
        line = raw.strip()
        bss_m = re.match(r"^BSS\s+([0-9a-fA-F:]{17})\b", line)
        if bss_m:
            if cur:
                aps.append(cur)
            bssid = validate_mac(bss_m.group(1))
            cur = {
                "bssid": bssid,
                "ssid": "<hidden>",
                "channel": 0,
                "freq_mhz": 0,
                "rssi_dbm": -99,
                "ciphers": set(),
                "akms": set(),
                "pmf": "unknown",
                "wps": False,
                "auth_raw": "OPEN",
            }
            continue
        if cur is None:
            continue

        if line.startswith("SSID:"):
            ssid_val = sanitize_display_text(line.split(":", 1)[1], max_len=64)
            cur["ssid"] = ssid_val or "<hidden>"
        elif line.startswith("freq:"):
            try:
                mhz = int(float(line.split(":", 1)[1].strip().split()[0]))
                cur["freq_mhz"] = mhz
                cur["channel"] = _freq_to_channel(mhz)
            except ValueError:
                pass
        elif line.startswith("* primary channel:"):
            try:
                cur["channel"] = int(line.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif line.startswith("signal:"):
            m = re.search(r"(-?\d+(?:\.\d+)?)\s*dBm", line)
            if m:
                cur["rssi_dbm"] = int(float(m.group(1)))
        elif line.startswith("RSN:"):
            cur["auth_raw"] = "WPA2/RSN"
        elif line.startswith("WPA:"):
            if cur["auth_raw"] == "OPEN":
                cur["auth_raw"] = "WPA"
        elif "Pairwise ciphers:" in line or "Group cipher:" in line:
            for c in ("GCMP-256", "GCMP", "CCMP-256", "CCMP", "TKIP", "WEP"):
                if c in line:
                    cur["ciphers"].add(c)
        elif "Authentication suites:" in line:
            for a in ("SAE", "PSK-SHA256", "PSK", "IEEE 802.1X", "FT/PSK", "FT/SAE"):
                if a in line:
                    cur["akms"].add(a)
        elif "Capabilities:" in line:
            if "MFP-required" in line:
                cur["pmf"] = "required"
            elif "MFP-capable" in line:
                cur["pmf"] = "capable"
            elif "Privacy" in line and cur["auth_raw"] == "OPEN":
                cur["auth_raw"] = "WEP/Privacy"
        elif line.startswith("WPS:"):
            cur["wps"] = True

    if cur:
        aps.append(cur)

    for ap in aps:
        ap["ciphers"] = sorted(ap["ciphers"])
        ap["akms"] = sorted(ap["akms"])
        posture, notes = _evaluate_ap_posture(ap)
        ap["security_posture"] = posture
        ap["posture_notes"] = notes
    return aps


def parse_netsh_networks(output: str) -> list[dict[str, Any]]:
    """Parse Windows `netsh wlan show networks mode=bssid` output into normalized AP dicts."""
    aps: list[dict[str, Any]] = []
    cur_ssid = "<hidden>"
    cur_auth = "OPEN"
    cur_enc = ""
    cur_bssid: dict[str, Any] | None = None

    def flush_bssid() -> None:
        nonlocal cur_bssid
        if cur_bssid is not None:
            posture, notes = _evaluate_ap_posture(cur_bssid)
            cur_bssid["security_posture"] = posture
            cur_bssid["posture_notes"] = notes
            aps.append(cur_bssid)
            cur_bssid = None

    for raw in output.splitlines():
        line = raw.strip()
        if not line or ":" not in line:
            continue
        k, _, v = line.partition(":")
        key = k.strip().lower()
        val = sanitize_display_text(v, max_len=128)

        if key.startswith("ssid ") and not key.startswith("bssid"):
            flush_bssid()
            cur_ssid = val or "<hidden>"
            cur_auth = "OPEN"
            cur_enc = ""
        elif key == "authentication":
            cur_auth = val
        elif key == "encryption":
            cur_enc = val
        elif key.startswith("bssid "):
            flush_bssid()
            try:
                bssid = validate_mac(val)
            except Exception:
                bssid = val
            akms: list[str] = []
            u_auth = cur_auth.upper()
            if "WPA3" in u_auth or "SAE" in u_auth:
                akms.append("SAE")
            if "WPA2" in u_auth or "PERSONAL" in u_auth:
                akms.append("PSK")
            if "ENTERPRISE" in u_auth:
                akms.append("IEEE 802.1X")
            ciphers = [cur_enc.upper()] if cur_enc else []
            cur_bssid = {
                "bssid": bssid,
                "ssid": cur_ssid,
                "channel": 0,
                "freq_mhz": 0,
                "rssi_dbm": -90,
                "ciphers": ciphers,
                "akms": akms,
                "pmf": "capable" if "WPA3" in u_auth else "unknown",
                "wps": False,
                "auth_raw": f"{cur_auth} / {cur_enc}",
            }
        elif cur_bssid is not None:
            if key == "signal":
                pct_m = re.search(r"(\d+)\s*%", val)
                if pct_m:
                    pct = int(pct_m.group(1))
                    # Standard Windows Signal % approximation to dBm: (pct / 2) - 100
                    cur_bssid["rssi_dbm"] = max(-100, min(-20, (pct // 2) - 100))
            elif key == "channel":
                try:
                    cur_bssid["channel"] = int(val.split()[0])
                except ValueError:
                    pass

    flush_bssid()
    return aps


async def run_wifi_audit(
    *,
    interface: str = "auto",
    baseline_bssids_by_ssid: dict[str, set[str]] | None = None,
) -> dict[str, Any]:
    """Multi-source real Wi-Fi audit (iw scan + nmcli / netsh) with congestion & BSSID drift."""
    validate_interface_name(interface)
    sys_name = platform.system().lower()
    traces: list[CommandTrace] = []
    aps: list[dict[str, Any]] = []
    handshake_health = "UNSUPPORTED: Passive handshake/PMKID capture-health requires Linux monitor mode + tshark/tcpdump."

    if sys_name == "linux":
        chosen_if = interface
        if chosen_if == "auto" and which_binary("iw"):
            _, out_dev, _, tr_dev = await run_argv(["iw", "dev"], timeout_sec=4.0, retries=0)
            traces.append(tr_dev)
            m = re.search(r"Interface\s+([a-zA-Z0-9_.:-]+)", out_dev)
            chosen_if = m.group(1) if m else "wlan0"

        if which_binary("iw") and chosen_if != "auto":
            # Try live scan first, fall back to cached dump if non-root
            rc, out, _, tr_scan = await run_argv(["iw", "dev", chosen_if, "scan"], timeout_sec=10.0, retries=1)
            traces.append(tr_scan)
            if rc != 0 or not out.strip():
                rc2, out2, _, tr_dump = await run_argv(["iw", "dev", chosen_if, "scan", "dump"], timeout_sec=5.0, retries=0)
                traces.append(tr_dump)
                if rc2 == 0:
                    out = out2
            aps = parse_iw_scan(out)

            # Check if monitor mode + tshark capture readiness exists
            _, info_out, _, tr_info = await run_argv(["iw", "dev", chosen_if, "info"], timeout_sec=3.0, retries=0)
            traces.append(tr_info)
            if "type monitor" in info_out:
                if which_binary("tshark"):
                    handshake_health = f"READY: Monitor mode active on {chosen_if} with tshark available for authorized EAPOL/PMKID health capture."
                elif which_binary("tcpdump"):
                    handshake_health = f"READY: Monitor mode active on {chosen_if} with tcpdump available."
                else:
                    handshake_health = "UNSUPPORTED: Monitor active, but neither tshark nor tcpdump is installed."
            else:
                handshake_health = f"UNSUPPORTED: {chosen_if} is in managed mode; switch an authorized lab interface to monitor mode for EAPOL/PMKID capture-health."

        if not aps and which_binary("nmcli"):
            rc_nm, out_nm, _, tr_nm = await run_argv(
                ["nmcli", "-t", "-f", "BSSID,SSID,CHAN,SIGNAL,SECURITY", "dev", "wifi", "list"],
                timeout_sec=8.0,
                retries=0,
            )
            traces.append(tr_nm)
            if rc_nm == 0:
                for line in out_nm.splitlines():
                    parts = line.replace("\\:", "|").split(":")
                    if len(parts) >= 5:
                        bssid = parts[0].replace("|", ":").upper()
                        ssid = sanitize_display_text(parts[1], 64) or "<hidden>"
                        chan = int(parts[2]) if parts[2].isdigit() else 0
                        sig = int(parts[3]) if parts[3].isdigit() else 50
                        sec = sanitize_display_text(parts[4], 64) or "OPEN"
                        entry = {
                            "bssid": bssid,
                            "ssid": ssid,
                            "channel": chan,
                            "freq_mhz": 0,
                            "rssi_dbm": max(-100, (sig // 2) - 100),
                            "ciphers": ["CCMP"] if "WPA" in sec.upper() else [],
                            "akms": (["SAE"] if "WPA3" in sec.upper() else []) + (["PSK"] if "WPA2" in sec.upper() else []),
                            "pmf": "capable" if "WPA3" in sec.upper() else "unknown",
                            "wps": False,
                            "auth_raw": sec,
                        }
                        posture, notes = _evaluate_ap_posture(entry)
                        entry["security_posture"] = posture
                        entry["posture_notes"] = notes
                        aps.append(entry)

    elif sys_name == "windows" and which_binary("netsh"):
        rc_w, out_w, _, tr_w = await run_argv(
            ["netsh", "wlan", "show", "networks", "mode=bssid"], timeout_sec=8.0, retries=1
        )
        traces.append(tr_w)
        if rc_w == 0:
            aps = parse_netsh_networks(out_w)

    elif sys_name == "darwin":
        airport_bin = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
        if which_binary(airport_bin):
            rc_a, out_a, _, tr_a = await run_argv([airport_bin, "-s"], timeout_sec=8.0, retries=0)
            traces.append(tr_a)
            if rc_a == 0:
                for line in out_a.splitlines()[1:]:
                    m = re.match(r"^\s*(.+?)\s+([0-9a-fA-F:]{17})\s+(-?\d+)\s+(\d+)", line)
                    if m:
                        entry = {
                            "bssid": m.group(2).upper(),
                            "ssid": sanitize_display_text(m.group(1), 64),
                            "channel": int(m.group(4)),
                            "rssi_dbm": int(m.group(3)),
                            "ciphers": ["CCMP"] if "WPA" in line else [],
                            "akms": ["PSK"] if "WPA" in line else [],
                            "pmf": "unknown",
                            "wps": False,
                            "auth_raw": "WPA" if "WPA" in line else "OPEN",
                        }
                        posture, notes = _evaluate_ap_posture(entry)
                        entry["security_posture"] = posture
                        entry["posture_notes"] = notes
                        aps.append(entry)

    # Channel congestion + BSSID drift analysis
    channel_counts = Counter(ap["channel"] for ap in aps if ap.get("channel", 0) > 0)
    observations: list[dict[str, Any]] = []
    remediations: list[RemediationItem] = []

    for ap in aps:
        ch = ap.get("channel", 0)
        peers_on_ch = channel_counts.get(ch, 0)
        ssid = ap["ssid"]
        bssid = ap["bssid"]
        rogue_drift = False
        if baseline_bssids_by_ssid and ssid != "<hidden>" and ssid in baseline_bssids_by_ssid:
            if bssid not in baseline_bssids_by_ssid[ssid]:
                rogue_drift = True
                ap["posture_notes"] = list(ap.get("posture_notes", [])) + [
                    f"New BSSID {bssid} appeared for known SSID '{ssid}' (possible mesh node or rogue AP drift)"
                ]
                if ap["security_posture"] == "pass":
                    ap["security_posture"] = "warn"

        meta = {
            **ap,
            "channel_congestion_aps": peers_on_ch,
            "rogue_bssid_drift": rogue_drift,
            "handshake_health": handshake_health,
        }
        ident = f"{ssid} ({bssid})"
        observations.append({"identifier": ident, "security_posture": ap["security_posture"], "metadata": meta})

        if ap["security_posture"] in {"fail", "warn"}:
            sev = "high" if ap["security_posture"] == "fail" else "medium"
            cvss = 7.4 if sev == "high" else 4.8
            remediations.append(
                RemediationItem(
                    remediation_id=f"wifi-{bssid.replace(':', '').lower()}",
                    title=f"Wi-Fi Security Posture on {ssid} ({bssid})",
                    transport="wifi",
                    severity=sev,
                    cvss_score=cvss,
                    cvss_vector_summary="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N" if sev == "high" else "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    badge="FAIL" if sev == "high" else "WARN",
                    plain_english="; ".join(ap["posture_notes"]),
                    technical_detail=f"Channel={ch}, RSSI={ap.get('rssi_dbm')} dBm, Auth={ap.get('auth_raw')}, Ciphers={ap.get('ciphers')}, AKMs={ap.get('akms')}, PMF={ap.get('pmf')}",
                    fix_steps=[
                        "Configure router security to WPA3-Personal (SAE) or WPA2-AES (CCMP) only.",
                        "Enable 802.11w Protected Management Frames (PMF Required/Capable).",
                        "Disable legacy TKIP, WEP, and WPS PIN support.",
                    ],
                    evidence_sha256=compute_evidence_sha256(meta),
                    asset_identifier=ident,
                )
            )

    if not aps:
        observations.append(
            {
                "identifier": f"wifi-adapter:{interface}",
                "security_posture": "unsupported",
                "metadata": {"reason": "No Wi-Fi networks returned by OS wireless tool", "handshake_health": handshake_health},
            }
        )

    return {
        "observations": observations,
        "remediations": remediations,
        "traces": traces,
        "channel_congestion": dict(channel_counts),
        "handshake_health": handshake_health,
        "summary": f"Audited {len(aps)} Wi-Fi BSSID(s) across {len(channel_counts)} active channel(s).",
    }
