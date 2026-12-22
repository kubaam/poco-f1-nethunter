from __future__ import annotations

import platform
import time
from typing import Any

from ..db import compute_evidence_sha256
from ..exec_runner import run_argv, which_binary
from ..rf_engine import RfEngine
from ..schemas import CommandTrace, RemediationItem
from ..validation import sanitize_display_text, validate_channel, validate_interface_name


async def run_lab_rf_verification(
    *,
    rf_engine: RfEngine,
    interface: str = "auto",
    opt_in_active_rf: bool = False,
    channel: int | None = None,
    max_packets: int = 10,
    max_duration_sec: int = 5,
) -> dict[str, Any]:
    """Opt-in defensive lab RF timing, association-state, and beacon-anomaly verification."""
    validate_interface_name(interface)
    capped_packets = min(max(1, max_packets), 20)
    capped_duration = min(max(1, max_duration_sec), 10)
    traces: list[CommandTrace] = []
    observations: list[dict[str, Any]] = []
    remediations: list[RemediationItem] = []

    if not opt_in_active_rf:
        observations.append(
            {
                "identifier": "lab-rf-verification",
                "security_posture": "unsupported",
                "metadata": {
                    "reason": "Opt-in flag (opt_in_active_rf=true) not enabled; active probe/timing verification skipped.",
                    "packet_cap": capped_packets,
                    "duration_cap_sec": capped_duration,
                },
            }
        )
        return {
            "observations": observations,
            "remediations": remediations,
            "traces": traces,
            "summary": "Lab RF verification skipped (opt-in disabled).",
        }

    sys_name = platform.system().lower()
    if sys_name == "linux" and which_binary("iw"):
        t0 = time.monotonic()
        chosen_if = interface
        if chosen_if == "auto":
            _, out_dev, _, tr_dev = await run_argv(["iw", "dev"], timeout_sec=4.0, retries=0)
            traces.append(tr_dev)
            for line in out_dev.splitlines():
                if line.strip().startswith("Interface "):
                    chosen_if = line.strip().split(None, 1)[1]
                    break

        rc_link, out_link, _, tr_link = await run_argv(["iw", "dev", chosen_if, "link"], timeout_sec=4.0, retries=0)
        traces.append(tr_link)
        link_ms = round((time.monotonic() - t0) * 1000.0, 2)
        associated = rc_link == 0 and "Connected to" in out_link

        ch_latency_ms = None
        ch_note = "Channel test not requested"
        if channel is not None:
            validate_channel(channel)
            ch_latency_ms, ch_traces, ch_err = await rf_engine.measure_channel_switch_latency(chosen_if, channel)
            traces.extend(ch_traces)
            ch_note = ch_err or f"Channel {channel} switch took {ch_latency_ms}ms"

        # If tshark is available and interface is monitor mode, observe bounded beacon frames (no injection/flood)
        beacon_count = 0
        _, info_out, _, tr_info = await run_argv(["iw", "dev", chosen_if, "info"], timeout_sec=3.0, retries=0)
        traces.append(tr_info)
        if "type monitor" in info_out and which_binary("tshark"):
            rc_ts, out_ts, _, tr_ts = await run_argv(
                [
                    "tshark",
                    "-i",
                    chosen_if,
                    "-c",
                    str(capped_packets),
                    "-a",
                    f"duration:{capped_duration}",
                    "-Y",
                    "wlan.fc.type_subtype == 0x08",
                    "-T",
                    "fields",
                    "-e",
                    "wlan.bssid",
                ],
                timeout_sec=float(capped_duration + 3),
                retries=0,
            )
            traces.append(tr_ts)
            if rc_ts == 0:
                beacon_count = len([ln for ln in out_ts.splitlines() if ln.strip()])

        meta = {
            "interface": chosen_if,
            "associated": associated,
            "link_probe_ms": link_ms,
            "channel_switch_ms": ch_latency_ms,
            "channel_note": ch_note,
            "beacons_captured": beacon_count,
            "packet_cap": capped_packets,
            "duration_cap_sec": capped_duration,
            "link_excerpt": sanitize_display_text(out_link, 220),
        }
        posture = "pass" if associated or beacon_count > 0 else "warn"
        observations.append({"identifier": f"lab-rf:{chosen_if}", "security_posture": posture, "metadata": meta})
        return {
            "observations": observations,
            "remediations": remediations,
            "traces": traces,
            "summary": f"Lab RF check on {chosen_if}: link={associated}, beacons={beacon_count}/{capped_packets}, {ch_note}.",
        }

    # Windows / macOS: association-state read-only check only; monitor timing unsupported
    if sys_name == "windows" and which_binary("netsh"):
        t0 = time.monotonic()
        rc, out, _, tr = await run_argv(["netsh", "wlan", "show", "interfaces"], timeout_sec=5.0, retries=0)
        traces.append(tr)
        probe_ms = round((time.monotonic() - t0) * 1000.0, 2)
        connected = rc == 0 and "connected" in out.lower()
        meta = {
            "interface": interface,
            "associated": connected,
            "link_probe_ms": probe_ms,
            "beacon_capture": "UNSUPPORTED on Windows NDIS (requires Linux nl80211 monitor mode)",
            "packet_cap": capped_packets,
            "duration_cap_sec": capped_duration,
        }
        observations.append({"identifier": "lab-rf:windows-wlan", "security_posture": "unsupported", "metadata": meta})
        remediations.append(
            RemediationItem(
                remediation_id="lab-rf-win-unsupported",
                title="Active RF Channel/Beacon Timing Unavailable on Windows",
                transport="rf",
                severity="info",
                cvss_score=0.0,
                cvss_vector_summary="N/A (Platform Capability)",
                badge="UNSUPPORTED",
                plain_english="Windows NDIS drivers block raw monitor-mode beacon timing checks.",
                technical_detail=f"netsh association check succeeded in {probe_ms}ms (connected={connected}), but nl80211 timing requires Linux.",
                fix_steps=["Use SecAudit Studio on Linux with a monitor-capable nl80211 USB adapter for channel-switch and beacon-interval diagnostics."],
                evidence_sha256=compute_evidence_sha256(meta),
                asset_identifier="lab-rf:windows-wlan",
            )
        )
        return {
            "observations": observations,
            "remediations": remediations,
            "traces": traces,
            "summary": f"Windows association state verified ({probe_ms}ms); raw monitor/beacon timing is UNSUPPORTED.",
        }

    observations.append(
        {
            "identifier": "lab-rf:platform",
            "security_posture": "unsupported",
            "metadata": {"reason": f"RF verification binary missing on {sys_name}"},
        }
    )
    return {
        "observations": observations,
        "remediations": remediations,
        "traces": traces,
        "summary": "Lab RF verification unsupported on current host configuration.",
    }
