from __future__ import annotations

import asyncio
import ipaddress
import platform
import re
import socket
import xml.etree.ElementTree as ET
from typing import Any

from ..db import compute_evidence_sha256
from ..exec_runner import run_argv, which_binary
from ..schemas import CommandTrace, RemediationItem
from ..validation import sanitize_display_text, validate_ip_or_cidr


RISKY_PORTS = {
    21: ("FTP", "high", 7.5, "Cleartext FTP service exposed; replace with SFTP/SSH."),
    23: ("Telnet", "critical", 9.8, "Unencrypted Telnet remote shell exposed; disable immediately and use SSH."),
    445: ("SMB", "medium", 5.3, "SMB file sharing exposed; restrict to authorized LAN hosts and require SMBv3 signing."),
    3389: ("RDP", "medium", 5.9, "Remote Desktop exposed; enforce NLA and VPN/firewall allowlisting."),
    5900: ("VNC", "high", 7.5, "VNC screen sharing exposed; tunnel over SSH and enforce strong authentication."),
}


def parse_arp_output(output: str) -> list[dict[str, str]]:
    """Parse Linux `ip neigh show` and Windows `arp -a` outputs."""
    entries: list[dict[str, str]] = []
    seen: set[str] = set()
    for line in output.splitlines():
        s = line.strip()
        if not s:
            continue
        # Linux: 10.10.10.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
        m_lin = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]{17})\s+(\S+)", s)
        if m_lin:
            ip, mac, state = m_lin.group(1), m_lin.group(2).upper(), m_lin.group(3)
            if ip not in seen:
                seen.add(ip)
                entries.append({"ip": ip, "mac": mac, "state": state})
            continue
        # Windows: 10.10.10.1           aa-bb-cc-dd-ee-ff     dynamic
        m_win = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\S+)", s)
        if m_win:
            ip, mac, state = m_win.group(1), m_win.group(2).replace("-", ":").upper(), m_win.group(3)
            if not ip.endswith(".255") and not ip.startswith("224.") and not ip.startswith("239.") and ip not in seen:
                seen.add(ip)
                entries.append({"ip": ip, "mac": mac, "state": state})
    return entries


def parse_nmap_xml_hosts(xml_text: str) -> dict[str, list[dict[str, Any]]]:
    """Parse Nmap XML output safely with stdlib ElementTree."""
    host_ports: dict[str, list[dict[str, Any]]] = {}
    if not xml_text.strip().startswith("<"):
        return host_ports
    root = ET.fromstring(xml_text)
    for host in root.findall("host"):
        addr_el = host.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host.find("address")
        if addr_el is None:
            continue
        ip = addr_el.attrib.get("addr", "")
        if not ip:
            continue
        ports: list[dict[str, Any]] = []
        for port in host.findall("./ports/port"):
            state_el = port.find("state")
            if state_el is None or state_el.attrib.get("state") != "open":
                continue
            svc_el = port.find("service")
            ports.append(
                {
                    "port": int(port.attrib.get("portid", "0")),
                    "protocol": port.attrib.get("protocol", "tcp"),
                    "service": sanitize_display_text(svc_el.attrib.get("name", "unknown") if svc_el is not None else "unknown", 40),
                    "product": sanitize_display_text(svc_el.attrib.get("product", "") if svc_el is not None else "", 80),
                }
            )
        host_ports[ip] = ports
    return host_ports


def detect_local_default_subnet() -> str:
    """Detect local primary IPv4 address -> /24 subnet using non-sending UDP socket bind."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        local_ip = sock.getsockname()[0]
        sock.close()
        iface = ipaddress.IPv4Interface(f"{local_ip}/24")
        return str(iface.network)
    except OSError:
        return "127.0.0.1/32"


async def _fallback_tcp_probe(ip: str, ports: tuple[int, ...] = (21, 22, 23, 53, 80, 443, 445, 3389, 8080, 8443)) -> list[dict[str, Any]]:
    """Bounded async TCP connect fallback when nmap is not installed."""
    open_ports: list[dict[str, Any]] = []

    async def check_one(port: int) -> None:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=0.6)
            banner = ""
            if port in {21, 22}:
                try:
                    raw = await asyncio.wait_for(reader.read(128), timeout=0.35)
                    banner = sanitize_display_text(raw.decode("utf-8", errors="replace"), 80)
                except Exception:
                    pass
            writer.close()
            await writer.wait_closed()
            open_ports.append({"port": port, "protocol": "tcp", "service": f"tcp/{port}", "product": banner})
        except Exception:
            pass

    await asyncio.gather(*(check_one(p) for p in ports))
    return sorted(open_ports, key=lambda item: item["port"])


async def run_lan_audit(*, target: str = "auto") -> dict[str, Any]:
    """Multi-source LAN audit: OS ARP/neighbor cache + bounded nmap (or async TCP fallback)."""
    resolved_target = detect_local_default_subnet() if target == "auto" else validate_ip_or_cidr(target)
    traces: list[CommandTrace] = []
    arp_entries: list[dict[str, str]] = []
    sys_name = platform.system().lower()

    if sys_name == "linux" and which_binary("ip"):
        rc_arp, out_arp, _, tr_arp = await run_argv(["ip", "neigh", "show"], timeout_sec=4.0, retries=0)
        traces.append(tr_arp)
        if rc_arp == 0:
            arp_entries = parse_arp_output(out_arp)
    elif which_binary("arp"):
        rc_arp, out_arp, _, tr_arp = await run_argv(["arp", "-a"], timeout_sec=4.0, retries=0)
        traces.append(tr_arp)
        if rc_arp == 0:
            arp_entries = parse_arp_output(out_arp)

    # Filter ARP neighbors matching target network
    target_net = ipaddress.ip_network(resolved_target, strict=False) if "/" in resolved_target else ipaddress.ip_network(f"{resolved_target}/32")
    scoped_hosts: dict[str, dict[str, Any]] = {}
    for e in arp_entries:
        try:
            if ipaddress.ip_address(e["ip"]) in target_net:
                scoped_hosts[e["ip"]] = {"ip": e["ip"], "mac": e["mac"], "state": e["state"], "ports": []}
        except ValueError:
            continue

    if "/" not in resolved_target and resolved_target not in scoped_hosts:
        scoped_hosts[resolved_target] = {"ip": resolved_target, "mac": "", "state": "targeted", "ports": []}

    nmap_bin = which_binary("nmap")
    if nmap_bin:
        # Bounded fast TCP connect check on top 25 ports (6s per-host timeout)
        rc_nm, out_nm, _, tr_nm = await run_argv(
            [nmap_bin, "-sT", "--top-ports", "25", "-Pn", "-T4", "--host-timeout", "6s", "-oX", "-", resolved_target],
            timeout_sec=30.0,
            retries=0,
        )
        traces.append(tr_nm)
        if rc_nm == 0 and out_nm:
            for ip, ports in parse_nmap_xml_hosts(out_nm).items():
                entry = scoped_hosts.setdefault(ip, {"ip": ip, "mac": "", "state": "up", "ports": []})
                entry["ports"] = ports
    else:
        # Deterministic Python TCP fallback on up to 8 ARP hosts
        probe_ips = list(scoped_hosts.keys())[:8]
        results = await asyncio.gather(*(_fallback_tcp_probe(ip) for ip in probe_ips))
        for ip, ports in zip(probe_ips, results):
            scoped_hosts[ip]["ports"] = ports

    observations: list[dict[str, Any]] = []
    remediations: list[RemediationItem] = []

    for ip, info in sorted(scoped_hosts.items()):
        ports = info["ports"]
        worst_posture = "pass"
        risk_notes: list[str] = []
        for p in ports:
            port_num = int(p["port"])
            if port_num in RISKY_PORTS:
                label, sev, cvss, fix = RISKY_PORTS[port_num]
                worst_posture = "fail" if sev in {"critical", "high"} else ("warn" if worst_posture != "fail" else "fail")
                risk_notes.append(f"Port {port_num} ({label}) open")
                remediations.append(
                    RemediationItem(
                        remediation_id=f"lan-{ip}-{port_num}",
                        title=f"Exposed {label} Service on {ip}:{port_num}",
                        transport="lan",
                        severity=sev,  # type: ignore[arg-type]
                        cvss_score=cvss,
                        cvss_vector_summary="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" if sev == "critical" else "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:M/I:L/A:N",
                        badge="FAIL" if sev in {"critical", "high"} else "WARN",
                        plain_english=fix,
                        technical_detail=f"Host {ip} ({info.get('mac') or 'MAC unknown'}) has TCP/{port_num} ({p.get('service')}) open.",
                        fix_steps=[fix, f"Restrict TCP/{port_num} via host firewall to management VLAN only."],
                        evidence_sha256=compute_evidence_sha256({"ip": ip, "port": p}),
                        asset_identifier=ip,
                    )
                )

        if not risk_notes and ports:
            risk_notes.append(f"{len(ports)} open TCP port(s): {', '.join(str(p['port']) for p in ports[:8])}")
        elif not ports:
            risk_notes.append("No exposed ports detected in top-port check")

        observations.append(
            {
                "identifier": ip,
                "security_posture": worst_posture,
                "metadata": {
                    "target_scope": resolved_target,
                    "mac": info.get("mac", ""),
                    "neighbor_state": info.get("state", ""),
                    "open_ports": ports,
                    "notes": risk_notes,
                    "nmap_used": nmap_bin is not None,
                },
            }
        )

    return {
        "observations": observations,
        "remediations": remediations,
        "traces": traces,
        "target": resolved_target,
        "summary": f"LAN audit on {resolved_target} observed {len(observations)} host(s) with {len(remediations)} exposure finding(s).",
    }
