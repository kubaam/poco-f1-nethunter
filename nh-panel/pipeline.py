"""Deterministic 5-stage defensive assessment pipeline & multi-format report normalizer.

Stages:
  1. inventory      -> Capture or ingest device readiness snapshot
  2. posture_audit  -> Evaluate deterministic defensive configuration rules
  3. normalize      -> Parse imported Nmap XML/gnmap, OWASP ZAP JSON, and SARIF 2.1.0
  4. deduplicate    -> Canonical SHA-256 fingerprinting & corroboration merging
  5. export         -> Priority ranking + deterministic JSON / Markdown / SARIF 2.1.0
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from guardrails import utc_now_iso
from models import DeviceInventory, Finding, PipelineReport, PipelineStageResult, Severity

_PLAINTEXT_OR_RISKY_PORTS: dict[int, tuple[str, Severity, str, str]] = {
    21: (
        "Plaintext FTP service exposed",
        Severity.HIGH,
        "FTP transmits credentials and data without transport encryption.",
        "Disable FTP or migrate transfers to SFTP over SSH with key authentication.",
    ),
    23: (
        "Plaintext Telnet service exposed",
        Severity.CRITICAL,
        "Telnet exposes administrative credentials and commands in cleartext.",
        "Stop and disable telnetd immediately; replace with SSH key-only access.",
    ),
    80: (
        "Unencrypted HTTP service listening",
        Severity.MEDIUM,
        "Plain HTTP lacks transport confidentiality and integrity protection.",
        "Bind local management UIs to 127.0.0.1 or enforce HTTPS/TLS 1.2+.",
    ),
    445: (
        "SMB service exposed on interface",
        Severity.MEDIUM,
        "Exposed SMB increases lateral exposure if guest/legacy dialects are enabled.",
        "Restrict SMB to trusted lab VLANs via firewall rules and disable SMBv1.",
    ),
    3389: (
        "Remote Desktop (RDP) port exposed",
        Severity.MEDIUM,
        "Unrestricted RDP exposure invites credential stuffing if NLA is disabled.",
        "Require Network Level Authentication (NLA) and restrict via VPN/allowlist.",
    ),
    5901: (
        "VNC / KeX desktop port listening",
        Severity.MEDIUM,
        "VNC traffic is unencrypted unless tunneled over SSH.",
        "Bind VNC to localhost (-localhost yes) and tunnel via SSH port forwarding.",
    ),
}


def compute_fingerprint(rule_id: str, asset: str, port: int | None = None) -> str:
    canonical = f"{rule_id.strip().lower()}|{asset.strip().lower()}|{port if port is not None else ''}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _port_rule_id(port: int) -> str:
    return f"NET-EXPOSED-PORT-{port}"


def evaluate_device_posture(inv: DeviceInventory) -> list[Finding]:
    """Deterministic defensive posture checks on a DeviceInventory snapshot."""
    findings: list[Finding] = []
    asset = f"device:{inv.kernel}"

    if inv.crypto_state in {"unsupported", "unencrypted"}:
        findings.append(
            Finding(
                fingerprint=compute_fingerprint("DEV-CRYPTO-UNENCRYPTED", "device:storage"),
                rule_id="DEV-CRYPTO-UNENCRYPTED",
                title="Userdata storage encryption is disabled",
                severity=Severity.HIGH,
                category="Device Readiness",
                asset="device:storage",
                evidence=f"ro.crypto.state={inv.crypto_state}",
                what_it_checks="Checks Android property ro.crypto.state for File-Based Encryption (FBE).",
                risk_context="Without FBE, physical access or recovery mode exposes chroot and assessment logs.",
                remediation="Use physical device lock/screen PIN, keep sensitive logs off device, or re-enable FBE for non-lab use.",
                safe_rollback="Restore original vendor fstab backup and format /data in recovery to re-enable FBE.",
                source_tool="nh-posture",
                confidence=0.98,
            )
        )

    if inv.selinux_mode.lower() == "permissive":
        findings.append(
            Finding(
                fingerprint=compute_fingerprint("DEV-SELINUX-PERMISSIVE", "device:kernel"),
                rule_id="DEV-SELINUX-PERMISSIVE",
                title="SELinux is running in Permissive mode",
                severity=Severity.MEDIUM,
                category="Device Readiness",
                asset="device:kernel",
                evidence=f"getenforce={inv.selinux_mode}",
                what_it_checks="Verifies whether SELinux mandatory access control is Enforcing.",
                risk_context="Permissive mode logs policy violations instead of blocking unauthorized domain transitions.",
                remediation="Switch to Enforcing (`setenforce 1`) outside controlled kernel diagnostics.",
                safe_rollback="Run `setenforce 1` to restore enforcing policy immediately without reboot.",
                source_tool="nh-posture",
                confidence=0.95,
            )
        )

    if not inv.chroot_present:
        findings.append(
            Finding(
                fingerprint=compute_fingerprint("DEV-CHROOT-MISSING", "device:chroot"),
                rule_id="DEV-CHROOT-MISSING",
                title="NetHunter chroot rootfs not detected",
                severity=Severity.INFO,
                category="Device Readiness",
                asset="device:chroot",
                evidence="/data/local/nhsystem/kali-arm64/bin/bash missing or inaccessible",
                what_it_checks="Checks whether the Kali NetHunter chroot rootfs is mounted and executable.",
                risk_context="Chroot-dependent checks fall back to built-in Android/local inspection.",
                remediation="Verify NetHunter module installation or run read-only APK report normalization.",
                safe_rollback="No system files modified; read-only probe.",
                source_tool="nh-posture",
                confidence=0.95,
            )
        )

    if inv.gpt_healthy is False:
        findings.append(
            Finding(
                fingerprint=compute_fingerprint("DEV-GPT-UNHEALTHY", "device:gpt"),
                rule_id="DEV-GPT-UNHEALTHY",
                title="GPT partition table health warning detected",
                severity=Severity.HIGH,
                category="Storage Integrity",
                asset="device:gpt",
                evidence="gpt/fix_gpt.py audit reported CRC mismatch or partition overlap",
                what_it_checks="Validates LUN0 primary/backup GPT CRC32 headers and partition boundaries.",
                risk_context="Corrupt GPT headers or overlapping ranges risk boot or userdata corruption.",
                remediation="Inspect with `python gpt/fix_gpt.py audit` and verify backup before any repair.",
                safe_rollback="Keep primary_orig.bin and gpt-rollback-manifest.json verified with SHA-256.",
                source_tool="nh-posture",
                confidence=0.99,
            )
        )

    if inv.ssh_password_auth.lower() in {"yes", "enabled"}:
        findings.append(
            Finding(
                fingerprint=compute_fingerprint("SVC-SSH-PASSWORDAUTH", "service:sshd", 22),
                rule_id="SVC-SSH-PASSWORDAUTH",
                title="SSH server permits password authentication",
                severity=Severity.MEDIUM,
                category="Service Hardening",
                asset="service:sshd",
                evidence=f"PasswordAuthentication={inv.ssh_password_auth}",
                what_it_checks="Audits /etc/ssh/sshd_config for PasswordAuthentication setting.",
                risk_context="Password-based SSH increases exposure on shared lab Wi-Fi networks.",
                remediation="Set `PasswordAuthentication no` and `PermitRootLogin prohibit-password` in sshd_config.",
                safe_rollback="Restore sshd_config backup and run `service ssh reload`.",
                source_tool="nh-posture",
                confidence=0.95,
                port=22,
            )
        )

    for binding in inv.listening_ports:
        m = re.search(r"(?:0\.0\.0\.0|\*|\[::\]):(\d+)", binding)
        if not m:
            continue
        port = int(m.group(1))
        if port in _PLAINTEXT_OR_RISKY_PORTS:
            title, sev, risk, rem = _PLAINTEXT_OR_RISKY_PORTS[port]
            findings.append(
                Finding(
                    fingerprint=compute_fingerprint(_port_rule_id(port), "localhost", port),
                    rule_id=_port_rule_id(port),
                    title=title,
                    severity=sev,
                    category="Network Exposure",
                    asset="localhost",
                    evidence=f"Wildcard listener detected: {binding}",
                    what_it_checks="Inspects active listening sockets bound to wildcard interfaces (0.0.0.0 / ::).",
                    risk_context=risk,
                    remediation=rem,
                    safe_rollback="Rebind service back to 127.0.0.1 or restore previous service configuration.",
                    source_tool="nh-posture",
                    confidence=0.92,
                    port=port,
                )
            )
        elif port == 8777:
            findings.append(
                Finding(
                    fingerprint=compute_fingerprint("SVC-PANEL-WILDCARD", "localhost", 8777),
                    rule_id="SVC-PANEL-WILDCARD",
                    title="Companion panel bound to wildcard address",
                    severity=Severity.HIGH,
                    category="Service Hardening",
                    asset="localhost",
                    evidence=f"Listener active on {binding}",
                    what_it_checks="Verifies whether nh-panel is restricted to loopback (127.0.0.1).",
                    risk_context="Wildcard binding exposes local control endpoints to other devices on the network.",
                    remediation="Restart nh-panel with default NH_PANEL_HOST=127.0.0.1 or require NH_PANEL_TOKEN.",
                    safe_rollback="Restart nh-panel service with NH_PANEL_HOST=127.0.0.1.",
                    source_tool="nh-posture",
                    confidence=0.97,
                    port=8777,
                )
            )

    if not findings:
        findings.append(
            Finding(
                fingerprint=compute_fingerprint("DEV-POSTURE-BASELINE", asset),
                rule_id="DEV-POSTURE-BASELINE",
                title="Baseline device posture checks passed",
                severity=Severity.INFO,
                category="Device Readiness",
                asset=asset,
                evidence="No critical posture drifts detected in inventory snapshot.",
                what_it_checks="Summarizes readiness when all baseline checks pass.",
                risk_context="Informational baseline confirmation.",
                remediation="Continue periodic configuration audits after OS or chroot updates.",
                safe_rollback="Read-only check; no changes made.",
                source_tool="nh-posture",
                confidence=1.0,
            )
        )
    return findings


def _finding_for_open_port(asset: str, port: int, service: str, version: str, source: str) -> Finding:
    if port in _PLAINTEXT_OR_RISKY_PORTS:
        title, sev, risk, rem = _PLAINTEXT_OR_RISKY_PORTS[port]
        rule_id = _port_rule_id(port)
    else:
        title = f"Open service detected on port {port}/{service}"
        sev = Severity.INFO
        risk = "Every listening network service expands the host attack surface."
        rem = f"Verify whether {service} on port {port} is required and restricted to the lab allowlist."
        rule_id = _port_rule_id(port)

    ev = f"port={port} service={service}" + (f" product={version}" if version else "")
    return Finding(
        fingerprint=compute_fingerprint(rule_id, asset, port),
        rule_id=rule_id,
        title=title,
        severity=sev,
        category="Network Exposure",
        asset=asset,
        evidence=ev,
        what_it_checks=f"Evaluates discovered open TCP/UDP port {port} ({service}) against defensive exposure policy.",
        risk_context=risk,
        remediation=rem,
        safe_rollback="Revert firewall or service config backup if access is unexpectedly blocked.",
        source_tool=source,
        confidence=0.90,
        port=port,
    )


def parse_nmap_xml(xml_text: str) -> list[Finding]:
    """Deterministically parse Nmap XML output into canonical Findings."""
    if not xml_text.strip():
        return []
    root = ET.fromstring(xml_text)
    findings: list[Finding] = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.attrib.get("state") != "up":
            continue
        addr_el = host.find("address")
        asset = addr_el.attrib.get("addr", "unknown-host") if addr_el is not None else "unknown-host"
        ports_el = host.find("ports")
        if ports_el is None:
            continue
        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.attrib.get("state") != "open":
                continue
            port_id = int(port_el.attrib["portid"])
            svc_el = port_el.find("service")
            svc_name = svc_el.attrib.get("name", "unknown") if svc_el is not None else "unknown"
            product = " ".join(
                p for p in [
                    svc_el.attrib.get("product", "") if svc_el is not None else "",
                    svc_el.attrib.get("version", "") if svc_el is not None else "",
                ]
                if p
            )
            findings.append(_finding_for_open_port(asset, port_id, svc_name, product, "nmap-xml"))
    return findings


def parse_nmap_gnmap(text: str) -> list[Finding]:
    """Deterministically parse Nmap grepable (-oG) output into canonical Findings."""
    findings: list[Finding] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("Host:") or "Ports:" not in line:
            continue
        host_part = line.split("Host:", 1)[1].strip().split()[0]
        ports_part = line.split("Ports:", 1)[1]
        for entry in ports_part.split(","):
            fields = [f.strip() for f in entry.strip().split("/")]
            if len(fields) >= 5 and fields[1] == "open":
                try:
                    port_id = int(fields[0])
                except ValueError:
                    continue
                svc = fields[4] or "unknown"
                ver = fields[6] if len(fields) > 6 else ""
                findings.append(_finding_for_open_port(host_part, port_id, svc, ver, "nmap-gnmap"))
    return findings


def parse_zap_json(json_text: str) -> list[Finding]:
    """Deterministically parse OWASP ZAP JSON alert exports into canonical Findings."""
    if not json_text.strip():
        return []
    data = json.loads(json_text)
    risk_map = {
        "3": Severity.HIGH,
        "2": Severity.MEDIUM,
        "1": Severity.LOW,
        "0": Severity.INFO,
    }
    findings: list[Finding] = []
    sites = data.get("site", [])
    if isinstance(sites, dict):
        sites = [sites]
    for site in sites:
        asset = str(site.get("@name") or site.get("name") or "web-target")
        for alert in site.get("alerts", []):
            rule_id = f"ZAP-{alert.get('pluginid', '0')}"
            title = str(alert.get("name") or alert.get("alert") or "ZAP Alert")
            sev = risk_map.get(str(alert.get("riskcode", "1")), Severity.LOW)
            desc = re.sub(r"<[^>]+>", "", str(alert.get("desc", ""))).strip()
            sol = re.sub(r"<[^>]+>", "", str(alert.get("solution", ""))).strip()
            instances = alert.get("instances", [])
            ev = f"instances={len(instances)}"
            if instances and isinstance(instances, list):
                ev += f" sample_uri={instances[0].get('uri', '')}"
            findings.append(
                Finding(
                    fingerprint=compute_fingerprint(rule_id, asset),
                    rule_id=rule_id,
                    title=title,
                    severity=sev,
                    category="Web & API Posture",
                    asset=asset,
                    evidence=ev,
                    what_it_checks=desc or f"OWASP ZAP passive/config check ({rule_id}).",
                    risk_context="Misconfigured HTTP headers or server responses weaken browser/client protections.",
                    remediation=sol or "Harden web server headers and TLS configuration per OWASP ASVS.",
                    safe_rollback="Revert web server header config block and reload server.",
                    source_tool="owasp-zap",
                    confidence=0.85,
                )
            )
    return findings


def parse_sarif_json(json_text: str) -> list[Finding]:
    """Deterministically parse SARIF 2.1.0 logs into canonical Findings."""
    if not json_text.strip():
        return []
    data = json.loads(json_text)
    level_map = {
        "error": Severity.HIGH,
        "warning": Severity.MEDIUM,
        "note": Severity.LOW,
        "none": Severity.INFO,
    }
    findings: list[Finding] = []
    for run in data.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        tool_name = str(driver.get("name") or "sarif-tool")
        rules_by_id = {r.get("id"): r for r in driver.get("rules", []) if r.get("id")}
        for res in run.get("results", []):
            rule_id = str(res.get("ruleId") or "SARIF-RULE")
            rule_meta = rules_by_id.get(rule_id, {})
            level = str(res.get("level") or rule_meta.get("defaultConfiguration", {}).get("level") or "warning")
            sev = level_map.get(level.lower(), Severity.MEDIUM)
            msg = str(res.get("message", {}).get("text") or rule_meta.get("shortDescription", {}).get("text") or rule_id)
            locs = res.get("locations", [])
            asset = "unspecified-artifact"
            if locs:
                phys = locs[0].get("physicalLocation", {})
                uri = phys.get("artifactLocation", {}).get("uri")
                line = phys.get("region", {}).get("startLine")
                if uri:
                    asset = f"{uri}:{line}" if line else str(uri)
            findings.append(
                Finding(
                    fingerprint=compute_fingerprint(rule_id, asset),
                    rule_id=rule_id,
                    title=str(rule_meta.get("name") or msg[:80]),
                    severity=sev,
                    category="Static / Imported SARIF",
                    asset=asset,
                    evidence=msg,
                    what_it_checks=str(rule_meta.get("fullDescription", {}).get("text") or msg),
                    risk_context="Flagged by imported SARIF static/config analyzer.",
                    remediation=str(rule_meta.get("help", {}).get("text") or "Review finding location and apply least-privilege fix."),
                    safe_rollback="Revert configuration or code diff via git.",
                    source_tool=tool_name,
                    confidence=0.88,
                )
            )
    return findings


def deduplicate_findings(findings: list[Finding]) -> tuple[list[Finding], dict[str, int]]:
    """Merge duplicate findings by canonical fingerprint and track reduction metrics."""
    grouped: dict[str, list[Finding]] = {}
    for f in findings:
        grouped.setdefault(f.fingerprint, []).append(f)

    deduped: list[Finding] = []
    for fp, items in grouped.items():
        primary = max(items, key=lambda x: (x.severity.rank, x.confidence))
        sources = tuple(sorted({s for item in items for s in (item.sources or (item.source_tool,))}))
        evidence_parts = []
        seen_ev: set[str] = set()
        for item in items:
            if item.evidence not in seen_ev:
                seen_ev.add(item.evidence)
                evidence_parts.append(item.evidence)
        # Multi-tool corroboration slightly boosts confidence (capped at 0.99).
        boosted_conf = min(0.99, primary.confidence + 0.04 * (len(sources) - 1))
        deduped.append(
            Finding(
                fingerprint=fp,
                rule_id=primary.rule_id,
                title=primary.title,
                severity=primary.severity,
                category=primary.category,
                asset=primary.asset,
                evidence=" | ".join(evidence_parts),
                what_it_checks=primary.what_it_checks,
                risk_context=primary.risk_context,
                remediation=primary.remediation,
                safe_rollback=primary.safe_rollback,
                source_tool=primary.source_tool,
                confidence=round(boosted_conf, 2),
                sources=sources,
                duplicate_count=len(items),
                port=primary.port,
            )
        )

    prioritized = sorted(deduped, key=lambda f: (-f.priority_score(), f.severity.rank * -1, f.asset, f.rule_id))
    stats = {
        "raw_count": len(findings),
        "deduplicated_count": len(prioritized),
        "duplicates_merged": max(0, len(findings) - len(prioritized)),
    }
    return prioritized, stats


def export_json(report: PipelineReport) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


def export_markdown(report: PipelineReport) -> str:
    lines = [
        "# NH Commander Defensive Assessment Report",
        "",
        f"- **Generated (UTC):** {report.generated_utc}",
        f"- **Provenance:** `{report.provenance}`",
        f"- **Kernel / Crypto:** `{report.inventory.kernel}` / `{report.inventory.crypto_state}`",
        f"- **Raw Findings:** {report.metrics['raw_count']} -> **Deduplicated:** {report.metrics['deduplicated_count']} "
        f"(merged {report.metrics['duplicates_merged']})",
        "",
        "## Pipeline Stages",
        "",
        "| Stage | Status | In | Out | Notes |",
        "|---|---|---:|---:|---|",
    ]
    for st in report.stages:
        lines.append(f"| `{st.stage}` | {st.status} | {st.input_count} | {st.output_count} | {st.notes} |")

    lines.extend(["", "## Prioritized Remediation Queue", ""])
    for idx, f in enumerate(report.findings, start=1):
        srcs = ", ".join(f.sources or (f.source_tool,))
        lines.extend([
            f"### {idx}. [{f.severity.value}] {f.title} (`{f.rule_id}`)",
            f"- **Asset:** `{f.asset}` | **Priority:** {f.priority_score()} | **Sources:** `{srcs}` (merged {f.duplicate_count}x)",
            f"- **What it checks:** {f.what_it_checks}",
            f"- **Evidence:** `{f.evidence}`",
            f"- **Risk context:** {f.risk_context}",
            f"- **Remediation:** {f.remediation}",
            f"- **Safe rollback:** {f.safe_rollback}",
            "",
        ])
    return "\n".join(lines)


def export_sarif(report: PipelineReport) -> str:
    level_for_sev = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.what_it_checks},
                "help": {"text": f"{f.remediation} Rollback: {f.safe_rollback}"},
                "defaultConfiguration": {"level": level_for_sev[f.severity]},
                "properties": {"category": f.category, "severity": f.severity.value},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level_for_sev[f.severity],
                "message": {"text": f"{f.title}: {f.evidence}. Remediation: {f.remediation}"},
                "fingerprints": {"nhcommander/v1": f.fingerprint},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.asset},
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity.value,
                    "priorityScore": f.priority_score(),
                    "sources": list(f.sources or (f.source_tool,)),
                    "duplicateCount": f.duplicate_count,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "NH Commander",
                        "version": "2.0.0",
                        "informationUri": "https://github.com/kubaam/poco-f1-nethunter",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def run_pipeline(
    inventory: DeviceInventory,
    nmap_xml: str = "",
    nmap_gnmap: str = "",
    zap_json: str = "",
    sarif_json: str = "",
) -> PipelineReport:
    """Execute the full 5-stage defensive pipeline deterministically."""
    stages: list[PipelineStageResult] = []
    stages.append(
        PipelineStageResult(
            stage="inventory",
            status="COMPLETED",
            input_count=0,
            output_count=1,
            notes=f"kernel={inventory.kernel}, provenance={inventory.provenance}",
        )
    )

    posture_findings = evaluate_device_posture(inventory)
    stages.append(
        PipelineStageResult(
            stage="posture_audit",
            status="COMPLETED",
            input_count=1,
            output_count=len(posture_findings),
            notes="Evaluated storage, SELinux, chroot, GPT, SSH, and socket exposure rules.",
        )
    )

    imported: list[Finding] = []
    if nmap_xml.strip():
        imported.extend(parse_nmap_xml(nmap_xml))
    if nmap_gnmap.strip():
        imported.extend(parse_nmap_gnmap(nmap_gnmap))
    if zap_json.strip():
        imported.extend(parse_zap_json(zap_json))
    if sarif_json.strip():
        imported.extend(parse_sarif_json(sarif_json))

    all_raw = posture_findings + imported
    stages.append(
        PipelineStageResult(
            stage="normalize",
            status="COMPLETED",
            input_count=len(all_raw),
            output_count=len(all_raw),
            notes=f"Normalized {len(imported)} imported + {len(posture_findings)} device posture findings.",
        )
    )

    deduped, dedup_stats = deduplicate_findings(all_raw)
    stages.append(
        PipelineStageResult(
            stage="deduplicate",
            status="COMPLETED",
            input_count=dedup_stats["raw_count"],
            output_count=dedup_stats["deduplicated_count"],
            notes=f"Merged {dedup_stats['duplicates_merged']} duplicate finding(s) via canonical SHA-256.",
        )
    )

    sev_counts = {s.value: 0 for s in Severity}
    for f in deduped:
        sev_counts[f.severity.value] += 1

    stages.append(
        PipelineStageResult(
            stage="export",
            status="COMPLETED",
            input_count=len(deduped),
            output_count=len(deduped),
            notes="Ranked by severity * confidence; ready for JSON/Markdown/SARIF 2.1.0.",
        )
    )

    return PipelineReport(
        generated_utc=utc_now_iso(),
        provenance=inventory.provenance,
        inventory=inventory,
        stages=stages,
        findings=deduped,
        metrics={**dedup_stats, "severity_counts": sev_counts},
    )


def _cli() -> int:
    parser = argparse.ArgumentParser(description="Run the NH Commander 5-stage normalization pipeline.")
    parser.add_argument("--nmap-xml", type=Path, default=None)
    parser.add_argument("--nmap-gnmap", type=Path, default=None)
    parser.add_argument("--zap-json", type=Path, default=None)
    parser.add_argument("--sarif-json", type=Path, default=None)
    parser.add_argument("--format", choices=["json", "markdown", "sarif"], default="sarif")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    inv = DeviceInventory(
        kernel="4.9.337-perf-nethunter",
        crypto_state="unsupported",
        selinux_mode="Enforcing",
        wlan_ip="127.0.0.1/32",
        external_adapter=None,
        chroot_present=True,
        gpt_healthy=True,
        ssh_password_auth="no",
        services={"ssh": True, "postgresql": True},
        listening_ports=["127.0.0.1:8777"],
        provenance="MOCKED_FIXTURE",
    )
    report = run_pipeline(
        inv,
        nmap_xml=args.nmap_xml.read_text(encoding="utf-8") if args.nmap_xml else "",
        nmap_gnmap=args.nmap_gnmap.read_text(encoding="utf-8") if args.nmap_gnmap else "",
        zap_json=args.zap_json.read_text(encoding="utf-8") if args.zap_json else "",
        sarif_json=args.sarif_json.read_text(encoding="utf-8") if args.sarif_json else "",
    )
    rendered = {
        "json": export_json,
        "markdown": export_markdown,
        "sarif": export_sarif,
    }[args.format](report)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
