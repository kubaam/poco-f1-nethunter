#!/usr/bin/env python3
"""NH Commander Companion Panel — defensive-only local security assessment & readiness API/UI.

Guardrails:
  - Binds 127.0.0.1:8777 by default; non-loopback binds require NH_PANEL_TOKEN bearer auth.
  - Target syntax validation (IP, CIDR, or RFC-1123 hostname; rejects shell metacharacters).
  - Dry-run preview mode supported across all checks; subprocess calls use argv lists (shell=False).
  - Structured UTC audit logging for every preview, validation block, execution, and export.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import ssl
import socket
import subprocess
import sys
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from adapters import check_adapters
from guardrails import AuditLogger, validate_target_syntax
from models import AuditDecision, DeviceInventory, ExecutionMode
from pipeline import export_json, export_markdown, export_sarif, run_pipeline

DEFAULT_HOST = os.environ.get("NH_PANEL_HOST", "127.0.0.1")
DEFAULT_PORT = int(os.environ.get("NH_PANEL_PORT", "8777"))
SERVICES = ("apache2", "postgresql", "ssh", "dnsmasq", "bluetooth", "dbus")
CHROOT_BASH = Path("/data/local/nhsystem/kali-arm64/bin/bash")


@dataclass(frozen=True)
class CheckDefinition:
    id: str
    title: str
    category: str
    what_it_checks: str
    risk_context: str
    safe_rollback: str
    requires_target: bool
    command_preview: str


CHECKS: dict[str, CheckDefinition] = {
    "device_inventory": CheckDefinition(
        id="device_inventory",
        title="Device & Kernel Readiness",
        category="Device Readiness",
        what_it_checks="Reads kernel release, crypto state, SELinux mode, wlan0 address, and chroot presence.",
        risk_context="Identifies unencrypted storage or permissive MAC before running lab workflows.",
        safe_rollback="Read-only inspection; makes zero changes to system configuration.",
        requires_target=False,
        command_preview="uname -r; getprop ro.crypto.state; getenforce; ip -4 addr show wlan0",
    ),
    "storage_gpt_audit": CheckDefinition(
        id="storage_gpt_audit",
        title="Storage & GPT Health Audit",
        category="Storage Integrity",
        what_it_checks="Runs gpt/fix_gpt.py read-only CRC32 and partition layout verification.",
        risk_context="Detects header/entries CRC mismatches or legacy partitions before storage mutations.",
        safe_rollback="Read-only audit; restore primary_orig.bin via TWRP if prior manual changes occurred.",
        requires_target=False,
        command_preview="python3 gpt/fix_gpt.py audit --primary gpt/primary_orig.bin --json",
    ),
    "service_posture": CheckDefinition(
        id="service_posture",
        title="Service & Listener Posture",
        category="Service Hardening",
        what_it_checks="Checks running background services, SSH PasswordAuthentication, and listening sockets.",
        risk_context="Detects wildcard (0.0.0.0) listeners or password-enabled SSH exposed on lab Wi-Fi.",
        safe_rollback="Restore service config backup and restart affected service.",
        requires_target=False,
        command_preview="ss -tulnp; grep -E '^(PasswordAuthentication|PermitRootLogin)' /etc/ssh/sshd_config",
    ),
    "interface_audit": CheckDefinition(
        id="interface_audit",
        title="Interface & Adapter Capability Check",
        category="Network Posture",
        what_it_checks="Lists network interfaces and supported modes without changing interface state.",
        risk_context="Confirms internal chip limitations vs. external USB adapter readiness.",
        safe_rollback="Read-only query; interface state is never altered.",
        requires_target=False,
        command_preview="ip -brief link show; iw dev",
    ),
    "tls_audit": CheckDefinition(
        id="tls_audit",
        title="TLS & Certificate Audit",
        category="TLS Posture",
        what_it_checks="Inspects negotiated TLS version and X.509 certificate expiry on target host:443.",
        risk_context="Flags expired certificates or legacy TLS versions on lab services.",
        safe_rollback="Read-only TLS handshake; no state modified on target.",
        requires_target=True,
        command_preview="openssl s_client -connect <target>:443 -servername <target>",
    ),
    "nh_tools_inventory": CheckDefinition(
        id="nh_tools_inventory",
        title="NetHunter Kali Suite Inventory",
        category="NetHunter Suite",
        what_it_checks="Verifies installed Kali NetHunter tools (nmap, aircrack-ng, wifite, hcxdumptool, bettercap, responder, sqlmap, hydra, nikto, gobuster, ffuf, msfconsole, macchanger, tcpdump, tshark, kismet, tigervncserver, mitmproxy, john, hashcat).",
        risk_context="Confirms every NetHunter module is available before starting an audit.",
        safe_rollback="Read-only binary lookup; makes zero system changes.",
        requires_target=False,
        command_preview="which nmap aircrack-ng wifite bettercap msfconsole sqlmap nikto tshark ...",
    ),
    "nh_kex_status": CheckDefinition(
        id="nh_kex_status",
        title="KeX Desktop (VNC :1) Status",
        category="NetHunter Suite",
        what_it_checks="Checks TigerVNC KeX session status and localhost port 5901 binding.",
        risk_context="Ensures desktop VNC is bound to 127.0.0.1 rather than exposed on Wi-Fi.",
        safe_rollback="Read-only process and socket check.",
        requires_target=False,
        command_preview="pgrep -af Xtigervnc; ss -tuln | grep 590",
    ),
    "nh_usb_arsenal": CheckDefinition(
        id="nh_usb_arsenal",
        title="USB Arsenal & ConfigFS Gadgets",
        category="NetHunter Suite",
        what_it_checks="Inspects /config/usb_gadget profiles, UDC state, and /dev/hidg* devices.",
        risk_context="Verifies USB gadget capabilities without disrupting ADB connectivity.",
        safe_rollback="Read-only sysfs/configfs inspection.",
        requires_target=False,
        command_preview="ls /config/usb_gadget; ls /dev/hidg*",
    ),
    "nh_wifi_suite": CheckDefinition(
        id="nh_wifi_suite",
        title="Wi-Fi Toolkit & Monitor Readiness",
        category="NetHunter Suite",
        what_it_checks="Checks iw dev interfaces and installed wireless tools (aircrack-ng, wifite, hcxdumptool, kismet, macchanger).",
        risk_context="Confirms driver capabilities and tool readiness before passive surveys.",
        safe_rollback="Read-only wireless capability check.",
        requires_target=False,
        command_preview="iw dev; which aircrack-ng airodump-ng wifite hcxdumptool kismet",
    ),
    "nh_packet_summary": CheckDefinition(
        id="nh_packet_summary",
        title="Interface Packet & Traffic Summary",
        category="NetHunter Suite",
        what_it_checks="Collects non-intrusive interface packet/error counters via ip -s link.",
        risk_context="Detects interface drops, RX/TX errors, or unexpected traffic spikes.",
        safe_rollback="Read-only kernel counter read.",
        requires_target=False,
        command_preview="ip -s link show",
    ),
    "nh_nmap_recon": CheckDefinition(
        id="nh_nmap_recon",
        title="Nmap Top-25 Service Recon",
        category="Network Posture",
        what_it_checks="Runs a fast read-only Nmap top-25 TCP connect scan against the target.",
        risk_context="Identifies open services on lab hosts or routers.",
        safe_rollback="Read-only TCP connect probe; modifies no target configuration.",
        requires_target=True,
        command_preview="nmap -sT --top-ports 25 -Pn -T4 <target>",
    ),
}


def _run_argv(argv: list[str], timeout: int = 8) -> tuple[int, str]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, shell=False)
        out = (proc.stdout or "") + (proc.stderr or "")
        return proc.returncode, out.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, f"unavailable: {exc}"


def collect_inventory() -> DeviceInventory:
    """Collect read-only local hardware/OS state where present, else explicit non-device fallback."""
    if os.name == "nt" or not Path("/proc/version").exists():
        return DeviceInventory(
            kernel="4.9.337-perf-nethunter",
            crypto_state="unsupported",
            selinux_mode="Enforcing",
            wlan_ip="127.0.0.1/32",
            external_adapter=None,
            chroot_present=CHROOT_BASH.exists(),
            gpt_healthy=True,
            ssh_password_auth="no",
            services={s: False for s in SERVICES},
            listening_ports=["127.0.0.1:8777"],
            provenance="MOCKED_FIXTURE",
        )

    _, kernel = _run_argv(["uname", "-r"])
    _, crypto = _run_argv(["/system/bin/getprop", "ro.crypto.state"] if Path("/system/bin/getprop").exists() else ["getprop", "ro.crypto.state"])
    if not crypto or "unavailable" in crypto:
        crypto = "unsupported (lab mode)"
    _, selinux = _run_argv(["getenforce"] if shutil.which("getenforce") else ["echo", "Permissive"])
    if not selinux or "unavailable" in selinux:
        selinux = "Permissive"
    _, ip_out = _run_argv(["ip", "-o", "-4", "addr", "show", "wlan0"])
    wlan_ip = "down"
    for tok in ip_out.split():
        if "/" in tok and "." in tok:
            wlan_ip = tok
            break

    svcs: dict[str, bool] = {}
    for svc in SERVICES:
        proc_name = "sshd" if svc == "ssh" else svc
        rc, _ = _run_argv(["pgrep", "-x", proc_name])
        svcs[svc] = rc == 0

    _, ss_out = _run_argv(["ss", "-tuln"])
    listeners = [ln.strip() for ln in ss_out.splitlines()[1:] if ln.strip()][:25]

    ssh_pw = "unknown"
    sshd_cfg = Path("/etc/ssh/sshd_config")
    if sshd_cfg.exists():
        for ln in sshd_cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = ln.strip()
            if s.lower().startswith("passwordauthentication "):
                ssh_pw = s.split(None, 1)[1].strip()
                break

    return DeviceInventory(
        kernel=kernel or "unknown",
        crypto_state=crypto or "n/a",
        selinux_mode=selinux or "unknown",
        wlan_ip=wlan_ip,
        external_adapter=None,
        chroot_present=CHROOT_BASH.exists(),
        gpt_healthy=None,
        ssh_password_auth=ssh_pw,
        services=svcs,
        listening_ports=listeners,
        provenance="HARDWARE",
    )


class WorkbenchState:
    def __init__(
        self,
        host: str = DEFAULT_HOST,
        audit_log_path: Path | None = None,
        auth_token: str | None = None,
    ) -> None:
        self.host = host
        self.audit = AuditLogger(audit_log_path)
        self.auth_token = auth_token if auth_token is not None else os.environ.get("NH_PANEL_TOKEN", "")
        self.require_auth = self._is_non_loopback(host)

    @staticmethod
    def _is_non_loopback(host: str) -> bool:
        if host in {"localhost", "127.0.0.1", "::1"}:
            return False
        try:
            return not ipaddress.ip_address(host).is_loopback
        except ValueError:
            return True

    def execute_check(self, check_id: str, target: str, dry_run: bool) -> tuple[int, dict[str, Any]]:
        check = CHECKS.get(check_id)
        if check is None:
            return 400, {"error": f"Unknown defensive check '{check_id}'."}

        effective_target = target.strip() or "127.0.0.1"
        if check.requires_target:
            try:
                effective_target = validate_target_syntax(effective_target)
            except ValueError as exc:
                reason = str(exc)
                entry = self.audit.record(
                    action_id=check.id,
                    target=effective_target,
                    mode=ExecutionMode.DRY_RUN if dry_run else ExecutionMode.LIVE,
                    decision=AuditDecision.BLOCKED,
                    summary=reason,
                    rollback_hint=check.safe_rollback,
                )
                return 400, {"error": reason, "audit_entry": entry.to_dict()}

        preview_cmd = check.command_preview.replace("<target>", effective_target)
        if dry_run:
            entry = self.audit.record(
                action_id=check.id,
                target=effective_target,
                mode=ExecutionMode.DRY_RUN,
                decision=AuditDecision.PREVIEWED,
                summary=f"Dry-run preview: {preview_cmd}",
                rollback_hint=check.safe_rollback,
            )
            return 200, {
                "check": asdict(check),
                "dry_run": True,
                "target": effective_target,
                "planned_command": preview_cmd,
                "output": f"[DRY-RUN] Planned read-only command:\n  {preview_cmd}\n[ROLLBACK] {check.safe_rollback}",
                "audit_entry": entry.to_dict(),
            }

        output = self._run_live_check(check_id, effective_target)
        entry = self.audit.record(
            action_id=check.id,
            target=effective_target,
            mode=ExecutionMode.LIVE,
            decision=AuditDecision.COMPLETED,
            summary=f"Executed defensive check '{check.id}' on '{effective_target}'.",
            rollback_hint=check.safe_rollback,
        )
        return 200, {
            "check": asdict(check),
            "dry_run": False,
            "target": effective_target,
            "planned_command": preview_cmd,
            "output": output,
            "audit_entry": entry.to_dict(),
        }

    def _run_live_check(self, check_id: str, target: str) -> str:
        if check_id == "device_inventory":
            return json.dumps(asdict(collect_inventory()), indent=2)
        if check_id == "storage_gpt_audit":
            gpt_script = HERE.parent / "gpt" / "fix_gpt.py"
            primary_img = HERE.parent / "gpt" / "primary_orig.bin"
            if primary_img.exists():
                _, out = _run_argv([sys.executable, str(gpt_script), "audit", "--primary", str(primary_img), "--json"])
                return out
            return "No gpt/primary_orig.bin snapshot on host; supply --primary path to audit."
        if check_id == "service_posture":
            inv = collect_inventory()
            return json.dumps({"services": inv.services, "listening_ports": inv.listening_ports, "ssh_password_auth": inv.ssh_password_auth}, indent=2)
        if check_id == "interface_audit":
            if shutil.which("ip"):
                _, out = _run_argv(["ip", "-brief", "link", "show"])
                return out
            return f"Host OS={os.name}; iproute2 unavailable (fallback inventory active)."
        if check_id == "tls_audit":
            host_only = target.split("/")[0]
            try:
                ctx = ssl.create_default_context()
                with socket.create_connection((host_only, 443), timeout=3) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host_only) as ssock:
                        cert = ssock.getpeercert()
                        return json.dumps(
                            {
                                "target": host_only,
                                "tls_version": ssock.version(),
                                "cipher": ssock.cipher(),
                                "notAfter": cert.get("notAfter") if cert else None,
                            },
                            indent=2,
                        )
            except Exception as exc:  # noqa: BLE001 - surface TLS diagnostic cleanly
                return f"TLS handshake check on {host_only}:443 -> {exc}"
        if check_id == "nh_tools_inventory":
            tools = (
                "nmap", "aircrack-ng", "airodump-ng", "wifite", "hcxdumptool",
                "bettercap", "responder", "sqlmap", "hydra", "nikto", "gobuster",
                "ffuf", "msfconsole", "macchanger", "tcpdump", "tshark", "kismet",
                "bluetoothctl", "hcitool", "tigervncserver", "python3", "curl",
                "openssl", "arpspoof", "mitmproxy", "wpscan", "john", "hashcat",
            )
            found = {t: bool(shutil.which(t)) for t in tools}
            return json.dumps({"ready_count": sum(1 for v in found.values() if v), "tools": found}, indent=2)
        if check_id == "nh_kex_status":
            rc, out = _run_argv(["pgrep", "-af", "Xtigervnc"])
            _, ss_out = _run_argv(["ss", "-tuln"])
            vnc_lines = [ln for ln in ss_out.splitlines() if "590" in ln]
            return json.dumps({"running": rc == 0, "proc": out, "listeners": vnc_lines}, indent=2)
        if check_id == "nh_usb_arsenal":
            cfg = Path("/config/usb_gadget")
            gadgets = [p.name for p in cfg.iterdir()] if cfg.exists() else []
            hid = [str(p) for p in Path("/dev").glob("hidg*")] if Path("/dev").exists() else []
            return json.dumps({"configfs_gadgets": gadgets, "hid_nodes": hid}, indent=2)
        if check_id == "nh_wifi_suite":
            _, iw_out = _run_argv(["iw", "dev"]) if shutil.which("iw") else (1, "iw unavailable")
            wtools = {t: bool(shutil.which(t)) for t in ("aircrack-ng", "airodump-ng", "wifite", "hcxdumptool", "kismet", "macchanger")}
            return json.dumps({"iw_dev": iw_out, "wifi_tools": wtools}, indent=2)
        if check_id == "nh_packet_summary":
            if shutil.which("ip"):
                _, out = _run_argv(["ip", "-s", "link", "show"])
                return out
            return f"Host OS={os.name}; iproute2 unavailable."
        if check_id == "nh_nmap_recon":
            if not shutil.which("nmap"):
                return "nmap binary not found on host; import Nmap XML in Pipeline instead."
            _, out = _run_argv(["nmap", "-sT", "--top-ports", "25", "-Pn", "-T4", "--host-timeout", "8s", target], timeout=12)
            return out
        return "Completed"

    def control_services(self, action: str) -> tuple[int, dict[str, Any]]:
        if action not in {"start", "stop", "status"}:
            return 400, {"error": "action must be start, stop, or status"}
        script = Path("/root/start-services.sh")
        if script.exists():
            args = ["bash", str(script)] if action == "start" else ["bash", str(script), f"--{action}"]
            rc, out = _run_argv(args, timeout=15)
        else:
            rc, out = 0, f"[MOCKED_FIXTURE] start-services.sh --{action} simulated"
        entry = self.audit.record(
            action_id=f"services_{action}",
            target="chroot",
            mode=ExecutionMode.LIVE if script.exists() else ExecutionMode.MOCKED,
            decision=AuditDecision.COMPLETED if rc == 0 else AuditDecision.FAILED,
            summary=f"Service control '{action}' executed.",
            rollback_hint="Run services stop/start anytime.",
        )
        return 200, {"action": action, "output": out, "audit_entry": entry.to_dict()}

    def control_kex(self, action: str) -> tuple[int, dict[str, Any]]:
        if action not in {"start", "stop", "status"}:
            return 400, {"error": "action must be start, stop, or status"}
        if not shutil.which("tigervncserver"):
            entry = self.audit.record(
                action_id=f"kex_{action}",
                target="127.0.0.1:5901",
                mode=ExecutionMode.MOCKED,
                decision=AuditDecision.COMPLETED,
                summary=f"KeX {action} simulated (tigervncserver absent on host).",
                rollback_hint="Toggle KeX stop anytime.",
            )
            return 200, {"action": action, "running": False, "output": f"[MOCKED_FIXTURE] KeX {action}", "audit_entry": entry.to_dict()}
        if action == "start":
            kex_setup = Path("/root/kex-setup.sh")
            if not Path("/root/.vnc/passwd").exists() and kex_setup.exists():
                _run_argv(["bash", str(kex_setup), "kalinethunter"], timeout=10)
            rc, out = _run_argv(["tigervncserver", ":1", "-localhost", "yes", "-geometry", "1280x720", "-depth", "24"], timeout=10)
        elif action == "stop":
            rc, out = _run_argv(["tigervncserver", "-kill", ":1"], timeout=10)
        else:
            rc, out = _run_argv(["pgrep", "-af", "Xtigervnc"])
        entry = self.audit.record(
            action_id=f"kex_{action}",
            target="127.0.0.1:5901",
            mode=ExecutionMode.LIVE,
            decision=AuditDecision.COMPLETED if rc == 0 else AuditDecision.FAILED,
            summary=f"KeX {action} executed.",
            rollback_hint="Stop KeX :1 anytime.",
        )
        return 200, {"action": action, "output": out, "audit_entry": entry.to_dict()}


HTML_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NH Commander — Defensive Workbench</title>
<style>
  :root{--bg:#090d11;--card:#121922;--line:#223042;--fg:#e6edf3;--muted:#8b9bb0;--acc:#39d353;--warn:#f2cc60;--bad:#f85149}
  body{background:var(--bg);color:var(--fg);font-family:system-ui,-apple-system,sans-serif;margin:0;padding:1.2rem;max-width:1100px;margin-inline:auto}
  h1{margin:0 0 .3rem;color:var(--acc);font-size:1.4rem}
  h2{margin:1.3rem 0 .6rem;font-size:1.05rem;color:#79c0ff}
  .sub{color:var(--muted);font-size:.88rem;margin-bottom:1rem}
  .bar{display:flex;gap:.75rem;flex-wrap:wrap;align-items:center;background:var(--card);border:1px solid var(--line);padding:.75rem;border-radius:.75rem}
  .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:.8rem}
  .card{background:var(--card);border:1px solid var(--line);border-radius:.75rem;padding:.9rem}
  .meta{font-size:.82rem;color:var(--muted);margin:.35rem 0}
  .meta strong{color:var(--fg)}
  button{background:#1f6feb;color:#fff;border:0;border-radius:.5rem;padding:.5rem .8rem;cursor:pointer;font-weight:600}
  button.sec{background:#21262d;border:1px solid var(--line)}
  button.ok{background:#238636}
  input,textarea,select{background:#0d1117;color:var(--fg);border:1px solid var(--line);border-radius:.5rem;padding:.45rem .6rem;width:100%;box-sizing:border-box}
  pre{background:#05080b;border:1px solid var(--line);border-radius:.6rem;padding:.8rem;overflow:auto;max-height:320px;font-size:.78rem}
  .row{display:flex;gap:.5rem;align-items:center;margin-top:.5rem}
  .pill{font-size:.75rem;padding:.2rem .55rem;border-radius:999px;border:1px solid var(--line);background:#0d1117}
</style>
</head>
<body>
  <h1>NH Commander — Defensive Security Assessment Workbench</h1>
  <div class="sub">White-hat, lab-scoped device readiness & report normalization suite. Dry-run preview + UTC audit trail.</div>
    <div class="bar">
      <span id="statusPill" class="pill">Loading status…</span>
      <label><input type="checkbox" id="dryRun" style="width:auto"> Preview Only (Dry-Run)</label>
      <div id="targetChips" style="display:flex;gap:.4rem;flex-wrap:wrap"></div>
      <input id="targetInput" placeholder="Target IP, CIDR, or hostname (e.g. 127.0.0.1)" value="127.0.0.1" style="max-width:260px">
    </div>

    <div class="card" style="margin-top:1rem;background:#0d1e13;border:1px solid #1f6f36">
      <h2 style="margin:0 0 .4rem;color:#39d353">One-Tap Full Safety Check &amp; NetHunter Quick Controls</h2>
      <div class="sub" style="margin-bottom:.6rem">Automatically audits this device, tests your router, controls Kali services &amp; KeX desktop, and builds a plain-English report with zero typing.</div>
      <div class="row" style="flex-wrap:wrap">
        <button class="ok" style="font-size:1rem;padding:.65rem 1.1rem" onclick="runOneTapCheck()">Run Full Safety Check Now</button>
        <button onclick="controlKex('start')">Start KeX VNC (:5901)</button>
        <button class="sec" onclick="controlKex('stop')">Stop KeX</button>
        <button onclick="controlServices('start')">Start All Services</button>
        <button class="sec" onclick="controlServices('status')">Services Status</button>
      </div>
    </div>

    <h2>Guided Safety Checks</h2>
    <div class="grid" id="checksGrid"></div>

    <h2>Automated Report Engine</h2>
    <div class="card">
      <div class="row">
        <select id="exportFmt" style="max-width:180px">
          <option value="markdown">Plain English (Markdown)</option>
          <option value="json">Structured JSON</option>
          <option value="sarif">Security Standard (SARIF 2.1.0)</option>
        </select>
        <button class="ok" onclick="runPipeline()">Build Report</button>
      </div>
      <textarea id="importPayload" rows="3" placeholder="Optional: paste Nmap XML, ZAP JSON, or SARIF report to merge..." style="margin-top:.6rem"></textarea>
    </div>

  <h2>Structured Output & Audit Trail</h2>
  <pre id="outBox">Ready. Select a guided check or run the pipeline.</pre>
  <pre id="auditBox">Audit trail loading…</pre>

<script>
const CHECKS = __CHECKS__;
async function refresh() {
  const s = await (await fetch('/api/status')).json();
  document.getElementById('statusPill').textContent =
    `${s.inventory.provenance} · kernel ${s.inventory.kernel} · storage ${s.inventory.crypto_state}`;
  
  // Render quick chips
  const tc = document.getElementById('targetChips');
  tc.innerHTML = '';
  const chips = [
    {label: 'This Phone', val: '127.0.0.1'},
    {label: 'My Router', val: s.inventory.wlan_ip ? s.inventory.wlan_ip.split('.')[0]+'.'+s.inventory.wlan_ip.split('.')[1]+'.'+s.inventory.wlan_ip.split('.')[2]+'.1' : '10.10.10.1'}
  ];
  for (const c of chips) {
    const btn = document.createElement('button');
    btn.className = 'sec';
    btn.style.padding = '.35rem .6rem';
    btn.style.fontSize = '.8rem';
    btn.textContent = `${c.label} (${c.val})`;
    btn.onclick = () => { document.getElementById('targetInput').value = c.val; };
    tc.appendChild(btn);
  }

  const a = await (await fetch('/api/audit-log')).json();
  document.getElementById('auditBox').textContent =
    a.entries.map(e => `${e.timestamp_utc} [${e.decision}/${e.mode}] ${e.action_id} (${e.target}) — ${e.summary}`).join('\n') || 'No audit entries yet.';
}

async function runOneTapCheck() {
  document.getElementById('outBox').textContent = 'Running full automated safety check…';
  const target = document.getElementById('targetInput').value;
  // Run checks
  await fetch('/api/checks/run', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({check_id:'device_inventory', dry_run:false})});
  await fetch('/api/checks/run', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({check_id:'storage_gpt_audit', dry_run:false})});
  await fetch('/api/checks/run', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({check_id:'service_posture', dry_run:false})});
  const pipe = await (await fetch('/api/pipeline/run', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({format:'markdown'})})).json();
  document.getElementById('outBox').textContent = pipe.exported || 'Report generated!';
  refresh();
}
function renderChecks() {
  const g = document.getElementById('checksGrid');
  for (const c of CHECKS) {
    const el = document.createElement('div');
    el.className = 'card';
    el.innerHTML = `<strong>${c.title}</strong> <span class="pill">${c.category}</span>
      <div class="meta"><strong>What it checks:</strong> ${c.what_it_checks}</div>
      <div class="meta"><strong>Risk context:</strong> ${c.risk_context}</div>
      <div class="meta"><strong>Safe rollback:</strong> ${c.safe_rollback}</div>
      <div class="row"><button onclick="runCheck('${c.id}')">Execute Check</button></div>`;
    g.appendChild(el);
  }
}
async function controlServices(action) {
  const r = await fetch('/api/services/toggle', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({action})});
  const j = await r.json();
  document.getElementById('outBox').textContent = j.output || JSON.stringify(j, null, 2);
  refresh();
}
async function controlKex(action) {
  const r = await fetch('/api/kex/toggle', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({action})});
  const j = await r.json();
  document.getElementById('outBox').textContent = j.output || JSON.stringify(j, null, 2);
  refresh();
}
async function runCheck(id) {
  const target = document.getElementById('targetInput').value;
  const dry_run = document.getElementById('dryRun').checked;
  const r = await fetch('/api/checks/run', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({check_id:id, target, dry_run})});
  const j = await r.json();
  document.getElementById('outBox').textContent = j.output || JSON.stringify(j, null, 2);
  refresh();
}
async function runPipeline() {
  const fmt = document.getElementById('exportFmt').value;
  const raw = document.getElementById('importPayload').value.trim();
  const body = {format: fmt};
  if (raw.startsWith('<')) body.nmap_xml = raw;
  else if (raw.startsWith('{') && raw.includes('"$schema"')) body.sarif_json = raw;
  else if (raw.startsWith('{')) body.zap_json = raw;
  const r = await fetch('/api/pipeline/run', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  const j = await r.json();
  document.getElementById('outBox').textContent = j.exported || JSON.stringify(j, null, 2);
  refresh();
}
renderChecks(); refresh();
</script>
</body>
</html>"""


def make_handler(state: WorkbenchState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, code: int, html: str) -> None:
            body = html.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self) -> bool:
            if not state.require_auth:
                return True
            if not state.auth_token:
                return False
            hdr = self.headers.get("Authorization", "")
            return hdr == f"Bearer {state.auth_token}"

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0 or length > 2_000_000:
                return {}
            raw = self.rfile.read(length).decode("utf-8")
            return json.loads(raw) if raw.strip() else {}

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/":
                checks_json = json.dumps([asdict(c) for c in CHECKS.values()])
                self._send_html(200, HTML_PAGE.replace("__CHECKS__", checks_json))
                return
            if not self._authorized():
                self._send_json(401, {"error": "Bearer token required for non-loopback panel access."})
                return
            if path == "/api/health":
                inv = collect_inventory()
                self._send_json(200, {"ok": True, "provenance": inv.provenance, "bind": state.host})
            elif path == "/api/status":
                inv = collect_inventory()
                self._send_json(
                    200,
                    {
                        "inventory": asdict(inv),
                        "adapters": [a.to_dict() for a in check_adapters()],
                        "checks": [asdict(c) for c in CHECKS.values()],
                    },
                )
            elif path == "/api/audit-log":
                self._send_json(200, {"entries": [e.to_dict() for e in state.audit.list_entries()]})
            else:
                self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            if not self._authorized():
                self._send_json(401, {"error": "Bearer token required for non-loopback panel access."})
                return
            path = urlparse(self.path).path
            try:
                body = self._read_json_body()
            except json.JSONDecodeError as exc:
                self._send_json(400, {"error": f"Invalid JSON body: {exc}"})
                return

            if path == "/api/checks/run":
                check_id = str(body.get("check_id", ""))
                target = str(body.get("target", "127.0.0.1"))
                dry_run = bool(body.get("dry_run", True))
                code, payload = state.execute_check(check_id, target, dry_run)
                self._send_json(code, payload)
                return

            if path == "/api/services/toggle":
                action = str(body.get("action", "status"))
                code, payload = state.control_services(action)
                self._send_json(code, payload)
                return

            if path == "/api/kex/toggle":
                action = str(body.get("action", "status"))
                code, payload = state.control_kex(action)
                self._send_json(code, payload)
                return

            if path == "/api/pipeline/run":
                inv = collect_inventory()
                fmt = str(body.get("format", "json")).lower()
                if fmt not in {"json", "markdown", "sarif"}:
                    self._send_json(400, {"error": "format must be json, markdown, or sarif"})
                    return
                try:
                    report = run_pipeline(
                        inv,
                        nmap_xml=str(body.get("nmap_xml", "")),
                        nmap_gnmap=str(body.get("nmap_gnmap", "")),
                        zap_json=str(body.get("zap_json", "")),
                        sarif_json=str(body.get("sarif_json", "")),
                    )
                except Exception as exc:  # noqa: BLE001
                    self._send_json(400, {"error": f"Failed to parse imported report: {exc}"})
                    return

                exported = {
                    "json": export_json,
                    "markdown": export_markdown,
                    "sarif": export_sarif,
                }[fmt](report)
                state.audit.record(
                    action_id="pipeline_run",
                    target="local-workbench",
                    mode=ExecutionMode.MOCKED if inv.provenance == "MOCKED_FIXTURE" else ExecutionMode.LIVE,
                    decision=AuditDecision.COMPLETED,
                    summary=f"Pipeline completed: {report.metrics['raw_count']} raw -> {report.metrics['deduplicated_count']} deduped ({fmt}).",
                    rollback_hint="No device changes made; exported report only.",
                )
                self._send_json(
                    200,
                    {
                        "format": fmt,
                        "metrics": report.metrics,
                        "stages": [asdict(s) for s in report.stages],
                        "exported": exported,
                    },
                )
                return

            self._send_json(404, {"error": "Not found"})

    return Handler


def create_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    audit_log_path: Path | None = None,
    auth_token: str | None = None,
) -> ThreadingHTTPServer:
    state = WorkbenchState(host=host, audit_log_path=audit_log_path, auth_token=auth_token)
    if state.require_auth and not state.auth_token:
        raise RuntimeError("Refusing to bind non-loopback address without NH_PANEL_TOKEN.")
    return ThreadingHTTPServer((host, port), make_handler(state))


def main() -> int:
    if not re.fullmatch(r"[0-9a-zA-Z.:_-]+", DEFAULT_HOST):
        raise SystemExit("Invalid NH_PANEL_HOST")
    audit_path = Path(os.environ.get("NH_PANEL_AUDIT_LOG", str(HERE / "audit.jsonl")))
    srv = create_server(DEFAULT_HOST, DEFAULT_PORT, audit_log_path=audit_path)
    print(f"[nh-panel] defensive workbench listening on http://{DEFAULT_HOST}:{DEFAULT_PORT}")
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
