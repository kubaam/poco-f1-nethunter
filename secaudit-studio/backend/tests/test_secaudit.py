from __future__ import annotations

import asyncio
import http.server
import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

from backend.db import StudioDatabase
from backend.main import create_app
from backend.modules.lan_audit import parse_arp_output, parse_nmap_xml_hosts
from backend.modules.reporting import generate_report
from backend.modules.web_audit import run_web_audit
from backend.modules.wifi_audit import parse_iw_scan, parse_netsh_networks
from backend.orchestrator import InterfaceMutexManager
from backend.rf_engine import parse_iw_dev, parse_iw_list
from backend.schemas import RemediationItem, ScopeNoteIn
from backend.validation import (
    ValidationError,
    validate_channel,
    validate_http_url,
    validate_ip_or_cidr,
    validate_mac,
)


def test_db_wal_migrations_and_drift_lifecycle(tmp_path: Path) -> None:
    db = StudioDatabase(tmp_path / "studio.db")
    assert db.schema_version() == 1

    # 1. First observation -> new
    assets1, c1 = db.upsert_transport_observation(
        transport="wifi",
        observations=[
            {"identifier": "LabAP (AA:BB:CC:DD:EE:01)", "security_posture": "warn", "metadata": {"channel": 6, "pmf": "none", "rssi_dbm": -52}},
            {"identifier": "LabAP2 (AA:BB:CC:DD:EE:02)", "security_posture": "pass", "metadata": {"channel": 36, "pmf": "required", "rssi_dbm": -60}},
        ],
        authorization_note_id=None,
    )
    assert c1 == {"new": 2, "unchanged": 0, "drifted": 0, "missing": 0}
    assert len(assets1) == 2

    # 2. Second observation: AP1 minor RSSI change (-55 within same 15dBm bucket) -> unchanged; AP2 missing
    _, c2 = db.upsert_transport_observation(
        transport="wifi",
        observations=[
            {"identifier": "LabAP (AA:BB:CC:DD:EE:01)", "security_posture": "warn", "metadata": {"channel": 6, "pmf": "none", "rssi_dbm": -55}},
        ],
        authorization_note_id=None,
    )
    assert c2 == {"new": 0, "unchanged": 1, "drifted": 0, "missing": 1}

    # 3. Third observation: AP1 posture improves to pass -> drifted
    _, c3 = db.upsert_transport_observation(
        transport="wifi",
        observations=[
            {"identifier": "LabAP (AA:BB:CC:DD:EE:01)", "security_posture": "pass", "metadata": {"channel": 6, "pmf": "required", "rssi_dbm": -55}},
        ],
        authorization_note_id=None,
        mark_missing=False,
    )
    assert c3["drifted"] == 1
    db.close()


def test_hostile_input_validation_and_html_xss_escaping() -> None:
    assert validate_ip_or_cidr("10.10.10.0/24") == "10.10.10.0/24"
    assert validate_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
    assert validate_channel(36) == 36
    assert validate_http_url("http://127.0.0.1:8788/api/health").startswith("http://")

    for bad in ("127.0.0.1; cat /etc/passwd", "10.0.0.1 && id", "10.0.0.0/8", "$(whoami)"):
        try:
            validate_ip_or_cidr(bad)
            raise AssertionError(f"Should have rejected {bad}")
        except ValidationError:
            pass

    rem = RemediationItem(
        remediation_id="xss-1",
        title='<script>alert("xss")</script>',
        transport="wifi",
        severity="high",
        cvss_score=7.5,
        cvss_vector_summary="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        badge="FAIL",
        plain_english="<img src=x onerror=alert(1)>",
        technical_detail="detail",
        fix_steps=["<svg onload=alert(1)>"],
        evidence_sha256="deadbeef",
        asset_identifier="<b>evil</b>",
    )
    _, html_doc = generate_report(
        assets=[],
        remediations=[rem],
        scope_tag="WARN_UNVERIFIED_SCOPE",
        authorization_note_id=None,
    )
    assert "<script>" not in html_doc
    assert "<img src=x" not in html_doc
    assert "<svg " not in html_doc
    assert "WARN_UNVERIFIED_SCOPE" in html_doc
    assert "&lt;script&gt;" in html_doc


def test_deterministic_rf_and_network_parsers() -> None:
    iw_list_sample = """Wiphy phy0
    Available Antennas: TX 0x3 RX 0x3
    Supported interface modes:
         * managed
         * monitor
    Supported TX frame types:
         * monitor:
         * 0x00a0: 0x00 0x10
    Band 1:
        Frequencies:
            * 2412 MHz [1] (20.0 dBm)
        HT capabilities
    Band 2:
        Frequencies:
            * 5180 MHz [36] (23.0 dBm) (radar detection)
        VHT capabilities
"""
    phys = parse_iw_list(iw_list_sample)
    assert "phy0" in phys
    assert phys["phy0"]["bands"] == ["2.4", "5"]
    assert phys["phy0"]["tx_chains"] == 2
    assert phys["phy0"]["rx_chains"] == 2
    assert phys["phy0"]["monitor"] is True
    assert phys["phy0"]["dfs"] is True

    devs = parse_iw_dev("phy#0\n\tInterface wlan0\n\ttype managed\n\ttxpower 20.00 dBm\n")
    assert devs[0]["interface"] == "wlan0"

    iw_scan_sample = """BSS aa:bb:cc:11:22:33(on wlan0)
    freq: 2437
    signal: -51.00 dBm
    SSID: TestCorp-Guest
    RSN: * Version: 1
        * Group cipher: CCMP
        * Pairwise ciphers: CCMP
        * Authentication suites: PSK SAE
        * Capabilities: MFP-capable
    WPS: * Version: 1.0
"""
    aps = parse_iw_scan(iw_scan_sample)
    assert len(aps) == 1
    assert aps[0]["ssid"] == "TestCorp-Guest"
    assert aps[0]["channel"] == 6
    assert aps[0]["security_posture"] == "warn"
    assert aps[0]["wps"] is True

    netsh_sample = """SSID 1 : Ambrus-router2
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : c0:56:27:11:22:33
         Signal             : 92%
         Channel            : 11
"""
    win_aps = parse_netsh_networks(netsh_sample)
    assert len(win_aps) == 1
    assert win_aps[0]["ssid"] == "Ambrus-router2"
    assert win_aps[0]["channel"] == 11

    arp = parse_arp_output("10.10.10.1           c0-56-27-11-22-33     dynamic\n10.10.10.5 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n")
    assert len(arp) == 2

    nmap_xml = """<nmaprun><host><address addr="10.10.10.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port></ports></host></nmaprun>"""
    hosts = parse_nmap_xml_hosts(nmap_xml)
    assert hosts["10.10.10.1"][0]["port"] == 23


def test_per_interface_mutex_serializes_concurrent_runs() -> None:
    async def check_mutex() -> None:
        mgr = InterfaceMutexManager()
        events: list[str] = []

        async def worker(name: str) -> None:
            async with mgr.lock_for("phy:wlan0"):
                events.append(f"start-{name}")
                await asyncio.sleep(0.05)
                events.append(f"end-{name}")

        await asyncio.gather(worker("a"), worker("b"))
        assert events in (["start-a", "end-a", "start-b", "end-b"], ["start-b", "end-b", "start-a", "end-a"])

    asyncio.run(check_mutex())


def test_web_audit_against_real_local_http_server() -> None:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/.env":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"SECRET=dummy")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        res = asyncio.run(run_web_audit(target=f"http://127.0.0.1:{port}/"))
        obs = res["observations"][0]
        assert obs["security_posture"] == "fail"
        assert "/.env" in obs["metadata"]["exposed_debug_paths"]
    finally:
        server.shutdown()
        server.server_close()


def test_api_never_returns_403_and_tags_unverified_scope(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "api.db")
    with TestClient(app) as client:
        h = client.get("/api/health")
        assert h.status_code == 200
        assert h.json()["no_403_gating"] is True

        # Run without scope note -> allowed immediately with WARN_UNVERIFIED_SCOPE (never 403)
        job_res = client.post(
            "/api/jobs/run",
            json={"module": "rf_selftest", "target": "auto", "interface": "auto"},
        )
        assert job_res.status_code == 200
        data = job_res.json()
        assert data["scope_tag"] == "WARN_UNVERIFIED_SCOPE"

        # Save a scope note and verify VERIFIED_SCOPE_NOTE tag
        note_res = client.post(
            "/api/scope-notes",
            json=ScopeNoteIn(
                operator_name="tester",
                engagement_label="lab-bench",
                authorized_targets="127.0.0.1/32",
            ).model_dump(),
        )
        assert note_res.status_code == 200
        note_id = note_res.json()["note_id"]

        rep_res = client.post(f"/api/reports/generate?authorization_note_id={note_id}")
        assert rep_res.status_code == 200
        assert rep_res.json()["scope_tag"] == "VERIFIED_SCOPE_NOTE"
        rep_id = rep_res.json()["report_id"]

        html_res = client.get(f"/api/reports/{rep_id}/html")
        assert html_res.status_code == 200
        assert "VERIFIED SCOPE NOTE" in html_res.text

    app.state.db.close()


def test_interface_circuit_breaker_trip_and_cooldown() -> None:
    from backend.exec_runner import InterfaceCircuitBreaker

    breaker = InterfaceCircuitBreaker(failure_threshold=2, cooldown_sec=0.2)
    assert not breaker.is_open("wlan0")
    assert not breaker.record_fault("wlan0")
    assert not breaker.is_open("wlan0")

    # Second fault trips circuit breaker
    tripped = breaker.record_fault("wlan0")
    assert tripped
    assert breaker.is_open("wlan0")

    time.sleep(0.25)
    # Cooldown expires
    assert not breaker.is_open("wlan0")

    breaker.record_fault("wlan0")
    breaker.record_success("wlan0")
    assert breaker.fault_count("wlan0") == 0


def test_ble_audit_parser() -> None:
    from backend.modules.ble_audit import parse_bluetoothctl_devices

    output = """
    Device AA:BB:CC:DD:EE:01 SmartThermometer
    Device 11:22:33:44:55:66 
    Device 00:11:22:33:44:55 TestBeacon
    """
    devs = parse_bluetoothctl_devices(output)
    assert len(devs) == 3
    assert devs[0]["mac"] == "AA:BB:CC:DD:EE:01"
    assert devs[0]["name"] == "SmartThermometer"
    assert devs[1]["name"] == "<unnamed>"


def test_lan_audit_risky_ports_classification() -> None:
    from backend.modules.lan_audit import RISKY_PORTS

    assert 21 in RISKY_PORTS and RISKY_PORTS[21][0] == "FTP"
    assert 23 in RISKY_PORTS and RISKY_PORTS[23][0] == "Telnet"
    assert 445 in RISKY_PORTS and RISKY_PORTS[445][0] == "SMB"
    assert 3389 in RISKY_PORTS and RISKY_PORTS[3389][0] == "RDP"
    assert 5900 in RISKY_PORTS and RISKY_PORTS[5900][0] == "VNC"


def test_api_websocket_event_stream(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "ws.db")
    with TestClient(app) as client:
        with client.websocket_connect("/ws") as ws:
            # Emit a job event and verify it is received over websocket
            asyncio.run(app.state.hub.emit("preflight.status", {"status": "ok"}))
            data = ws.receive_json()
            assert data["event"] == "preflight.status"
            assert data["payload"]["status"] == "ok"
    app.state.db.close()

