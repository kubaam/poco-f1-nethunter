"""Unit tests for the 5-stage defensive normalization & deduplication pipeline."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "nh-panel"))

from models import DeviceInventory, Severity  # noqa: E402
from pipeline import (  # noqa: E402
    export_json,
    export_markdown,
    export_sarif,
    parse_nmap_gnmap,
    parse_nmap_xml,
    parse_sarif_json,
    parse_zap_json,
    run_pipeline,
)

FIXTURES = ROOT / "tests" / "fixtures"


def _sample_inventory() -> DeviceInventory:
    return DeviceInventory(
        kernel="4.9.337-perf-nethunter",
        crypto_state="unsupported",
        selinux_mode="Permissive",
        wlan_ip="192.168.1.42/24",
        external_adapter=None,
        chroot_present=True,
        gpt_healthy=True,
        ssh_password_auth="yes",
        services={"ssh": True, "postgresql": True},
        listening_ports=["0.0.0.0:8777"],
        provenance="MOCKED_FIXTURE",
    )


def test_cross_tool_deduplication_and_exports() -> None:
    nmap_xml = (FIXTURES / "nmap_sample.xml").read_text(encoding="utf-8")
    nmap_gnmap = (FIXTURES / "nmap_sample.gnmap").read_text(encoding="utf-8")
    zap_json = (FIXTURES / "zap_sample.json").read_text(encoding="utf-8")
    sarif_json = (FIXTURES / "sarif_sample.json").read_text(encoding="utf-8")

    assert len(parse_nmap_xml(nmap_xml)) == 3
    assert len(parse_nmap_gnmap(nmap_gnmap)) == 2
    assert len(parse_zap_json(zap_json)) == 1
    assert len(parse_sarif_json(sarif_json)) == 1

    report = run_pipeline(
        _sample_inventory(),
        nmap_xml=nmap_xml,
        nmap_gnmap=nmap_gnmap,
        zap_json=zap_json,
        sarif_json=sarif_json,
    )

    assert len(report.stages) == 5
    # Ports 22 and 80 overlap between nmap-xml and nmap-gnmap -> 2 duplicates merged
    assert report.metrics["duplicates_merged"] == 2
    assert report.metrics["raw_count"] == report.metrics["deduplicated_count"] + 2

    # Prioritization: HIGH/CRITICAL must precede LOW/INFO
    ranks = [f.severity.rank for f in report.findings]
    assert ranks[0] >= Severity.HIGH.rank

    parsed_json = json.loads(export_json(report))
    assert parsed_json["metrics"]["duplicates_merged"] == 2

    md = export_markdown(report)
    assert "## Prioritized Remediation Queue" in md

    sarif = json.loads(export_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "NH Commander"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)
