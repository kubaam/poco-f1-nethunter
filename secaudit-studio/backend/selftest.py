from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path

from .db import StudioDatabase
from .modules.reporting import generate_report
from .rf_engine import RfEngine
from .schemas import RemediationItem, ScopeNoteIn
from .validation import ValidationError, validate_ip_or_cidr, validate_mac


async def run_selftest() -> dict[str, object]:
    with tempfile.TemporaryDirectory() as tmp:
        db_file = Path(tmp) / "selftest.db"
        db = StudioDatabase(db_file)
        assert db.schema_version() == 1, "Expected migration v1"

        note = db.create_scope_note(
            ScopeNoteIn(
                operator_name="selftest",
                engagement_label="deterministic-check",
                authorized_targets="127.0.0.1/32",
            )
        )
        assert db.resolve_scope_tag(note.note_id) == "VERIFIED_SCOPE_NOTE"
        assert db.resolve_scope_tag(None) == "WARN_UNVERIFIED_SCOPE"

        # Validator checks
        assert validate_ip_or_cidr("192.168.1.0/24") == "192.168.1.0/24"
        assert validate_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
        blocked_injection = False
        try:
            validate_ip_or_cidr("127.0.0.1; rm -rf /")
        except ValidationError:
            blocked_injection = True
        assert blocked_injection, "Shell metacharacter guard failed"

        # XSS escaping check in reporting
        assets, counts = db.upsert_transport_observation(
            transport="wifi",
            observations=[
                {
                    "identifier": "<script>alert(1)</script> (00:11:22:33:44:55)",
                    "security_posture": "warn",
                    "metadata": {"ssid": "<script>alert(1)</script>", "channel": 6},
                }
            ],
            authorization_note_id=None,
        )
        assert counts["new"] == 1
        rem = RemediationItem(
            remediation_id="selftest-xss",
            title="<img src=x onerror=alert(1)>",
            transport="wifi",
            severity="low",
            cvss_score=3.1,
            cvss_vector_summary="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            badge="WARN",
            plain_english="Sanitization check",
            technical_detail="detail",
            fix_steps=["step 1"],
            evidence_sha256="abc123",
            asset_identifier="<script>alert(1)</script>",
        )
        _, html_doc = generate_report(
            assets=assets,
            remediations=[rem],
            scope_tag="WARN_UNVERIFIED_SCOPE",
            authorization_note_id=None,
        )
        assert "<script>" not in html_doc and "&lt;script&gt;" in html_doc
        assert "<img src=x" not in html_doc
        db.close()

    rf = RfEngine()
    cap_res, _ = await rf.discover_capabilities()
    return {
        "selftest": "PASS",
        "platform": cap_res.platform,
        "adapters_detected": len(cap_res.adapters),
        "tools_available": sum(1 for t in cap_res.tools if t.available),
    }


def main() -> None:
    res = asyncio.run(run_selftest())
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
