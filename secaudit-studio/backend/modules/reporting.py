from __future__ import annotations

import uuid
from collections import Counter

from ..db import compute_evidence_sha256, utc_now_iso
from ..schemas import NormalizedAsset, RemediationItem, ReportSummary, ScopeTagType
from ..validation import escape_html


def generate_report(
    *,
    assets: list[NormalizedAsset],
    remediations: list[RemediationItem],
    scope_tag: ScopeTagType,
    authorization_note_id: str | None,
) -> tuple[ReportSummary, str]:
    """Generate deterministic JSON Summary + XSS-escaped, print-ready HTML/PDF report."""
    report_id = f"rep-{uuid.uuid4().hex[:10]}"
    created = utc_now_iso()

    diff_counts = dict(Counter(a.diff_status for a in assets))
    posture_counts = dict(Counter(a.security_posture for a in assets))

    # Deduplicate remediations deterministically by remediation_id
    dedup_map: dict[str, RemediationItem] = {}
    for item in remediations:
        dedup_map[item.remediation_id] = item
    sorted_rems = sorted(dedup_map.values(), key=lambda r: (-r.cvss_score, r.title))

    evidence_sha = compute_evidence_sha256(
        {
            "assets": [a.model_dump() for a in assets],
            "remediations": [r.model_dump() for r in sorted_rems],
            "scope_tag": scope_tag,
        }
    )

    summary = ReportSummary(
        report_id=report_id,
        created_utc=created,
        scope_tag=scope_tag,
        authorization_note_id=authorization_note_id,
        total_assets=len(assets),
        diff_counts=diff_counts,
        posture_counts=posture_counts,
        remediation_count=len(sorted_rems),
        evidence_sha256=evidence_sha,
        remediations=sorted_rems,
        assets=assets,
    )

    scope_banner_class = "banner-ok" if scope_tag == "VERIFIED_SCOPE_NOTE" else "banner-warn"
    scope_banner_text = (
        f"VERIFIED SCOPE NOTE: {escape_html(authorization_note_id)}"
        if scope_tag == "VERIFIED_SCOPE_NOTE"
        else "WARN_UNVERIFIED_SCOPE: Executed without a recorded authorization scope note. Operator assumes sole legal responsibility."
    )

    rem_rows = []
    for r in sorted_rems:
        steps_html = "".join(f"<li>{escape_html(step)}</li>" for step in r.fix_steps)
        rem_rows.append(
            f"""
            <article class="card">
              <div class="card-head">
                <span class="badge badge-{escape_html(r.badge.lower())}">{escape_html(r.badge)} · CVSS {r.cvss_score:.1f}</span>
                <span class="transport">{escape_html(r.transport.upper())}</span>
              </div>
              <h3>{escape_html(r.title)}</h3>
              <p><strong>What it means:</strong> {escape_html(r.plain_english)}</p>
              <p class="mono"><strong>Technical detail:</strong> {escape_html(r.technical_detail)}</p>
              <p class="mono"><strong>Evidence SHA-256:</strong> {escape_html(r.evidence_sha256)}</p>
              <ul>{steps_html}</ul>
            </article>
            """
        )

    asset_rows = []
    for a in assets:
        asset_rows.append(
            f"""
            <tr>
              <td>{escape_html(a.transport.upper())}</td>
              <td class="mono">{escape_html(a.identifier)}</td>
              <td><span class="badge badge-{escape_html(a.security_posture)}">{escape_html(a.security_posture.upper())}</span></td>
              <td>{escape_html(a.diff_status)}</td>
              <td class="mono">{escape_html(a.last_seen_utc)}</td>
              <td class="mono">{escape_html(a.evidence_sha256[:16])}...</td>
            </tr>
            """
        )

    html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>SecAudit Studio Report — {escape_html(report_id)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 28px; color: #0f172a; background: #ffffff; }}
  h1, h2, h3 {{ margin: 0 0 8px 0; }}
  .meta {{ color: #475569; font-size: 13px; margin-bottom: 16px; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #334155; }}
  .banner-warn {{ background: #fef3c7; border: 1px solid #f59e0b; color: #92400e; padding: 12px 14px; border-radius: 8px; margin-bottom: 18px; font-weight: 600; }}
  .banner-ok {{ background: #dcfce7; border: 1px solid #22c55e; color: #166534; padding: 12px 14px; border-radius: 8px; margin-bottom: 18px; font-weight: 600; }}
  .stats {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 20px; }}
  .stat {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px; }}
  .card {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 14px; margin-bottom: 12px; page-break-inside: avoid; }}
  .card-head {{ display: flex; justify-content: space-between; margin-bottom: 6px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .badge-fail {{ background: #fee2e2; color: #991b1b; }}
  .badge-warn {{ background: #fef3c7; color: #92400e; }}
  .badge-pass {{ background: #dcfce7; color: #166534; }}
  .badge-unsupported {{ background: #e2e8f0; color: #334155; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }}
  th, td {{ border-bottom: 1px solid #e2e8f0; text-align: left; padding: 8px 6px; }}
  th {{ background: #f8fafc; }}
  @media print {{ body {{ margin: 12mm; }} .no-print {{ display: none; }} }}
</style>
</head>
<body>
  <header>
    <h1>SecAudit Studio — Security &amp; RF Assessment Report</h1>
    <div class="meta">
      Report ID: <span class="mono">{escape_html(report_id)}</span> ·
      Generated (UTC): <span class="mono">{escape_html(created)}</span> ·
      Evidence SHA-256: <span class="mono">{escape_html(evidence_sha)}</span>
    </div>
    <div class="{scope_banner_class}">{scope_banner_text}</div>
  </header>

  <section class="stats">
    <div class="stat"><strong>Total Assets</strong><div>{len(assets)}</div></div>
    <div class="stat"><strong>New / Drifted</strong><div>{diff_counts.get('new', 0)} / {diff_counts.get('drifted', 0)}</div></div>
    <div class="stat"><strong>Warn / Fail</strong><div>{posture_counts.get('warn', 0)} / {posture_counts.get('fail', 0)}</div></div>
    <div class="stat"><strong>Remediations</strong><div>{len(sorted_rems)}</div></div>
  </section>

  <section>
    <h2>Prioritized Remediations (CVSS v3.1-Style)</h2>
    {''.join(rem_rows) if rem_rows else '<p>No warnings or failures recorded across discovered assets.</p>'}
  </section>

  <section style="margin-top:24px;">
    <h2>Normalized Asset Inventory</h2>
    <table>
      <thead><tr><th>Transport</th><th>Identifier</th><th>Posture</th><th>Diff Status</th><th>Last Seen (UTC)</th><th>Evidence Hash</th></tr></thead>
      <tbody>{''.join(asset_rows) if asset_rows else '<tr><td colspan="6">No assets recorded yet.</td></tr>'}</tbody>
    </table>
  </section>
</body>
</html>"""

    return summary, html_doc
