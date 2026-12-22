from __future__ import annotations

import asyncio
import http.client
import socket
import ssl
import time
from typing import Any
from urllib.parse import urlparse

from ..db import compute_evidence_sha256
from ..schemas import CommandTrace, RemediationItem
from ..validation import sanitize_display_text, validate_http_url


SENSITIVE_PATHS = ("/metrics", "/actuator", "/debug", "/swagger", "/openapi.json", "/.env", "/.git/HEAD")
REQUIRED_SECURITY_HEADERS = (
    ("strict-transport-security", "Strict-Transport-Security (HSTS)"),
    ("content-security-policy", "Content-Security-Policy (CSP)"),
    ("x-frame-options", "X-Frame-Options"),
    ("x-content-type-options", "X-Content-Type-Options"),
)


def _probe_tls_sync(host: str, port: int) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=4.0) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            cert = tls_sock.getpeercert() or {}
            cipher = tls_sock.cipher()
            return {
                "tls_version": tls_sock.version() or "unknown",
                "cipher_suite": cipher[0] if cipher else "unknown",
                "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else 0,
                "cert_subject": sanitize_display_text(cert.get("subject", ""), 160),
                "cert_not_after": sanitize_display_text(cert.get("notAfter", ""), 64),
            }


def _http_request_sync(url: str, method: str = "GET") -> tuple[int, dict[str, str], str]:
    parsed = urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, timeout=4.0, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=4.0)
    try:
        conn.request(method, path, headers={"User-Agent": "SecAuditStudio/1.0", "Origin": "https://audit.invalid"})
        resp = conn.getresponse()
        body_excerpt = resp.read(2048).decode("utf-8", errors="replace")
        headers = {k.lower(): sanitize_display_text(v, 256) for k, v in resp.getheaders()}
        return resp.status, headers, body_excerpt
    finally:
        conn.close()


async def run_web_audit(*, target: str) -> dict[str, Any]:
    """Read-only HTTP/HTTPS TLS, security headers, CORS, and debug-endpoint hygiene check."""
    url = validate_http_url(target)
    parsed = urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    t0 = time.monotonic()
    traces: list[CommandTrace] = []
    observations: list[dict[str, Any]] = []
    remediations: list[RemediationItem] = []

    tls_info: dict[str, Any] = {"tls_version": "plaintext-http", "cipher_suite": "none"}
    if parsed.scheme == "https":
        try:
            tls_info = await asyncio.to_thread(_probe_tls_sync, host, port)
        except Exception as exc:
            tls_info = {"tls_error": sanitize_display_text(exc, 160)}

    try:
        status, headers, _ = await asyncio.to_thread(_http_request_sync, url, "GET")
    except Exception as exc:
        err_msg = sanitize_display_text(exc, 180)
        traces.append(
            CommandTrace(
                argv=["http-probe", url],
                return_code=1,
                duration_ms=int((time.monotonic() - t0) * 1000),
                attempts=1,
                error=err_msg,
            )
        )
        observations.append(
            {
                "identifier": url,
                "security_posture": "warn",
                "metadata": {"reachable": False, "error": err_msg, "tls": tls_info},
            }
        )
        return {
            "observations": observations,
            "remediations": remediations,
            "traces": traces,
            "summary": f"Web target {url} unreachable: {err_msg}",
        }

    missing_headers = [label for hdr, label in REQUIRED_SECURITY_HEADERS if hdr not in headers]
    if parsed.scheme == "http" and "Strict-Transport-Security (HSTS)" in missing_headers:
        pass
    acao = headers.get("access-control-allow-origin", "")
    acac = headers.get("access-control-allow-credentials", "")
    cors_wildcard = acao == "*"

    # Check common sensitive debug/admin paths read-only
    exposed_paths: list[str] = []
    base = f"{parsed.scheme}://{parsed.netloc}"
    for path in SENSITIVE_PATHS:
        try:
            p_status, _, p_body = await asyncio.to_thread(_http_request_sync, base + path, "GET")
            if p_status == 200 and len(p_body.strip()) > 0 and "<html" not in p_body.lower()[:120]:
                exposed_paths.append(path)
        except Exception:
            continue

    traces.append(
        CommandTrace(
            argv=["http-hygiene", url],
            return_code=0,
            duration_ms=int((time.monotonic() - t0) * 1000),
            attempts=1,
            stdout_excerpt=f"HTTP {status}, missing_headers={len(missing_headers)}, exposed_paths={len(exposed_paths)}",
        )
    )

    weak_tls = str(tls_info.get("tls_version", "")) in {"TLSv1", "TLSv1.1", "SSLv3"}
    posture = "pass"
    if parsed.scheme == "http" and host not in {"127.0.0.1", "localhost"}:
        posture = "warn"
    if weak_tls or exposed_paths or (cors_wildcard and acac.lower() == "true"):
        posture = "fail"
    elif missing_headers or cors_wildcard:
        posture = "warn"

    meta = {
        "reachable": True,
        "http_status": status,
        "scheme": parsed.scheme,
        "tls": tls_info,
        "missing_headers": missing_headers,
        "cors_allow_origin": acao,
        "cors_allow_credentials": acac,
        "exposed_debug_paths": exposed_paths,
        "server_header": headers.get("server", ""),
    }
    observations.append({"identifier": url, "security_posture": posture, "metadata": meta})

    if weak_tls or (parsed.scheme == "http" and host not in {"127.0.0.1", "localhost"}):
        remediations.append(
            RemediationItem(
                remediation_id=f"web-tls-{host}",
                title=f"Transport Security Weak or Missing on {url}",
                transport="web",
                severity="high" if weak_tls else "medium",
                cvss_score=7.4 if weak_tls else 5.3,
                cvss_vector_summary="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                badge="FAIL" if weak_tls else "WARN",
                plain_english="Endpoint uses unencrypted HTTP or legacy TLS (< TLS 1.2).",
                technical_detail=f"Scheme={parsed.scheme}, TLS={tls_info.get('tls_version')}",
                fix_steps=["Enforce HTTPS with TLS 1.2/1.3 only and redirect HTTP to HTTPS."],
                evidence_sha256=compute_evidence_sha256(meta),
                asset_identifier=url,
            )
        )

    if missing_headers:
        remediations.append(
            RemediationItem(
                remediation_id=f"web-headers-{host}",
                title=f"Missing HTTP Security Headers on {url}",
                transport="web",
                severity="low",
                cvss_score=3.7,
                cvss_vector_summary="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
                badge="WARN",
                plain_english=f"Missing recommended browser defense headers: {', '.join(missing_headers)}.",
                technical_detail=f"HTTP {status} headers evaluated against HSTS/CSP/X-Frame-Options/X-Content-Type-Options.",
                fix_steps=[f"Configure reverse proxy / app middleware to emit: {', '.join(missing_headers)}."],
                evidence_sha256=compute_evidence_sha256(meta),
                asset_identifier=url,
            )
        )

    if exposed_paths:
        remediations.append(
            RemediationItem(
                remediation_id=f"web-debug-{host}",
                title=f"Exposed Debug/Config Paths on {url}",
                transport="web",
                severity="high",
                cvss_score=7.5,
                cvss_vector_summary="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                badge="FAIL",
                plain_english=f"Read-only check received HTTP 200 on sensitive path(s): {', '.join(exposed_paths)}.",
                technical_detail=f"Paths={exposed_paths}",
                fix_steps=["Disable or restrict debug, metrics, and repository metadata endpoints from external access."],
                evidence_sha256=compute_evidence_sha256(meta),
                asset_identifier=url,
            )
        )

    return {
        "observations": observations,
        "remediations": remediations,
        "traces": traces,
        "summary": f"Web hygiene check on {url}: HTTP {status}, posture={posture}, missing_headers={len(missing_headers)}, exposed_paths={len(exposed_paths)}.",
    }
