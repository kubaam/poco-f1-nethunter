from __future__ import annotations

import html
import ipaddress
import re
from urllib.parse import urlparse


_SHELL_META_RE = re.compile(r"[;&|`$><\\\r\n\x00]")
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$")
_IFACE_RE = re.compile(r"^[a-zA-Z0-9_.:-]{1,24}$")
_HOST_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

# Allowed 2.4 GHz (1-14), 5 GHz UNII, and 6 GHz channels (subset validated bounds)
VALID_WIFI_CHANNELS = (
    set(range(1, 15))
    | {32, 36, 40, 44, 48, 52, 56, 60, 64, 68, 96, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165, 169, 173, 177}
    | set(range(1, 234, 4))
)


class ValidationError(ValueError):
    """Raised when untrusted input fails strict validation."""


def assert_no_shell_metacharacters(value: str, label: str = "input") -> str:
    if _SHELL_META_RE.search(value):
        raise ValidationError(f"Rejected {label}: contains disallowed shell metacharacters")
    return value


def validate_ip_or_cidr(raw: str) -> str:
    val = raw.strip()
    assert_no_shell_metacharacters(val, "IP/CIDR")
    try:
        if "/" in val:
            net = ipaddress.ip_network(val, strict=False)
            if net.prefixlen < 16 and isinstance(net, ipaddress.IPv4Network):
                raise ValidationError("IPv4 CIDR prefix must be >= /16 to avoid oversized sweeps")
            if net.prefixlen < 64 and isinstance(net, ipaddress.IPv6Network):
                raise ValidationError("IPv6 CIDR prefix must be >= /64")
            return str(net)
        addr = ipaddress.ip_address(val)
        return str(addr)
    except ValueError as exc:
        raise ValidationError(f"Invalid IP or CIDR: {val}") from exc


def validate_hostname_or_ip(raw: str) -> str:
    val = raw.strip()
    assert_no_shell_metacharacters(val, "host")
    if not val:
        raise ValidationError("Empty host target")
    try:
        return validate_ip_or_cidr(val)
    except ValidationError:
        if _HOST_RE.match(val) and ".." not in val:
            return val.lower()
        raise ValidationError(f"Invalid target hostname or IP: {val}")


def validate_mac(raw: str) -> str:
    val = raw.strip()
    assert_no_shell_metacharacters(val, "MAC")
    if not _MAC_RE.match(val):
        raise ValidationError(f"Invalid MAC/BSSID format: {val}")
    return val.replace("-", ":").upper()


def validate_channel(channel: int) -> int:
    if channel not in VALID_WIFI_CHANNELS:
        raise ValidationError(f"Invalid or unsupported Wi-Fi channel: {channel}")
    return channel


def validate_interface_name(raw: str) -> str:
    val = raw.strip()
    assert_no_shell_metacharacters(val, "interface")
    if val == "auto":
        return val
    if not _IFACE_RE.match(val):
        raise ValidationError(f"Invalid interface name: {val}")
    return val


def validate_http_url(raw: str) -> str:
    val = raw.strip()
    assert_no_shell_metacharacters(val, "URL")
    if not val.startswith(("http://", "https://")):
        val = f"https://{val}"
    parsed = urlparse(val)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValidationError(f"Invalid HTTP(S) URL: {raw}")
    host = parsed.hostname or ""
    if not host or (not _HOST_RE.match(host)):
        try:
            ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValidationError(f"Invalid URL host: {host}") from exc
    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        raise ValidationError(f"Invalid port: {parsed.port}")
    return val


def sanitize_display_text(raw: Any, max_len: int = 256) -> str:
    """Strip control characters from hostile 802.11 IEs, BLE names, headers, or banners."""
    if raw is None:
        return ""
    text = str(raw)
    cleaned = _CTRL_CHARS_RE.sub(" ", text).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned


def escape_html(raw: Any, max_len: int = 512) -> str:
    """Sanitize and HTML-escape untrusted data for report rendering."""
    return html.escape(sanitize_display_text(raw, max_len=max_len), quote=True)
