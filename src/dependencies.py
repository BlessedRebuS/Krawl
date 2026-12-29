#!/usr/bin/env python3

"""
FastAPI dependency injection providers.
Replaces Handler class variables with proper DI.
"""

import os
import re
from datetime import datetime
from urllib.parse import quote

from fastapi import Request
from fastapi.templating import Jinja2Templates
from jinja2 import select_autoescape

from attack_colours import attack_badge_class
from database import DatabaseManager, get_database
from database.core import dashboard_read
from ip_utils import client_behind_proxies

# Shared Jinja2 templates instance
_templates = None


async def limit_dashboard_reads(request: Request) -> None:
    """Router dependency: asyncio.to_thread carries this into the query's thread."""
    if request.method == "GET":
        dashboard_read.set(True)


def get_templates() -> Jinja2Templates:
    """Get shared Jinja2Templates instance with custom filters and secure configuration."""
    global _templates
    if _templates is None:
        templates_dir = os.path.join(os.path.dirname(__file__), "templates", "jinja2")
        _templates = Jinja2Templates(directory=templates_dir)
        # Enable autoescape to prevent XSS vulnerabilities
        _templates.env.autoescape = select_autoescape(
            enabled_extensions=("html", "xml", "jinja2"),
            default_for_string=True,
            default=True,
        )
        _templates.env.filters["format_ts"] = _format_ts
        _templates.env.filters["format_ago"] = _format_ago
        _templates.env.filters["format_size"] = _format_size
        _templates.env.filters["safe_url"] = _safe_url
        _templates.env.filters["num"] = _format_num
        _templates.env.filters["attack_label"] = _attack_label
        _templates.env.filters["rule_label"] = rule_label
        _templates.env.filters["attack_badge_class"] = attack_badge_class
    return _templates


def _format_num(value):
    """Group thousands with dots (12.166.543), as the summary tiles do, so a
    count reads the same in a tile and in a table."""
    try:
        return f"{int(value):,}".replace(",", ".")
    except (TypeError, ValueError):
        return value


# Detector ids as people say them. Anything unlisted is de-snaked.
_ATTACK_LABELS = {
    "xss": "XSS",
    "log4shell": "Log4Shell",
    "nosql_injection": "NoSQL injection",
    "ssti": "SSTI",
    "sql_injection": "SQL injection",
    "command_injection": "Command injection",
    "ldap_injection": "LDAP injection",
    "xxe_injection": "XXE injection",
    "xss_attempt": "XSS attempt",
    "lfi_rfi": "LFI / RFI",
    "path_traversal": "Path traversal",
    "login_attempt": "Login attempt",
    "common_probes": "Common probes",
    "scanner_probe": "Scanner probe",
}


# Per-CVE rule types ("cve_2019_0193") read as the CVE ID.
_CVE_TYPE = re.compile(r"cve[_-]\d{4}[_-]\d{4,}")


def _attack_label(value):
    """Readable name for a detected attack type ("sql_injection" -> "SQL
    injection"). A comma-separated list is labelled item by item."""
    if not value:
        return ""
    parts = [p.strip().lower() for p in str(value).split(",") if p.strip()]
    labels = []
    for key in parts:
        if key in _ATTACK_LABELS:
            labels.append(_ATTACK_LABELS[key])
        elif _CVE_TYPE.fullmatch(key):
            labels.append(key.upper().replace("_", "-"))
        else:
            words = key.replace("_", " ").replace("-", " ")
            labels.append(words[:1].upper() + words[1:])
    return ", ".join(labels)


def rule_label(rule):
    """Readable YARA rule name: credential_fields is a pseudo-rule, krawl_ is dropped."""
    if rule == "credential_fields":
        return "Credential capture"
    key = re.sub(r"^krawl_", "", str(rule or "").strip().lower())
    m = re.match(
        r"(cve[_-]\d{4}[_-]\d{4,})(?:[_-](.+))?$", key
    )  # CVE id, then its words
    if m:
        return _attack_label(m[1]) + (" " + m[2].replace("_", " ") if m[2] else "")
    return _attack_label(key)


def _format_ts(value, time_only=None):
    """ISO timestamp; time_only True/False forces the form, None drops the date for today."""
    if not value:
        return "N/A"
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except (ValueError, TypeError):
            return value
    if time_only:
        return value.strftime("%H:%M:%S")
    if time_only is None and value.date() == datetime.now().date():
        return value.strftime("%H:%M:%S")
    # Year first: sorts as text and reads the same in every locale.
    return value.strftime("%Y-%m-%d %H:%M:%S")


def _format_ago(value):
    """Compact age for dense tables ("42s", "5m", "3h", "12d", "4mo"). The
    absolute timestamp belongs in the cell's title via format_ts."""
    if not value:
        return "—"
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except (ValueError, TypeError):
            return value
    seconds = max(0, int((datetime.now() - value).total_seconds()))
    for size, unit in (
        (86400 * 365, "y"),
        (86400 * 30, "mo"),
        (86400, "d"),
        (3600, "h"),
        (60, "m"),
    ):
        if seconds >= size:
            return f"{seconds // size}{unit} ago"
    return f"{seconds}s ago"


def _format_size(value):
    """Format byte count as B / KB / MB using 1024-based thresholds."""
    if not value:
        return "0 B"
    value = int(value)
    if value < 1024:
        return f"{value} B"
    if value < 1024 * 1024:
        return f"{value / 1024:.1f} KB"
    return f"{value / (1024 * 1024):.1f} MB"


def _safe_url(value):
    """Empty string unless the URL is safe to put in an href.

    Referers and request paths are attacker-controlled and rendered as live
    links; autoescape stops tag injection but not `javascript:` in an href.
    """
    if not value:
        return ""
    # Browsers drop tab/CR/LF inside a URL and read "\" as "/", so "/\host"
    # and "/<tab>/host" leave the site just like "//host".
    url = re.sub(r"[\t\r\n]", "", str(value)).strip()
    if url.lower().startswith(("http://", "https://")):
        return url
    if url.startswith("/") and url[1:2] not in ("/", "\\"):
        return url
    return ""


def build_brand(config, version: str) -> dict:
    """Resolve the dashboard wordmark into the fields the template renders.

    These come from the operator's config rather than from a crawler, but they
    still land in an href and a src, so they go through the same scheme
    allowlist as the attacker-controlled links.
    """
    # An address, a link, or neither — "Ext. 4471" stays unlinked text.
    contact = str(config.dashboard_brand_contact or "").strip()
    contact_href = ""
    if contact:
        local, _, domain = contact.rpartition("@")
        if local and "." in domain and " " not in contact and "/" not in contact:
            contact_href = "mailto:" + quote(contact, safe="@._+-")
        else:
            contact_href = _safe_url(contact)

    return {
        "name": config.dashboard_brand_name,
        "url": _safe_url(config.dashboard_brand_url),
        "logo": _safe_url(config.dashboard_brand_logo),
        "version": version if config.dashboard_brand_show_version else "",
        "contact": contact,
        "contact_href": contact_href,
    }


def get_db() -> DatabaseManager:
    return get_database()


def get_client_ip_from_scope(scope) -> str:
    """Extract the client IP from a raw ASGI scope.

    Split out from get_client_ip so the drop-ignored middleware can decide
    whether to answer a request without ever building a Request object.

    With server.trusted_proxies set, proxy headers count only on connections
    from those addresses. Without it any client can choose its own IP.
    """
    from config import get_config

    config = get_config()
    raw_headers = scope.get("headers") or []
    client = scope.get("krawl.peer") or scope.get("client")
    peer = client[0] if client else "0.0.0.0"  # noqa: S104 — sentinel, not a bind

    found = []
    for header in config.proxy_headers:
        key = header.lower().encode("latin-1")
        values = [value.decode("latin-1") for name, value in raw_headers if name == key]
        values = [value for value in values if value]
        if not values:
            continue
        if not config.trusted_proxies:
            # X-Forwarded-For can contain multiple IPs, take the first
            return values[0].split(",")[0].strip()
        found.append(",".join(values))

    if config.trusted_proxies:
        return client_behind_proxies(peer, found, tuple(config.trusted_proxies))
    return peer


def get_client_ip(request: Request) -> str:
    """Extract client IP address from request, checking server.proxy_headers in order."""
    return get_client_ip_from_scope(request.scope)


# Keep the request line, headers and start of body; never a whole upload.
MAX_RAW_REQUEST = 16 * 1024

# Starlette caches request.body() for the middleware and the route to share;
# refusing early on content-length keeps that shared copy small.
MAX_BODY_BYTES = 64 * 1024


def body_too_large(request: Request) -> bool:
    """True when the *declared* body exceeds what we are willing to buffer.

    Only a hint. A chunked request declares no length at all, so this returns
    False for a body of any size — read_body_capped is what actually bounds it.
    """
    try:
        return int(request.headers.get("content-length") or 0) > MAX_BODY_BYTES
    except ValueError:
        return False


async def read_body_capped(request: Request) -> bytes:
    """Read at most MAX_BODY_BYTES of the body, whatever the client claims.

    `request.body()` concatenates every chunk the client sends with no
    ceiling. content-length does not save us: a `Transfer-Encoding: chunked`
    request carries none, body_too_large returns False, and a single request
    can then buffer gigabytes — multiplied by concurrency, that is the pod
    getting OOM-killed. Reading the stream ourselves bounds it either way.

    An oversized body yields b"" rather than a truncated prefix: a half-read
    payload would be scanned for attack patterns and stored as forensic
    evidence while being neither.

    We stop reading rather than draining the rest. Draining would bound memory
    too, but it lets a client hold a worker for as long as it keeps sending;
    stopping bounds time as well.

    The result is cached on the request the same way Starlette's own body()
    caches it, so the middleware and the route still share a single copy.
    """
    cached = getattr(request, "_body", None)
    if cached is not None:
        return cached

    body = b""
    if not body_too_large(request):
        chunks: list[bytes] = []
        total = 0
        try:
            async for chunk in request.stream():
                total += len(chunk)
                if total > MAX_BODY_BYTES:
                    chunks = []
                    break
                chunks.append(chunk)
            body = b"".join(chunks)
        except Exception:
            body = b""  # client disconnected mid-body

    request._body = body
    return body


def build_raw_request(request: Request, body: str = "") -> str:
    """Build raw HTTP request string for forensic analysis (capped)."""
    try:
        raw = f"{request.method} {request.url.path}"
        if request.url.query:
            raw += f"?{request.url.query}"
        raw += " HTTP/1.1\r\n"

        for header, value in request.headers.items():
            raw += f"{header}: {value}\r\n"

        raw += "\r\n"

        if body:
            raw += body

        return raw[:MAX_RAW_REQUEST]
    except Exception as e:
        return f"{request.method} {request.url.path} (error building full request: {str(e)})"
