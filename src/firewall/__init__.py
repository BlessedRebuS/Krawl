"""Banlist formatters for the firewall export endpoints.

One function per output format; `format_banlist` picks by name.
"""

import json

from ip_utils import build_cdn_matcher, get_cdn_networks, is_valid_public_ip

# How long a CrowdSec ban lasts. Short enough that a stale export ages out on
# its own if the sync stops running, long enough not to churn decisions.
CROWDSEC_BAN_DURATION = "4h"


def _raw(ips: list[str]) -> str:
    """Plain list, one IP per line."""
    return "\n".join(ips)


def _iptables(ips: list[str]) -> str:
    """iptables DROP rules, one per IP."""
    rules = ["#!/bin/bash", "# iptables ban rules", ""]
    rules += [
        f"{'ip6tables' if ':' in ip else 'iptables'} -A INPUT -s {ip.strip()} -j DROP"
        for ip in ips
    ]
    return "\n".join(rules)


def _nftables(ips: list[str]) -> str:
    """nftables blacklist sets (IPv4 and IPv6) plus a drop rule for each.

    The IPs go through `nft -f` as one quoted here-document: as arguments, a
    long list would not fit on a command line and the braces are shell syntax.
    """
    ips = [ip.strip() for ip in ips]
    lines = [
        "#!/bin/bash",
        "# nftables ban rules",
        "",
        "# Create table and chain if they don't exist",
        "nft add table inet filter",
        "nft list chain inet filter input >/dev/null 2>&1 || "
        "nft 'add chain inet filter input { type filter hook input priority 0; }'",
    ]
    for name, kind, family, members in (
        ("blacklist", "ipv4_addr", "ip", [ip for ip in ips if ":" not in ip]),
        ("blacklist6", "ipv6_addr", "ip6", [ip for ip in ips if ":" in ip]),
    ):
        if not members:
            continue
        lines += [
            "",
            f"# Add IPs to the {name} set",
            "nft -f - <<'EOF'",
            f"add set inet filter {name} {{ type {kind}; }}",
            f"add element inet filter {name} {{ {', '.join(members)} }}",
            "EOF",
            "",
            f"# Drop packets from {name}, once",
            f"nft list chain inet filter input | grep -q '@{name} ' || "
            f"nft add rule inet filter input {family} saddr @{name} counter drop",
        ]
    return "\n".join(lines)


def _crowdsec(ips: list[str]) -> str:
    """CrowdSec decisions, as the JSON `cscli decisions import` reads.

    Decisions rather than a ruleset: CrowdSec owns the enforcement, so the
    export carries the bans and a duration and leaves the firewall alone.

    JSON, not YAML: `cscli decisions import` accepts only csv, json or values,
    and picks the parser from the file extension. Save this as `.json`.
    """
    if not ips:
        return ""
    return json.dumps(
        [
            {
                "duration": CROWDSEC_BAN_DURATION,
                "scope": "ip",
                "type": "ban",
                "value": ip.strip(),
            }
            for ip in ips
        ],
        indent=2,
    )


FORMATS = {
    "raw": _raw,
    "iptables": _iptables,
    "nftables": _nftables,
    "crowdsec": _crowdsec,
}


def format_banlist(fwtype: str, ips: list[str]) -> str:
    """Render IPs in the requested format.

    Raises:
        ValueError: if fwtype is not a known format.
    """
    fmt = FORMATS.get((fwtype or "").lower())
    if fmt is None:
        raise ValueError(
            f"Unknown firewall type: '{fwtype}'. Available: {', '.join(FORMATS)}"
        )
    return fmt(ips) if ips else ""


def render_export(ips, fwtype: str, server_ip: str | None, cdn_providers=()) -> bytes:
    """Filter IPs and render the response body. Slow: call it off the event loop.

    Raises:
        ValueError: if fwtype is not a known format.
    """
    public_ips = [ip for ip in ips if is_valid_public_ip(ip, server_ip)]
    if cdn_providers:
        is_cdn = build_cdn_matcher(get_cdn_networks(cdn_providers))
        public_ips = [ip for ip in public_ips if not is_cdn(ip)]
    return format_banlist(fwtype, public_ips).encode("utf-8")
