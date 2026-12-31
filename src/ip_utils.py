#!/usr/bin/env python3

"""
IP utility functions for filtering and validating IP addresses.
Provides common IP filtering logic used across the Krawl honeypot.

The set of IPs to ignore (never track, ban, export, or persist) is
configurable via the `ignored_ips` config section — a list of single IPs or
CIDR ranges. See config.DEFAULT_IGNORED_IPS for the built-in defaults.
"""

import bisect
import ipaddress
import threading
import time
from functools import lru_cache

from logger import get_app_logger


@lru_cache(maxsize=8)
def _parse_ignored_networks(entries: tuple[str, ...]) -> tuple:
    """Parse ignored_ips entries into ip_network objects (cached per entry set).

    Invalid entries are skipped with a warning so one bad line can't break
    filtering for the rest.
    """
    networks = []
    for entry in entries:
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            get_app_logger().warning(f"Ignoring invalid ignored_ips entry: {entry!r}")
    return tuple(networks)


@lru_cache(maxsize=8)
def parse_networks(entries: tuple[str, ...]) -> tuple:
    """IPs/CIDRs as ip_network objects; ValueError on the first bad one."""
    return tuple(ipaddress.ip_network(entry, strict=False) for entry in entries)


def _is_trusted(ip_str: str, networks: tuple) -> bool:
    if not is_plain_ip(ip_str):
        return False
    ip = ipaddress.ip_address(ip_str)
    # A dual-stack socket reports IPv4 peers as ::ffff:10.0.0.1
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return any(ip.version == net.version and ip in net for net in networks)


def client_behind_proxies(
    peer: str, header_values: list[str], trusted: tuple[str, ...]
) -> str:
    """Real client of a connection from `peer`, believing only trusted proxies.

    `header_values` holds the value of each configured proxy header present, in
    order. Proxies append to X-Forwarded-For, so everything left of the last
    address no trusted proxy owns was sent by the client and proves nothing.
    """
    networks = parse_networks(trusted)
    if not _is_trusted(peer, networks):
        return peer
    for value in header_values:
        hops = [hop.strip() for hop in value.split(",")]
        for hop in reversed(hops):
            if not is_plain_ip(hop):
                break  # not something a proxy writes: try the next header
            if not _is_trusted(hop, networks):
                return hop
        else:
            return hops[0]  # the request started at a trusted address
    return peer


def is_plain_ip(ip_str: str) -> bool:
    """True for a single IPv4/IPv6 address without a zone, private ones included.

    A zone ("fe80::1%eth0") only means something on the local link, and
    ip_address() accepts any text in it, quotes and markup included.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not getattr(ip, "scope_id", None)


def is_ignored_ip(
    ip_str: str,
    ignored_entries: list[str] | None = None,
    ignore_ipv6: bool | None = None,
) -> bool:
    """
    Check whether an IP should be ignored (never tracked, banned, exported,
    or persisted), based on the configurable ignored_ips list.

    Args:
        ip_str: IP address string.
        ignored_entries: Optional explicit list of IP/CIDR strings. When None,
            the current config's `ignored_ips` is used.
        ignore_ipv6: Optional override for the `ipv6.ignore` policy. When None,
            the current config is used. Callers that must not inherit the
            policy (the startup purge, which would otherwise delete every
            historical IPv6 row) pass False explicitly.

    Returns:
        True if the IP matches the ignore list, or is not a valid IP address
        (malformed input is treated as ignorable, mirroring the previous guard).
    """
    if ignored_entries is None or ignore_ipv6 is None:
        from config import get_config

        config = get_config()
        if ignored_entries is None:
            ignored_entries = config.ignored_ips
        if ignore_ipv6 is None:
            ignore_ipv6 = config.ipv6_ignore

    if not is_plain_ip(ip_str):
        return True
    ip = ipaddress.ip_address(ip_str)

    # Blanket IPv6 drop: rotating proxy pools make per-address tracking
    # worthless and unbounded. Requests are still written to the access log.
    if ignore_ipv6 and ip.version == 6:
        return True

    for net in _parse_ignored_networks(tuple(ignored_entries)):
        if ip.version == net.version and ip in net:
            return True
    return False


def is_valid_public_ip(ip: str, server_ip: str | None = None) -> bool:
    """
    Check if an IP is trackable: not in the ignore list and not the server's
    own IP.

    Args:
        ip: IP address string to check.
        server_ip: Server's public IP (optional). If provided, filters it out.

    Returns:
        True if the IP is a valid public IP to track, False otherwise.
    """
    return not is_ignored_ip(ip) and (server_ip is None or ip != server_ip)


# Published CDN ranges per provider, fetched at export time (never stored).
CDN_PROVIDER_URLS = {
    "cloudflare": (
        "https://www.cloudflare.com/ips-v4",
        "https://www.cloudflare.com/ips-v6",
    ),
    "fastly": ("https://api.fastly.com/public-ip-list",),
    "cloudfront": ("https://d7uri8nf7uskq.cloudfront.net/tools/list-cloudfront-ips",),
    "google": ("https://www.gstatic.com/ipranges/goog.json",),
    "bunny": ("https://bunnycdn.com/api/system/edgeserverlist",),
}


def _cidrs_in(payload):
    """Yield every CIDR-looking string in a text or JSON response body."""
    if isinstance(payload, str):
        yield from payload.split()
    elif isinstance(payload, dict):
        for v in payload.values():
            yield from _cidrs_in(v)
    elif isinstance(payload, list):
        for v in payload:
            yield from _cidrs_in(v)


@lru_cache(maxsize=8)
def _cdn_networks(provider: str, _hour_bucket: int) -> tuple:
    """Fetch a provider's published ranges. Cached in memory for an hour.

    Never persisted to disk; a fetch failure yields no networks for that URL
    so export still works (just without that provider filtered out).
    """
    import requests

    networks = []
    for url in CDN_PROVIDER_URLS.get(provider, ()):
        try:
            resp = requests.get(url, timeout=10)
            resp.raise_for_status()
            try:
                body = resp.json()
            except ValueError:
                body = resp.text
            for entry in _cidrs_in(body):
                try:
                    networks.append(ipaddress.ip_network(entry.strip(), strict=False))
                except ValueError:
                    continue
        except Exception as e:
            get_app_logger().warning(f"Could not fetch CDN ranges from {url}: {e}")
    return tuple(networks)


def get_cdn_networks(providers) -> tuple:
    """Published ranges for the given providers, refreshed at most once per hour."""
    import time

    bucket = int(time.time() // 3600)
    return tuple(
        net
        for p in providers
        if p in CDN_PROVIDER_URLS
        for net in _cdn_networks(p, bucket)
    )


def build_cdn_matcher(networks):
    """Return a predicate: does an IP string fall inside one of the CDN ranges?

    Binary search over collapsed ranges, as exports test millions of IPs.
    """
    tables = {}
    for version in (4, 6):
        nets = list(
            ipaddress.collapse_addresses(n for n in networks if n.version == version)
        )
        tables[version] = (
            [int(n.network_address) for n in nets],
            [int(n.broadcast_address) for n in nets],
        )

    def matches(ip_str: str) -> bool:
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        starts, ends = tables[ip.version]
        value = int(ip)
        i = bisect.bisect_right(starts, value) - 1
        return i >= 0 and value <= ends[i]

    return matches


# ---------------------------------------------------------------------------
# First-sighting ledger: keeping single-request IPv6 addresses out of the DB
# ---------------------------------------------------------------------------
# Rotating proxy pools burn a fresh IPv6 address on every request: one operator
# produced ~24,500 addresses from a single /32, each with exactly one request,
# and 42% of ip_stats was IPv6 rows that would never be seen again. Every one
# cost a row, an analyzer pass and a geolocation lookup for a known network.
#
# So an IPv6 address earns its row on the *second* sighting. IPv4 is unaffected
# (addresses are scarce there and reuse is the norm), and anything suspicious is
# persisted immediately, so a one-shot attacker is never lost.

_SEEN_PREFIX = "krawl:seen:"

# ponytail: a fixed window, not a tuned one. Long enough that a real client
# returning within the session gets its row, short enough that the ledger stays
# small. Make it configurable if operators need to trade rows for fidelity.
FIRST_SIGHT_TTL = 1800  # 30 minutes

# Hard ceiling for the standalone ledger. Expiry alone is not a bound: a flood
# of N addresses/second holds N * FIRST_SIGHT_TTL entries, which is exactly the
# OOM this ledger exists to prevent. At the cap the ledger is cleared wholesale
# rather than trimmed — losing the window costs a few extra rows, and picking
# victims would need an LRU we do not otherwise want.
_MAX_SEEN = 100_000

_seen_lock = threading.Lock()
_seen: dict[str, float] = {}  # ip -> expires_at
_next_seen_prune = 0.0


def _prune_seen(now: float) -> None:
    """Bound cardinality on every write, amortize expiry scans over a minute."""
    global _next_seen_prune
    if len(_seen) >= _MAX_SEEN:
        _seen.clear()
    if now >= _next_seen_prune:
        for ip in [ip for ip, expires in _seen.items() if expires <= now]:
            del _seen[ip]
        _next_seen_prune = now + 60


def get_seen_ledger_size() -> int:
    """Entries held in the standalone first-sighting ledger (for monitoring)."""
    with _seen_lock:
        return len(_seen)


def seen_before(ip: str, ttl: int = FIRST_SIGHT_TTL) -> bool:
    """Record a sighting of `ip`; return True if it was already sighted.

    Redis in scalable mode so the two sightings can land on different pods, a
    process-local dict in standalone. Same split as auth_store.

    First call within the window returns False, every later one returns True.
    """
    from dashboard_cache import get_backend, get_redis_client

    if get_backend() == "scalable":
        r = get_redis_client()
        if r is not None:
            # SET NX returns truthy only when the key did not exist, so a
            # falsey result means "already there" — one round-trip, no race.
            return not r.set(f"{_SEEN_PREFIX}{ip}", "1", nx=True, ex=ttl)

    now = time.time()
    with _seen_lock:
        _prune_seen(now)
        if _seen.get(ip, 0) > now:
            return True
        _seen[ip] = now + ttl
        return False


def defer_persist(ip: str, is_suspicious: bool, is_honeypot_trigger: bool) -> bool:
    """True when this request should not yet create an ip_stats row.

    Only ever defers a first-sighting IPv6 address that did nothing suspicious.
    """
    if ":" not in ip:  # IPv4 — persist immediately, as before
        return False
    if is_suspicious or is_honeypot_trigger:
        return False
    return not seen_before(ip)
