#!/usr/bin/env python3
"""
Geolocation utilities for IP lookups using ip-api.com, or a local MMDB file
when offline geolocation is enabled, and VPNDetection's VPN, Tor and proxy
flags when it is enabled.
"""

import ipaddress
import os
import threading
from typing import Any

import maxminddb
import requests

from config import get_config
from logger import get_app_logger

app_logger = get_app_logger()


def fetch_ip_geolocation(ip_address: str) -> dict[str, Any] | None:
    """
    Fetch geolocation data for an IP address using ip-api.com.

    Results are persisted to the database by the caller (fetch_ip_rep task),
    so no in-memory caching is needed.

    Args:
        ip_address: IP address to lookup

    Returns:
        Dictionary containing geolocation data or None if lookup fails
    """
    try:
        if ipaddress.ip_address(ip_address).is_private:
            app_logger.debug(f"Skipping geolocation lookup for private IP {ip_address}")
            return None

        url = f"http://ip-api.com/json/{ip_address}"
        params = {
            "fields": "status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,reverse,mobile,proxy,hosting,query"
        }

        response = requests.get(url, params=params, timeout=5)
        response.raise_for_status()

        data = response.json()

        if data.get("status") != "success":
            app_logger.warning(
                f"IP lookup failed for {ip_address}: {data.get('message')}"
            )
            return None

        app_logger.debug(f"Fetched geolocation for {ip_address}")
        return data

    except requests.RequestException as e:
        app_logger.warning(f"Geolocation API call failed for {ip_address}: {e}")
        return None
    except Exception as e:
        app_logger.error(f"Error fetching geolocation for {ip_address}: {e}")
        return None


def extract_geolocation_from_ip(ip_address: str) -> dict[str, Any] | None:
    """
    Extract geolocation data for an IP address.

    Args:
        ip_address: IP address to lookup

    Returns:
        Dictionary with city, country, lat, lon, and other geolocation data or None
    """
    if get_config().offline_mmdb_enabled:
        # Offline mode never calls ip-api, even when the MMDB file is missing.
        return lookup_mmdb_geolocation(ip_address)

    geoloc_data = fetch_ip_geolocation(ip_address)
    if not geoloc_data:
        return None

    return {
        "city": geoloc_data.get("city"),
        "country": geoloc_data.get("country"),
        "country_code": geoloc_data.get("countryCode"),
        "region": geoloc_data.get("region"),
        "region_name": geoloc_data.get("regionName"),
        "latitude": geoloc_data.get("lat"),
        "longitude": geoloc_data.get("lon"),
        "timezone": geoloc_data.get("timezone"),
        "isp": geoloc_data.get("isp"),
        "org": geoloc_data.get("org"),
        "reverse": geoloc_data.get("reverse"),
        "is_proxy": geoloc_data.get("proxy"),
        "is_hosting": geoloc_data.get("hosting"),
    }


# ── Offline geolocation from local MMDB files ─────────────────────────

# Open readers by path, each with the file stamp it was opened from, so a
# database replaced on disk (a scheduled update) is picked up on the next
# lookup without a restart.
_MMDB_READERS: dict[str, tuple[tuple[int, int], Any]] = {}
_MMDB_LOCK = threading.Lock()
# Paths that failed to open, with their stamp, so the warning is logged once
# per broken file rather than once per lookup.
_MMDB_FAILED: dict[str, tuple[tuple[int, int] | None, str]] = {}


def _file_stamp(path: str) -> tuple[int, int] | None:
    """(mtime, size) of a file, or None when it cannot be read."""
    try:
        stat = os.stat(path)
    except OSError:
        return None
    return (stat.st_mtime_ns, stat.st_size)


def _get_mmdb_reader(path: str) -> Any | None:
    """The open reader for an MMDB file, reopened when the file changed."""
    stamp = _file_stamp(path)
    with _MMDB_LOCK:
        cached = _MMDB_READERS.get(path)
        if cached is not None and stamp is not None and cached[0] == stamp:
            return cached[1]

        if cached is not None:
            cached[1].close()
            del _MMDB_READERS[path]

        if not path:
            problem = "no path is set"
        elif stamp is None:
            problem = "file not found or not readable"
        else:
            problem = ""

        reader = None
        if not problem:
            try:
                reader = maxminddb.open_database(path)
            except (OSError, ValueError, maxminddb.InvalidDatabaseError) as e:
                problem = str(e)

        if problem:
            if _MMDB_FAILED.get(path) != (stamp, problem):
                _MMDB_FAILED[path] = (stamp, problem)
                app_logger.warning(
                    f"Offline geolocation: cannot open MMDB file '{path}': "
                    f"{problem}. Lookups stay empty; ip-api is not used."
                )
            return None

        _MMDB_FAILED.pop(path, None)
        _MMDB_READERS[path] = (stamp, reader)
        app_logger.info(
            f"Offline geolocation: opened {path} "
            f"({reader.metadata().database_type})"
        )
        return reader


def _mmdb_get(path: str, ip_address: str) -> dict[str, Any] | None:
    """The record for an address in an MMDB file, or None."""
    reader = _get_mmdb_reader(path)
    if reader is None:
        return None
    try:
        record = reader.get(ip_address)
    except (ValueError, maxminddb.InvalidDatabaseError) as e:
        app_logger.warning(f"MMDB lookup failed for {ip_address} in {path}: {e}")
        return None
    return record if isinstance(record, dict) else None


def _english_name(part: Any) -> str | None:
    """The English name of a GeoLite2 country, subdivision or city entry."""
    if not isinstance(part, dict):
        return None
    names = part.get("names")
    if isinstance(names, dict):
        return names.get("en") or next(iter(names.values()), None)
    return None


def lookup_mmdb_geolocation(ip_address: str) -> dict[str, Any] | None:
    """
    Geolocation for an IP address from the configured local MMDB files,
    in the same shape extract_geolocation_from_ip returns for ip-api.

    Reads enrichment.offline_mmdb_path, a GeoLite2-City or GeoLite2-Country
    layout database, and optionally enrichment.offline_asn_mmdb_path, a
    GeoLite2-ASN layout database. Fields the files do not carry (zip code,
    reverse DNS, proxy and hosting flags) stay empty. is_proxy and is_hosting
    are None, meaning unknown, so a stored flag is left as it is.

    Returns None when the address is private, no file can be read, or
    neither file has a record for it.
    """
    try:
        if ipaddress.ip_address(ip_address).is_private:
            app_logger.debug(f"Skipping geolocation lookup for private IP {ip_address}")
            return None
    except ValueError:
        return None

    config = get_config()
    geo_path = config.offline_mmdb_path or ""
    asn_path = config.offline_asn_mmdb_path or ""
    if not geo_path and not asn_path:
        _get_mmdb_reader("")
        return None

    geo = _mmdb_get(geo_path, ip_address) if geo_path else None
    asn_record = _mmdb_get(asn_path, ip_address) if asn_path else None
    if geo is None and asn_record is None:
        return None
    geo = geo or {}
    asn_record = asn_record or {}

    country = geo.get("country") or geo.get("registered_country") or {}
    subdivisions = geo.get("subdivisions") or []
    subdivision = subdivisions[0] if subdivisions else {}
    location = geo.get("location") or {}
    traits = geo.get("traits") or {}

    # The region column holds two characters, as ip-api's region code does.
    region = subdivision.get("iso_code") if isinstance(subdivision, dict) else None
    if region is not None and len(str(region)) > 2:
        region = None

    # A city database can carry the ASN itself; the ASN file wins when set.
    asn = asn_record.get("autonomous_system_number")
    asn_org = asn_record.get("autonomous_system_organization")
    if asn is None:
        asn = traits.get("autonomous_system_number")
    if not asn_org:
        asn_org = traits.get("autonomous_system_organization")

    return {
        "city": _english_name(geo.get("city")),
        "country": _english_name(country),
        "country_code": country.get("iso_code") if isinstance(country, dict) else None,
        "region": region,
        "region_name": _english_name(subdivision),
        "latitude": location.get("latitude"),
        "longitude": location.get("longitude"),
        "timezone": location.get("time_zone"),
        "isp": traits.get("isp"),
        "org": asn_org or traits.get("organization"),
        "asn": asn,
        "reverse": None,
        "is_proxy": None,
        "is_hosting": None,
    }


# A relay such as iCloud Private Relay hides ordinary users, so it doesn't count.
_VPNDETECTION_PROXY_FLAGS = (
    "is_vpn",
    "is_tor",
    "is_resproxy",
    "is_dcproxy",
    "is_mobproxy",
    "is_pubproxy",
)


def fetch_vpndetection_proxy_flag(ip_address: str, api_key: str | None) -> bool | None:
    """
    Whether VPNDetection flags the address as a VPN, a Tor node or a proxy;
    None when the lookup failed and should be asked again.

    A flag the answer leaves out is unknown, never clean: the proxy flags take
    a paid key. False only means VPNDetection adds nothing to ip-api's flag.
    """
    headers = {"Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    try:
        response = requests.get(
            f"https://api.vpndetection.io/{ip_address}",
            headers=headers,
            timeout=5,
        )
        response.raise_for_status()
        data = response.json()
    except (requests.RequestException, ValueError) as e:
        app_logger.warning(f"VPNDetection lookup failed for {ip_address}: {e}")
        return None

    return any(data.get(flag) is True for flag in _VPNDETECTION_PROXY_FLAGS)


# Geolocation is a property of the network, not the address. One /32 in this
# honeypot produced 24,500 IPv6 addresses that would otherwise have cost 24,500
# identical API calls. Cache by /48 — the standard site allocation, so the answer
# is the same for every address inside it.
# ponytail: plain dict cleared wholesale at the cap. Swap for an LRU if the
# clear-and-refill ever shows up in the API call count.
_PREFIX_GEO: dict[str, dict[str, Any]] = {}
_PREFIX_GEO_MAX = 4096


def _geo_cache_key(ip_address: str) -> str | None:
    """The /48 an IPv6 address belongs to, or None for IPv4 (no sharing)."""
    if ":" not in ip_address:
        return None
    try:
        address = ipaddress.IPv6Address(ip_address)
    except ipaddress.AddressValueError:
        return None
    return str(ipaddress.IPv6Network((address, 48), strict=False).network_address)


def extract_geolocation_shared(ip_address: str) -> dict[str, Any] | None:
    """extract_geolocation_from_ip, reusing the answer across an IPv6 /48."""
    key = _geo_cache_key(ip_address)
    if key is not None and key in _PREFIX_GEO:
        app_logger.debug(f"Reusing geolocation from {key}::/48 for {ip_address}")
        return dict(_PREFIX_GEO[key])

    data = extract_geolocation_from_ip(ip_address)

    # Only successful lookups are cached, so a failure never poisons a whole /48.
    if data and key is not None:
        if len(_PREFIX_GEO) >= _PREFIX_GEO_MAX:
            _PREFIX_GEO.clear()
        # Reverse DNS is per-address; everything else describes the network.
        _PREFIX_GEO[key] = {**data, "reverse": None}

    return data


def fetch_blocklist_data(ip_address: str) -> dict[str, Any] | None:
    """
    Fetch blocklist data for an IP address using lcrawl API.

    Args:
        ip_address: IP address to lookup

    Returns:
        Dictionary containing blocklist information or None if lookup fails
    """
    # This is now used only for ip reputation
    try:
        api_url = "https://iprep.lcrawl.com/api/iprep/"
        params = {"cidr": ip_address}
        headers = {"Content-Type": "application/json"}
        response = requests.get(api_url, headers=headers, params=params, timeout=10)

        if response.status_code == 200:
            payload = response.json()
            if payload.get("results"):
                results = payload["results"]
                # Get the most recent result (first in list, sorted by record_added)
                most_recent = results[0]
                list_on = most_recent.get("list_on", {})

                app_logger.debug(f"Fetched blocklist data for {ip_address}")
                return list_on
    except requests.RequestException as e:
        app_logger.warning(f"Failed to fetch blocklist data for {ip_address}: {e}")
    except Exception as e:
        app_logger.error(f"Error processing blocklist data for {ip_address}: {e}")

    return None
