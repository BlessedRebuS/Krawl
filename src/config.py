#!/usr/bin/env python3

import os
import re
import sys
from dataclasses import dataclass
from dataclasses import field as dc_field
from datetime import datetime, timedelta
from pathlib import Path

import requests
import yaml

from ip_utils import parse_networks
from logger import get_app_logger

# Days of history the analyzer scores.
ANALYZER_LOOKBACK_DAYS = 30


def pruned_window(config) -> timedelta:
    """Time a pruned request stays inside the analyzer's lookback."""
    return max(
        timedelta(days=ANALYZER_LOOKBACK_DAYS) - config.retention_uninteresting,
        timedelta(days=1),
    )


# IPs/CIDRs ignored everywhere (never tracked, banned, exported, and purged on
# startup). Defaults reproduce the previous hardcoded private/loopback/
# link-local/CGNAT behaviour; operators can override via the `ignored_ips`
# config section.

DEFAULT_IGNORED_IPS = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "0.0.0.0/8",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
]

# Headers that carry the real client IP behind a proxy, checked in order.
DEFAULT_PROXY_HEADERS = ["CF-Connecting-IP", "X-Forwarded-For", "X-Real-IP"]
# One is sent as the Server header when server.server_header is not set.
DEFAULT_SERVER_HEADERS = [
    "Apache/2.4.41 (Ubuntu)",
    "nginx/1.18.0",
    "Microsoft-IIS/10.0",
    "cloudflare",
    "AmazonS3",
    "gunicorn/20.1.0",
]
# Form fields that make a POST/PUT a credential attempt.
DEFAULT_USERNAME_FIELDS = [
    "username",
    "user",
    "login",
    "email",
    "log",
    "userid",
    "account",
]
DEFAULT_PASSWORD_FIELDS = ["password", "pass", "passwd", "pwd", "passphrase"]
# Status codes the trap maze picks from when behavior.probability_error_codes hits.
DEFAULT_ERROR_CODES = [400, 401, 403, 404, 500, 502, 503]
# Points per behaviour signal toward each IP category (1-3 low ... 10-20 extreme).
SCORING_CATEGORIES = ("attacker", "good_crawler", "bad_crawler", "regular_user")
DEFAULT_SCORING_WEIGHTS = {
    "attacker": {
        "risky_http_methods": 6,
        "robots_violations": 4,
        "uneven_request_timing": 3,
        "different_user_agents": 2,
        "attack_url": 15,
    },
    "good_crawler": {
        "risky_http_methods": 1,
        "robots_violations": 0,
        "uneven_request_timing": 0,
        "different_user_agents": 0,
        "attack_url": 0,
    },
    "bad_crawler": {
        "risky_http_methods": 2,
        "robots_violations": 6,
        "uneven_request_timing": 0,
        "different_user_agents": 6,
        "attack_url": 4,
    },
    "regular_user": {
        "risky_http_methods": 0,
        "robots_violations": 0,
        "uneven_request_timing": 8,
        "different_user_agents": 3,
        "attack_url": 0,
    },
}


def _copy_default(value):
    """A dataclass default factory that hands out a fresh copy."""
    import copy

    return dc_field(default_factory=lambda: copy.deepcopy(value))


_DURATION_UNITS = {
    "h": timedelta(hours=1),
    "d": timedelta(days=1),
    "w": timedelta(weeks=1),
    "m": timedelta(days=30),
    "y": timedelta(days=365),
}
_DURATION_RE = re.compile(r"(\d+)\s*([hdwmy])?")


def parse_duration(value, default: timedelta | None) -> timedelta | None:
    """Parse '12h' / '30d' / '2w' / '6m' / '1y' (bare int = days) to a timedelta.

    Missing (None or "") returns ``default``; 0 returns None, meaning disabled;
    anything unparseable logs an error and returns ``default``.
    """
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        match = None
    else:
        match = _DURATION_RE.fullmatch(str(value).strip().lower())
    if not match:
        get_app_logger().error(f"Invalid duration {value!r}, using {default}")
        return default
    amount = int(match[1])
    if amount == 0:
        return None
    return amount * _DURATION_UNITS[match[2] or "d"]


# Applied by the export routes when max_last_seen_age is omitted; "0" is all time.
DEFAULT_EXPORT_AGE = "30d"


def parse_duration_strict(value: str | None) -> timedelta | None:
    """Parse an optional duration parameter, raising ValueError when invalid.

    Unlike ``parse_duration``, this is intended for request parameters: invalid
    user input must not silently disable a filter. Zero means no limit.
    """
    if value is None or value == "":
        return None
    normalized = str(value).strip().lower()
    if not _DURATION_RE.fullmatch(normalized):
        raise ValueError(f"Invalid duration: {value!r}")
    try:
        age = parse_duration(normalized, None)
        # The export subtracts the age from now; a cutoff before year 1 overflows.
        if age is not None:
            _ = datetime.now() - age
    except OverflowError:
        raise ValueError(f"Duration too large: {value!r}") from None
    return age


def format_duration(td: timedelta) -> str:
    """Inverse of parse_duration for display: the largest unit that divides exactly."""
    for unit in ("y", "w", "d", "h"):
        size = _DURATION_UNITS[unit]
        if td >= size and td % size == timedelta(0):
            return f"{td // size}{unit}"
    return str(td)


# Esri's dark canvas: no API key, no watermark, and a companion labels layer.
# CARTO's equivalent now requires a key. Swap via the `map:` config section.
_DEFAULT_TILE_URL = (
    "https://services.arcgisonline.com/ArcGIS/rest/services/Canvas/"
    "World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}"
)
_DEFAULT_TILE_ATTRIBUTION = (
    "&copy; Esri, HERE, Garmin, &copy; OpenStreetMap contributors"
)


@dataclass
class Config:
    """Configuration class for the deception server"""

    # Deployment mode: "standalone" (SQLite + in-memory) or "scalable" (PostgreSQL + Redis)
    mode: str = "standalone"

    # PostgreSQL settings (scalable mode)
    postgres_host: str = "localhost"
    postgres_port: int = 5432
    postgres_user: str = "krawl"
    postgres_password: str = "krawl"  # noqa: S105 — dev default, overridable via env
    postgres_database: str = "krawl"

    # Redis settings (scalable mode)
    redis_host: str = "localhost"
    redis_port: int = 6379
    redis_db: int = 0
    redis_password: str | None = None
    redis_cache_ttl: int = 600
    redis_hot_ttl: int = 30
    redis_table_ttl: int = 120

    port: int = 5000
    delay: int = 100  # milliseconds
    server_header: str = ""
    server_headers: list[str] = _copy_default(DEFAULT_SERVER_HEADERS)
    proxy_headers: list[str] = _copy_default(DEFAULT_PROXY_HEADERS)
    # IPs/CIDRs allowed to set proxy_headers; empty accepts them from anyone
    trusted_proxies: list[str] = dc_field(default_factory=list)
    credential_username_fields: list[str] = _copy_default(DEFAULT_USERNAME_FIELDS)
    credential_password_fields: list[str] = _copy_default(DEFAULT_PASSWORD_FIELDS)
    links_length_range: tuple[int, int] = (5, 15)
    links_per_page_range: tuple[int, int] = (10, 15)
    char_space: str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    max_counter: int = 10
    canary_token_url: str | None = None
    canary_token_tries: int = 10
    dashboard_secret_path: str = None
    dashboard_password: str | None = None
    dashboard_password_generated: bool = False
    dashboard_secret_path_generated: bool = False
    dashboard_cache_warmup: bool = True
    dashboard_warmup_pages: int = 10
    dashboard_warmup_aggregation: bool = False
    dashboard_top_n_min_count: int = 5
    # Maximum observed hostnames drawn for the selected root in the link map.
    dashboard_domain_map_host_limit: int = 200
    # Dashboard branding — the wordmark in the top-left corner.
    dashboard_brand_name: str = "Krawl"
    dashboard_brand_url: str | None = "https://github.com/BlessedRebuS/Krawl"
    dashboard_brand_logo: str | None = None
    dashboard_brand_show_version: bool = True
    dashboard_brand_contact: str | None = None
    probability_error_codes: int = 0  # Percentage (0-100)
    error_codes: list[int] = _copy_default(DEFAULT_ERROR_CODES)

    # Prometheus metrics
    metrics_enabled: bool = True

    # Crawl limiting settings - for legitimate vs malicious crawlers
    max_pages_limit: int = (
        250  # Max pages limit for good crawlers and regular users (and bad crawlers/attackers if infinite_pages_for_malicious is False)
    )
    infinite_pages_for_malicious: bool = True  # Infinite pages for malicious crawlers
    ban_duration_seconds: int = 600  # Ban duration in seconds for IPs exceeding limits

    # IPs/CIDRs to ignore everywhere (never tracked, banned, exported, purged
    # on startup). See DEFAULT_IGNORED_IPS.
    ignored_ips: list[str] = dc_field(default_factory=lambda: list(DEFAULT_IGNORED_IPS))

    # backup job settings
    backups_path: str = "backups"
    backups_enabled: bool = False
    backups_cron: str = "*/30 * * * *"
    # Database settings
    database_path: str = "data/krawl.db"
    database_retention_days: int = 30
    database_persist_suspicious_only: bool = False
    # Retention windows (config.yaml `retention:`), see docs/retention.md.
    # database_retention_days stays for KRAWL_DATABASE_RETENTION_DAYS back-compat.
    retention_non_suspicious: timedelta = timedelta(days=30)
    retention_recheck_suspicious: timedelta = timedelta(days=30)
    retention_reevaluate_interval: timedelta = timedelta(days=5)
    retention_uninteresting: timedelta = timedelta(days=7)
    retention_overall: timedelta | None = None

    # IPv6 settings — rotating IPv6 proxy pools burn a fresh address per
    # request, which floods ip_stats with rows that are never seen again.
    # `ignore` drops them entirely (still logged to stdout, never persisted,
    # never ban-checked); `purge_existing` also deletes the IPv6 rows already
    # in the database at the next startup.
    ipv6_ignore: bool = False
    ipv6_purge_existing: bool = False

    # Map tiles. The default provider is keyless; set map_api_key when using a
    # provider that requires one (CARTO started stamping "API KEY REQUIRED"
    # across unkeyed tiles). See config.yaml for alternative tile_url values.
    map_tile_url: str = _DEFAULT_TILE_URL
    map_tile_attribution: str = _DEFAULT_TILE_ATTRIBUTION
    map_tile_subdomains: str = "abcd"
    map_api_key: str = ""
    # Query parameter the key is sent as. Providers disagree: CARTO and Stadia
    # want `api_key`, Thunderforest `apikey`, MapTiler `key`.
    map_api_key_param: str = "api_key"

    # Enrichment: VPNDetection's VPN, Tor and proxy flags added to is_proxy
    # (opt-in). The key is optional; its VPN flag takes one.
    vpndetection_enabled: bool = False
    vpndetection_api_key: str = ""

    # Offline geolocation: read a local MMDB file instead of calling ip-api.
    # offline_mmdb_path takes a GeoLite2-City or GeoLite2-Country layout file;
    # offline_asn_mmdb_path optionally adds ASN and organisation from a
    # GeoLite2-ASN layout file.
    offline_mmdb_enabled: bool = False
    offline_mmdb_path: str = ""
    offline_asn_mmdb_path: str = ""

    # Analyzer settings
    http_risky_methods_threshold: float = 0.1
    violated_robots_threshold: float = 0.1
    uneven_request_timing_threshold: float = 0.5
    uneven_request_timing_time_window_seconds: float = 300
    user_agents_used_threshold: float = 2
    attack_urls_threshold: float = 1
    scoring_weights: dict[str, dict[str, int]] = _copy_default(DEFAULT_SCORING_WEIGHTS)

    # Attack detection: YARA rules and the response catalogue they point to.
    yara_rules_path: str = "rules"
    responses_path: str = "responses"

    # Tarpit settings - opt-in feature to slow down and confuse AI crawlers
    tarpit_enabled: bool = False
    tarpit_delay_seconds: int = 5

    # Threat-intel capture settings
    # TLSH fuzzy-hash captured payloads/files for near-duplicate variant clustering.
    # Hashing runs as the scheduled hash-payloads task (see src/tasks/).
    tlsh_enabled: bool = True
    # TLSH distance below which a payload joins an existing cluster (< = same
    # campaign family). 0 = byte-identical; 150 is the conservative default
    # (variants of a webshell typically diff < 100).
    tlsh_cluster_threshold: int = 150
    # A cluster only counts as a campaign (shown on the Threats tab) when its
    # payload was seen MORE than this many times. 1 = recurring pattern only;
    # single-shot probes never form campaigns.
    tlsh_campaign_min_events: int = 10
    # Capture the inbound HTTP Referer header on access logs (bait-chain tracking).
    referer_enabled: bool = True

    log_level: str = "INFO"

    # AI generation settings
    ai_enabled: bool = False
    ai_provider: str = "openrouter"
    ai_openai_base_url: str | None = "https://api.openai.com/v1"
    ai_api_key: str | None = None
    ai_model: str = "nvidia/nemotron-3-super-120b-a12b:free"
    # No default: the prompt is config.yaml's to own. Shipping a second copy
    # here only creates a version that silently disagrees with the file.
    ai_prompt: str = ""
    ai_timeout: int = 60
    ai_max_daily_requests: int = 0
    ai_reasoning_enabled: bool = True
    ai_reasoning_effort: str = "medium"

    # Custom page template settings
    # If `custom_template_path` is set (non-null), the custom template will be used.
    custom_template_path: str | None = None

    # Deception pages import settings
    deception_import_pages: bool = True
    # JavaScript added to every deception page without a snippet of its own.
    deception_custom_js: str = ""

    # Scheduled-task batch sizes: rows each task handles per run, the rest is
    # picked up next run. Raise when a backlog never drains; the pod's memory
    # ceiling is what bounds them (raw_request bodies are multi-KB).
    tasks_analyze_ips_batch: int = 2000
    tasks_extract_metadata_batch: int = 500
    tasks_extract_files_batch: int = 500
    tasks_hash_payloads_batch: int = 500
    # Raw requests held in memory at once inside a hash-payloads batch.
    tasks_hash_payloads_chunk: int = 50
    tasks_hash_files_batch: int = 50
    tasks_cleanup_batch: int = 1000
    tasks_retention_delete_batch: int = 10_000

    # Banlist export/import settings
    banlist_export_path: str = ""
    banlist_sources: list[str] | None = None
    banlist_refresh_interval: int = 3600

    _server_ip: str | None = None
    _server_ip_resolved: bool = False

    def resolve_server_ip(self) -> None:
        """
        Resolve the server's public IP once at startup.
        Stores the result (or None) permanently — no repeated lookups.
        """
        if self._server_ip_resolved:
            return

        try:
            ip_detection_services = [
                "https://api.ipify.org",
                "http://ident.me",
                "https://ifconfig.me",
            ]

            for service_url in ip_detection_services:
                try:
                    response = requests.get(service_url, timeout=5)
                    if response.status_code == 200:
                        ip = response.text.strip()
                        if ip:
                            self._server_ip = ip
                            self._server_ip_resolved = True
                            return
                except requests.RequestException:
                    continue

            get_app_logger().warning(
                "Could not determine server IP from external services. "
                "All IPs will be tracked (including potential server IP)."
            )
        except Exception as e:
            get_app_logger().warning(
                f"Could not determine server IP address: {e}. "
                "All IPs will be tracked (including potential server IP)."
            )

        self._server_ip_resolved = True

    def get_server_ip(self) -> str | None:
        """Get the server's public IP (resolved once at startup)."""
        return self._server_ip

    @classmethod
    def from_yaml(cls) -> "Config":
        """Create configuration from YAML file"""
        config_location = os.getenv("CONFIG_LOCATION", "config.yaml")
        config_path = Path(__file__).parent.parent / config_location

        try:
            with open(config_path) as f:
                # C loader when libyaml is present: ~10x faster than pure Python.
                loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
                data = yaml.load(f, Loader=loader)  # noqa: S506 -- a safe loader
        except FileNotFoundError:
            print(
                f"Error: Configuration file '{config_path}' not found.", file=sys.stderr
            )
            print(
                "Please create a config.yaml file or set CONFIG_LOCATION environment variable.",
                file=sys.stderr,
            )
            sys.exit(1)
        except yaml.YAMLError as e:
            print(
                f"Error: Invalid YAML in configuration file '{config_path}': {e}",
                file=sys.stderr,
            )
            sys.exit(1)

        if data is None:
            data = {}

        # Extract nested values with defaults
        mode = data.get("mode", "standalone")
        postgres_cfg = data.get("postgres", {})
        redis_cfg = data.get("redis", {})
        server = data.get("server", {})
        links = data.get("links", {})
        canary = data.get("canary", {})
        dashboard = data.get("dashboard", {})
        branding = dashboard.get("branding") or {}
        backups = data.get("backups", {})
        database = data.get("database", {})
        ipv6_cfg = data.get("ipv6", {})
        map_cfg = data.get("map", {})
        enrichment = data.get("enrichment") or {}
        behavior = data.get("behavior", {})
        analyzer = data.get("analyzer") or {}
        detection = data.get("detection") or {}
        crawl = data.get("crawl", {})
        tarpit = data.get("tarpit", {})
        logging_cfg = data.get("logging", {})
        ai = data.get("ai", {})
        metrics = data.get("metrics", {})
        deception = data.get("deception", {})
        banlist = data.get("banlist", {})
        tasks_cfg = data.get("tasks") or {}
        retention = data.get("retention") or {}
        legacy_retention = timedelta(days=int(database.get("retention_days") or 30))
        # Support legacy nested `page_template` or top-level `custom_template_path`.
        page_template = data.get("page_template", {})
        custom_template_path = data.get("custom_template_path", None)
        # If nested page_template is present and defines custom_template_path, prefer it
        if not custom_template_path and isinstance(page_template, dict):
            custom_template_path = page_template.get("custom_template_path", None)

        # Handle dashboard_secret_path - auto-generate if null/not set
        dashboard_path = dashboard.get("secret_path")
        dashboard_secret_path_generated = False
        if dashboard_path is None:
            dashboard_path = f"/{os.urandom(16).hex()}"
            dashboard_secret_path_generated = True
        else:
            # ensure the dashboard path starts with a /
            if dashboard_path[:1] != "/":
                dashboard_path = f"/{dashboard_path}"

        # Handle dashboard_password - auto-generate if null/not set
        dashboard_password = dashboard.get("password")
        dashboard_password_generated = False
        if dashboard_password is None:
            dashboard_password = os.urandom(25).hex()
            dashboard_password_generated = True

        # Validate mode
        if mode not in ("standalone", "scalable"):
            print(
                f"Error: Invalid mode '{mode}'. Must be 'standalone' or 'scalable'.",
                file=sys.stderr,
            )
            sys.exit(1)

        credentials = data.get("credentials") or {}
        proxy_headers = server.get("proxy_headers", DEFAULT_PROXY_HEADERS)
        trusted_proxies = server.get("trusted_proxies") or []
        server_headers = server.get("server_headers", DEFAULT_SERVER_HEADERS)
        username_fields = credentials.get("username_fields", DEFAULT_USERNAME_FIELDS)
        password_fields = credentials.get("password_fields", DEFAULT_PASSWORD_FIELDS)
        error_codes = behavior.get("error_codes", DEFAULT_ERROR_CODES)
        scoring_weights = analyzer.get("scoring_weights", DEFAULT_SCORING_WEIGHTS)
        _validate_settings(
            proxy_headers=proxy_headers,
            trusted_proxies=trusted_proxies,
            server_headers=server_headers,
            username_fields=username_fields,
            password_fields=password_fields,
            error_codes=error_codes,
            scoring_weights=scoring_weights,
        )

        return cls(
            mode=mode,
            postgres_host=postgres_cfg.get("host", "localhost"),
            postgres_port=postgres_cfg.get("port", 5432),
            postgres_user=postgres_cfg.get("user", "krawl"),
            postgres_password=postgres_cfg.get("password", "krawl"),
            postgres_database=postgres_cfg.get("database", "krawl"),
            redis_host=redis_cfg.get("host", "localhost"),
            redis_port=redis_cfg.get("port", 6379),
            redis_db=redis_cfg.get("db", 0),
            redis_password=redis_cfg.get("password") or None,
            redis_cache_ttl=redis_cfg.get("cache_ttl", 600),
            redis_hot_ttl=redis_cfg.get("hot_ttl", 30),
            redis_table_ttl=redis_cfg.get("table_ttl", 120),
            port=server.get("port", 5000),
            delay=server.get("delay", 100),
            server_header=server.get("server_header", ""),
            server_headers=list(server_headers),
            proxy_headers=list(proxy_headers),
            trusted_proxies=list(trusted_proxies),
            credential_username_fields=list(username_fields),
            credential_password_fields=list(password_fields),
            links_length_range=(
                links.get("min_length", 5),
                links.get("max_length", 15),
            ),
            links_per_page_range=(
                links.get("min_per_page", 10),
                links.get("max_per_page", 15),
            ),
            char_space=links.get(
                "char_space",
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            ),
            max_counter=links.get("max_counter", 10),
            canary_token_url=canary.get("token_url"),
            canary_token_tries=canary.get("token_tries", 10),
            dashboard_secret_path=dashboard_path,
            dashboard_password=dashboard_password,
            dashboard_password_generated=dashboard_password_generated,
            dashboard_secret_path_generated=dashboard_secret_path_generated,
            dashboard_cache_warmup=dashboard.get("cache_warmup", True),
            dashboard_warmup_pages=int(dashboard.get("warmup_pages", 10)),
            dashboard_warmup_aggregation=dashboard.get("warmup_aggregation", False),
            dashboard_top_n_min_count=int(dashboard.get("top_n_min_count", 5)),
            dashboard_domain_map_host_limit=max(
                1, min(2000, int(dashboard.get("domain_map_host_limit", 200)))
            ),
            dashboard_brand_name=branding.get("name") or "Krawl",
            dashboard_brand_url=(
                branding["url"]
                if "url" in branding
                else "https://github.com/BlessedRebuS/Krawl"
            ),
            dashboard_brand_logo=branding.get("logo"),
            dashboard_brand_show_version=branding.get("show_version", True),
            dashboard_brand_contact=branding.get("contact"),
            metrics_enabled=metrics.get("enabled", True),
            probability_error_codes=behavior.get("probability_error_codes", 0),
            error_codes=list(error_codes),
            backups_path=backups.get("path", "backups"),
            backups_enabled=backups.get("enabled", False),
            backups_cron=backups.get("cron", "*/30 * * * *"),
            database_path=database.get("path", "data/krawl.db"),
            database_retention_days=database.get("retention_days", 30),
            database_persist_suspicious_only=database.get(
                "persist_suspicious_only", False
            ),
            retention_non_suspicious=parse_duration(
                retention.get("non-suspicious"), legacy_retention
            )
            or legacy_retention,
            retention_recheck_suspicious=parse_duration(
                retention.get("recheck-suspicious"), legacy_retention
            )
            or legacy_retention,
            retention_reevaluate_interval=parse_duration(
                retention.get("re-evaluate-interval"), timedelta(days=5)
            )
            or timedelta(days=5),
            retention_uninteresting=parse_duration(
                retention.get("uninteresting"), timedelta(days=7)
            )
            or timedelta(days=7),
            retention_overall=parse_duration(retention.get("overall"), None),
            ipv6_ignore=ipv6_cfg.get("ignore", False),
            ipv6_purge_existing=ipv6_cfg.get("purge_existing", False),
            map_tile_url=map_cfg.get("tile_url") or _DEFAULT_TILE_URL,
            map_tile_attribution=(
                map_cfg.get("attribution") or _DEFAULT_TILE_ATTRIBUTION
            ),
            map_tile_subdomains=map_cfg.get("subdomains", "abcd"),
            map_api_key=map_cfg.get("api_key", ""),
            map_api_key_param=map_cfg.get("api_key_param") or "api_key",
            vpndetection_enabled=bool(enrichment.get("vpndetection_enabled", False)),
            vpndetection_api_key=enrichment.get("vpndetection_api_key") or "",
            offline_mmdb_enabled=bool(enrichment.get("offline_mmdb_enabled", False)),
            offline_mmdb_path=str(enrichment.get("offline_mmdb_path") or ""),
            offline_asn_mmdb_path=str(enrichment.get("offline_asn_mmdb_path") or ""),
            http_risky_methods_threshold=analyzer.get(
                "http_risky_methods_threshold", 0.1
            ),
            violated_robots_threshold=analyzer.get("violated_robots_threshold", 0.1),
            uneven_request_timing_threshold=analyzer.get(
                "uneven_request_timing_threshold", 0.5
            ),  # coefficient of variation
            uneven_request_timing_time_window_seconds=analyzer.get(
                "uneven_request_timing_time_window_seconds", 300
            ),
            user_agents_used_threshold=analyzer.get("user_agents_used_threshold", 2),
            attack_urls_threshold=analyzer.get("attack_urls_threshold", 1),
            scoring_weights={k: dict(v) for k, v in scoring_weights.items()},
            yara_rules_path=detection.get("yara_rules_path", "rules"),
            responses_path=detection.get("responses_path", "responses"),
            tlsh_enabled=analyzer.get("tlsh_enabled", True),
            tlsh_cluster_threshold=analyzer.get("tlsh_cluster_threshold", 150),
            tlsh_campaign_min_events=analyzer.get("tlsh_campaign_min_events", 10),
            referer_enabled=analyzer.get("referer_enabled", True),
            infinite_pages_for_malicious=crawl.get(
                "infinite_pages_for_malicious", True
            ),
            max_pages_limit=crawl.get("max_pages_limit", 250),
            ban_duration_seconds=crawl.get("ban_duration_seconds", 600),
            ignored_ips=data.get("ignored_ips") or list(DEFAULT_IGNORED_IPS),
            tarpit_enabled=tarpit.get("enabled", False),
            tarpit_delay_seconds=tarpit.get("delay_seconds", 5),
            log_level=os.getenv(
                "KRAWL_LOG_LEVEL", logging_cfg.get("level", "INFO")
            ).upper(),
            ai_enabled=ai.get("enabled", False),
            ai_provider=ai.get("provider", "openrouter").lower(),
            ai_openai_base_url=ai.get("openai_base_url", "https://api.openai.com/v1"),
            ai_api_key=ai.get("api_key"),
            ai_model=ai.get("model", "nvidia/nemotron-3-super-120b-a12b:free"),
            ai_reasoning_enabled=ai.get("reasoning", {}).get("enabled", True),
            ai_reasoning_effort=ai.get("reasoning", {}).get("effort", "medium"),
            ai_prompt=ai.get("prompt", ""),
            ai_timeout=ai.get("timeout", 60),
            ai_max_daily_requests=ai.get("max_daily_requests", 0),
            deception_import_pages=deception.get("import_pages", True),
            deception_custom_js=str(deception.get("custom_js") or ""),
            custom_template_path=custom_template_path,
            banlist_export_path=banlist.get("export_path", ""),
            banlist_sources=banlist.get("sources") or None,
            banlist_refresh_interval=banlist.get("refresh_interval", 3600),
            tasks_analyze_ips_batch=int(tasks_cfg.get("analyze_ips_batch", 2000)),
            tasks_extract_metadata_batch=int(
                tasks_cfg.get("extract_metadata_batch", 500)
            ),
            tasks_extract_files_batch=int(tasks_cfg.get("extract_files_batch", 500)),
            tasks_hash_payloads_batch=int(tasks_cfg.get("hash_payloads_batch", 500)),
            tasks_hash_payloads_chunk=int(tasks_cfg.get("hash_payloads_chunk", 50)),
            tasks_hash_files_batch=int(tasks_cfg.get("hash_files_batch", 50)),
            tasks_cleanup_batch=int(tasks_cfg.get("cleanup_batch", 1000)),
            tasks_retention_delete_batch=int(
                tasks_cfg.get("retention_delete_batch", 10_000)
            ),
        )


def _validate_settings(**settings) -> None:
    """Exit on settings that would silently disable capture, IP detection or scoring."""

    def fail(problem: str):
        print(f"Error: {problem}", file=sys.stderr)
        sys.exit(1)

    def string_list(value) -> bool:
        return isinstance(value, list) and all(
            isinstance(item, str) and item for item in value
        )

    for key, where in (
        ("proxy_headers", "server.proxy_headers"),
        ("server_headers", "server.server_headers"),
        ("username_fields", "credentials.username_fields"),
        ("password_fields", "credentials.password_fields"),
    ):
        if not string_list(settings[key]) or not settings[key]:
            fail(f"{where} must be a non-empty list of strings")
    # A typo here must not silently fall back to trusting everyone, or no one.
    try:
        if not string_list(settings["trusted_proxies"]):
            raise ValueError("not a list of strings")
        parse_networks(tuple(settings["trusted_proxies"]))
    except ValueError as e:
        fail(f"server.trusted_proxies must be a list of IPs or CIDRs: {e}")
    codes = settings["error_codes"]
    if not isinstance(codes, list) or not all(
        type(code) is int and 100 <= code <= 599 for code in codes
    ):
        fail("behavior.error_codes must be a list of HTTP status codes (100-599)")
    weights = settings["scoring_weights"]
    if not isinstance(weights, dict) or set(SCORING_CATEGORIES) - set(weights):
        fail("analyzer.scoring_weights must define " + ", ".join(SCORING_CATEGORIES))
    for category in SCORING_CATEGORIES:
        if not isinstance(weights[category], dict) or not all(
            isinstance(v, (int, float)) for v in weights[category].values()
        ):
            fail(f"analyzer.scoring_weights.{category} must map signals to numbers")


def __get_env_from_config(config: str) -> str:

    env = config.upper().replace(".", "_").replace("-", "__").replace(" ", "_")

    return f"KRAWL_{env}"


def override_config_from_env(config: Config = None):
    """Initialize configuration from environment variables"""

    for field in config.__dataclass_fields__:
        env_var = __get_env_from_config(field)
        if env_var in os.environ:
            get_app_logger().info(
                f"Overriding config '{field}' from environment variable '{env_var}'"
            )
            try:
                field_type = config.__dataclass_fields__[field].type
                env_value = os.environ[env_var]
                # If password is overridden, it's no longer auto-generated
                if field == "dashboard_password":
                    config.dashboard_password_generated = False
                if field_type is int:
                    parsed_value = int(env_value)
                    if field == "dashboard_domain_map_host_limit":
                        parsed_value = max(1, min(2000, parsed_value))
                    setattr(config, field, parsed_value)
                elif field_type is float:
                    setattr(config, field, float(env_value))
                elif field_type is bool:
                    # Handle boolean values (case-insensitive: true/false, yes/no, 1/0)
                    setattr(config, field, env_value.lower() in ("true", "yes", "1"))
                elif field_type == tuple[int, int]:
                    parts = env_value.split(",")
                    if len(parts) == 2:
                        setattr(config, field, (int(parts[0]), int(parts[1])))
                elif field_type in (list[str], list[str] | None):
                    setattr(
                        config,
                        field,
                        [p.strip() for p in env_value.split(",") if p.strip()],
                    )
                elif field_type == list[int]:
                    setattr(
                        config,
                        field,
                        [int(p) for p in env_value.split(",") if p.strip()],
                    )
                elif field_type is timedelta:
                    current = getattr(config, field)
                    setattr(
                        config, field, parse_duration(env_value, current) or current
                    )
                elif field_type == (timedelta | None):
                    if env_value.strip() in ("", "0"):
                        setattr(config, field, None)
                    else:
                        setattr(
                            config,
                            field,
                            parse_duration(env_value, getattr(config, field)),
                        )
                else:
                    # Treat empty strings as None for Optional fields (e.g. passwords)
                    setattr(config, field, env_value if env_value else None)
            except Exception as e:
                get_app_logger().error(
                    f"Error overriding config '{field}' from environment variable '{env_var}': {e}"
                )

    # Env overrides must not empty the settings from_yaml already validated.
    _validate_settings(
        proxy_headers=config.proxy_headers,
        trusted_proxies=config.trusted_proxies,
        server_headers=config.server_headers,
        username_fields=config.credential_username_fields,
        password_fields=config.credential_password_fields,
        error_codes=config.error_codes,
        scoring_weights=config.scoring_weights,
    )

    # KRAWL_DATABASE_RETENTION_DAYS predates the retention: section; it still
    # drives the two windows it always did, unless their own env var is set
    # (an empty or invalid value failed its override above and is ignored).
    legacy_env = os.environ.get(__get_env_from_config("database_retention_days"), "")
    if legacy_env.strip().isdigit():
        for name in ("retention_non_suspicious", "retention_recheck_suspicious"):
            if __get_env_from_config(name) not in os.environ:
                setattr(config, name, timedelta(days=config.database_retention_days))


_config_instance = None


def get_config() -> Config:
    """Get the singleton Config instance"""
    global _config_instance
    if _config_instance is None:
        _config_instance = Config.from_yaml()

        override_config_from_env(_config_instance)

    return _config_instance
