"""IP-centric queries.

Enrichment, categorization, reevaluation flags, ban state/overrides,
IP tracking, and attacker / all-IP pagination over the ip_stats,
category_history, and tracked_ips tables.
"""

from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import and_, func, literal, or_, text, tuple_

from config import get_config, pruned_window
from dashboard_cache import pagination
from logger import get_app_logger
from models import (
    LIVE_ATTACKERS_WHERE,
    CategoryHistory,
    CredentialAttempt,
    IpStats,
    TrackedIp,
)
from sanitizer import sanitize_ip

if TYPE_CHECKING:
    from database.core import DatabaseManager

applogger = get_app_logger()

# Mirror of MAX_BAN_EXPONENT in database/core.py (2 ** 10). Used only as a
# coarse lower-bound to bound the timed-out candidate scan.
_MAX_BAN_MULTIPLIER = 1024

# How long after its last request an IP is still worth a VPNDetection lookup.
VPN_CHECK_WINDOW = timedelta(hours=1)


def _publish_ban_change(sanitized_ip: str, banned: bool) -> None:
    """Make a manual ban/unban visible to the two caches in front of the query.

    Both were being skipped here, so a force-ban from the dashboard did nothing
    until the cached "not banned" answer expired.
    """
    from dashboard_cache import delete_cached_short

    delete_cached_short(f"ban:{sanitized_ip}")
    if banned:
        import ban_cache

        ban_cache.add(sanitized_ip)


def pruned_estimate(
    current: int,
    previous: int,
    since: datetime | None,
    now: datetime,
    window: timedelta,
) -> int:
    """Pruned requests still inside the window, assuming a steady rate across the
    two counter periods. An idle IP's burst can count for up to one extra window."""
    if since is None:
        return 0
    age = (now - since) / window
    if age < 1:
        return round(current + previous * (1 - age))
    if age < 2:
        return round(current * (2 - age))
    return 0


class IpStatsRepo:
    """Queries and mutations centered on the ip_stats table."""

    def __init__(self, db: "DatabaseManager") -> None:
        self._db = db

    def is_banned_ip(self, ip: str, ban_duration_seconds: int) -> bool:
        """
        Check if an IP is currently banned.

        Args:
            ip: Client IP address
            ban_duration_seconds: Base ban duration in seconds

        Returns:
            True if the IP is currently banned
        """
        session = self._db.session
        try:
            sanitized_ip = sanitize_ip(ip)
            row = (
                session.query(
                    IpStats.ban_timestamp,
                    IpStats.ban_multiplier,
                    IpStats.page_visit_count,
                )
                .filter(IpStats.ip == sanitized_ip)
                .first()
            )

            if not row or row.ban_timestamp is None:
                return False

            effective_duration = ban_duration_seconds * (row.ban_multiplier or 1)
            elapsed = (datetime.now() - row.ban_timestamp).total_seconds()

            if elapsed > effective_duration:
                # Ban expired — reset count for next cycle
                ip_stats = (
                    session.query(IpStats).filter(IpStats.ip == sanitized_ip).first()
                )
                ip_stats.page_visit_count = 0
                ip_stats.ban_timestamp = None
                session.commit()
                return False

            return True

        except Exception as e:
            applogger.error(f"Error checking ban status for {ip}: {e}")
            return False
        finally:
            self._db.close_session()

    def get_ban_info(self, ip: str, ban_duration_seconds: int) -> dict:
        """
        Get detailed ban information for an IP.

        In scalable mode, results are cached in Redis with a short TTL (30s)
        to avoid hitting the database on every incoming request.

        Args:
            ip: Client IP address
            ban_duration_seconds: Base ban duration in seconds

        Returns:
            Dictionary with ban status details
        """
        from dashboard_cache import get_cached_short, set_cached_short

        sanitized_ip = sanitize_ip(ip)

        # Check Redis short-TTL cache first (scalable mode only)
        cached = get_cached_short(f"ban:{sanitized_ip}")
        if cached is not None:
            return cached

        session = self._db.session
        try:
            # Only fetch the 4 columns needed for ban check (not all 30+)
            row = (
                session.query(
                    IpStats.ban_timestamp,
                    IpStats.total_violations,
                    IpStats.ban_multiplier,
                    IpStats.ban_override,
                    IpStats.timeout_exempt,
                )
                .filter(IpStats.ip == sanitized_ip)
                .first()
            )

            if not row:
                result = {
                    "is_banned": False,
                    "violations": 0,
                    "ban_multiplier": 1,
                    "remaining_ban_seconds": 0,
                }
                set_cached_short(f"ban:{sanitized_ip}", result)
                return result

            (
                ban_timestamp,
                violations_raw,
                multiplier_raw,
                ban_override,
                timeout_exempt,
            ) = row
            violations = violations_raw or 0
            multiplier = multiplier_raw or 1

            # Honour manual ban/unban overrides
            if ban_override is True:
                result = {
                    "is_banned": True,
                    "violations": violations,
                    "ban_multiplier": multiplier,
                    "remaining_ban_seconds": ban_duration_seconds,
                }
                set_cached_short(
                    f"ban:{sanitized_ip}", result, ttl=ban_duration_seconds
                )
                return result
            if ban_override is False:
                result = {
                    "is_banned": False,
                    "violations": violations,
                    "ban_multiplier": multiplier,
                    "remaining_ban_seconds": 0,
                }
                set_cached_short(f"ban:{sanitized_ip}", result)
                return result

            if timeout_exempt:
                result = {
                    "is_banned": False,
                    "violations": violations,
                    "ban_multiplier": multiplier,
                    "remaining_ban_seconds": 0,
                }
                set_cached_short(f"ban:{sanitized_ip}", result)
                return result

            if ban_timestamp is None:
                result = {
                    "is_banned": False,
                    "violations": violations,
                    "ban_multiplier": multiplier,
                    "remaining_ban_seconds": 0,
                }
                set_cached_short(f"ban:{sanitized_ip}", result)
                return result

            effective_duration = ban_duration_seconds * multiplier
            elapsed = (datetime.now() - ban_timestamp).total_seconds()
            remaining = max(0, effective_duration - elapsed)

            result = {
                "is_banned": remaining > 0,
                "violations": violations,
                "ban_multiplier": multiplier,
                "effective_ban_duration_seconds": effective_duration,
                "remaining_ban_seconds": remaining,
            }
            # Cache banned IPs for the remaining ban duration (no need to re-check
            # until the ban expires). Not-banned IPs use the default short TTL.
            cache_ttl = max(int(remaining), 1) if remaining > 0 else None
            set_cached_short(f"ban:{sanitized_ip}", result, ttl=cache_ttl)
            return result

        except Exception as e:
            applogger.error(f"Error getting ban info for {ip}: {e}")
            return {
                "is_banned": False,
                "violations": 0,
                "ban_multiplier": 1,
                "remaining_ban_seconds": 0,
            }
        finally:
            self._db.close_session()

    def set_ban_override(self, ip: str, override: bool | None) -> bool:
        """
        Set ban override for an IP.
        override=True: force into banlist
        override=False: force remove from banlist
        override=None: reset to automatic (category-based)

        Returns True if the IP exists and was updated.
        """
        session = self._db.session
        sanitized_ip = sanitize_ip(ip)
        ip_stats = session.query(IpStats).filter(IpStats.ip == sanitized_ip).first()
        if not ip_stats:
            return False

        ip_stats.ban_override = override
        try:
            session.commit()
            _publish_ban_change(sanitized_ip, banned=override is True)
            # IP Insight reads ban state through this cache; drop it so the
            # page reloaded after the action shows the new state.
            from dashboard_cache import delete_cached_short

            delete_cached_short(f"ipstats:{sanitized_ip}")
            return True
        except Exception as e:
            session.rollback()
            applogger.error(f"Error setting ban override for {sanitized_ip}: {e}")
            return False
        finally:
            self._db.close_session()

    def force_ban(self, ip: str) -> bool:
        """
        Force-ban an IP that may not exist in ip_stats yet.
        Creates a minimal entry if needed.
        """
        session = self._db.session
        sanitized_ip = sanitize_ip(ip)
        ip_stats = session.query(IpStats).filter(IpStats.ip == sanitized_ip).first()
        if not ip_stats:
            ip_stats = IpStats(
                ip=sanitized_ip,
                total_requests=0,
                first_seen=datetime.now(),
                last_seen=datetime.now(),
            )
            session.add(ip_stats)

        ip_stats.ban_override = True
        try:
            session.commit()
            _publish_ban_change(sanitized_ip, banned=True)
            return True
        except Exception as e:
            session.rollback()
            applogger.error(f"Error force-banning {sanitized_ip}: {e}")
            return False
        finally:
            self._db.close_session()

    def set_timeout_exempt(self, ip: str, exempt: bool) -> bool:
        """
        Exempt an IP from (or re-enable) the automatic time-ban.
        exempt=True: the rate-limit 429 is not enforced for this IP.
        exempt=False: reset to automatic timeout behaviour.

        Returns True if the IP exists and was updated.
        """
        from dashboard_cache import delete_cached_short

        session = self._db.session
        sanitized_ip = sanitize_ip(ip)
        ip_stats = session.query(IpStats).filter(IpStats.ip == sanitized_ip).first()
        if not ip_stats:
            return False

        ip_stats.timeout_exempt = exempt
        try:
            session.commit()
            delete_cached_short(f"ban:{sanitized_ip}")
            return True
        except Exception as e:
            session.rollback()
            applogger.error(f"Error setting timeout_exempt for {sanitized_ip}: {e}")
            return False
        finally:
            self._db.close_session()

    def get_ban_overrides_paginated(
        self,
        page: int = 1,
        page_size: int = 25,
    ) -> dict[str, Any]:
        """Get all IPs with a non-null ban_override, paginated."""
        session = self._db.session
        try:
            base_query = session.query(IpStats).filter(IpStats.ban_override.isnot(None))
            total = (
                session.query(func.count(IpStats.ip))
                .filter(IpStats.ban_override.isnot(None))
                .scalar()
                or 0
            )

            results = (
                base_query.order_by(IpStats.last_seen.desc())
                .offset((page - 1) * page_size)
                .limit(page_size)
                .all()
            )

            overrides = []
            for r in results:
                overrides.append(
                    {
                        "ip": r.ip,
                        "ban_override": r.ban_override,
                        "category": r.category,
                        "total_requests": r.total_requests,
                        "country_code": r.country_code,
                        "city": r.city,
                        "last_seen": r.last_seen.isoformat() if r.last_seen else None,
                    }
                )

            return {
                "overrides": overrides,
                "pagination": pagination(page, page_size, total),
            }
        finally:
            self._db.close_session()

    def update_ip_stats_analysis(
        self,
        ip: str,
        analyzed_metrics: dict[str, object],
        category: str,
        category_scores: dict[str, int],
        last_analysis: datetime,
    ) -> None:
        """
        Update IP statistics (ip is already persisted).
        Records category change in history if category has changed.

        Args:
            ip: IP address to update
            analyzed_metrics: metric values analyzed be the analyzer
            category: inferred category
            category_scores: inferred category scores
            last_analysis: timestamp of last analysis

        """
        applogger.debug(
            f"Analyzed metrics {analyzed_metrics}, category {category}, category scores {category_scores}, last analysis {last_analysis}"
        )

        session = self._db.session
        sanitized_ip = sanitize_ip(ip)
        ip_stats = session.query(IpStats).filter(IpStats.ip == sanitized_ip).first()

        if not ip_stats:
            applogger.warning(
                f"No IpStats record found for {sanitized_ip}, creating one."
            )
            now = datetime.now()
            ip_stats = IpStats(
                ip=sanitized_ip, total_requests=0, first_seen=now, last_seen=now
            )
            session.add(ip_stats)

        # Check if category has changed and record it
        old_category = ip_stats.category
        if old_category != category:
            self._record_category_change(
                sanitized_ip, old_category, category, last_analysis
            )
            applogger.info(f"IP: {ip} category has been updated to {category}")

        ip_stats.analyzed_metrics = analyzed_metrics
        ip_stats.category = category
        ip_stats.category_scores = category_scores
        ip_stats.last_analysis = last_analysis
        ip_stats.need_reevaluation = False

        try:
            session.commit()
        except Exception as e:
            session.rollback()
            applogger.error(f"Error updating IP stats analysis: {e}")
        finally:
            self._db.close_session()

    def get_pruned_state(self, ip: str) -> tuple[int, list[str]]:
        """Pruned requests still inside the analyzer window, and the IP's last
        analysed user agents. Reads the database, so never a cached value."""
        session = self._db.session
        try:
            row = (
                session.query(
                    IpStats.pruned_requests,
                    IpStats.pruned_previous,
                    IpStats.pruned_since,
                    IpStats.analyzed_metrics,
                )
                .filter(IpStats.ip == sanitize_ip(ip))
                .first()
            )
            if row is None:
                return 0, []
            estimate = pruned_estimate(
                row.pruned_requests,
                row.pruned_previous,
                row.pruned_since,
                datetime.now(),
                pruned_window(get_config()),
            )
            previous = (row.analyzed_metrics or {}).get("different_user_agents")
            return estimate, list(previous or [])
        finally:
            self._db.close_session()

    def mark_analysed(self, ip: str, when: datetime) -> None:
        """Clear the reevaluation flag without changing the category.

        For IPs with no access logs left in the analysis window: there is
        nothing to score, but the flag has to clear or the IP is re-read on
        every run forever.
        """
        session = self._db.session
        try:
            session.query(IpStats).filter(IpStats.ip == sanitize_ip(ip)).update(
                {IpStats.last_analysis: when, IpStats.need_reevaluation: False},
                synchronize_session=False,
            )
            session.commit()
        except Exception as e:
            session.rollback()
            applogger.error(f"Error marking {ip} analysed: {e}")
        finally:
            self._db.close_session()

    def _record_category_change(
        self,
        ip: str,
        old_category: str | None,
        new_category: str,
        timestamp: datetime,
    ) -> None:
        """
        Internal method to record category changes in history.
        Records all category changes including initial categorization.

        Args:
            ip: IP address
            old_category: Previous category (None if first categorization)
            new_category: New category
            timestamp: When the change occurred
        """
        session = self._db.session
        history_entry = CategoryHistory(
            ip=ip,
            old_category=old_category,
            new_category=new_category,
            timestamp=timestamp,
        )
        session.add(history_entry)

    def get_category_history(self, ip: str) -> list[dict[str, Any]]:
        """
        Retrieve category change history for a specific IP.

        Args:
            ip: IP address to get history for

        Returns:
            List of category change records ordered by timestamp
        """
        session = self._db.session
        try:
            sanitized_ip = sanitize_ip(ip)
            history = (
                session.query(CategoryHistory)
                .filter(CategoryHistory.ip == sanitized_ip)
                .order_by(CategoryHistory.timestamp.asc())
                .all()
            )

            return [
                {
                    "old_category": h.old_category,
                    "new_category": h.new_category,
                    "timestamp": h.timestamp.isoformat(),
                }
                for h in history
            ]
        finally:
            self._db.close_session()

    def update_ip_rep_infos(
        self,
        ip: str,
        country_code: str,
        asn: str,
        asn_org: str,
        list_on: dict[str, str],
        city: str | None = None,
        latitude: float | None = None,
        longitude: float | None = None,
        country: str | None = None,
        region: str | None = None,
        region_name: str | None = None,
        timezone: str | None = None,
        isp: str | None = None,
        reverse: str | None = None,
        is_proxy: bool | None = None,
        is_hosting: bool | None = None,
    ) -> None:
        """
        Update IP rep stats

        Args:
            ip: IP address
            country_code: IP address country code
            asn: IP address ASN
            asn_org: IP address ASN ORG
            list_on: public lists containing the IP address
            city: City name (optional)
            latitude: Latitude coordinate (optional)
            longitude: Longitude coordinate (optional)
            country: Full country name (optional)
            region: Region code (optional)
            region_name: Region name (optional)
            timezone: Timezone (optional)
            isp: Internet Service Provider (optional)
            reverse: Reverse DNS lookup (optional)
            is_proxy: Whether IP is a proxy (optional)
            is_hosting: Whether IP is a hosting provider (optional)

        """
        session = self._db.session
        try:
            sanitized_ip = sanitize_ip(ip)
            ip_stats = session.query(IpStats).filter(IpStats.ip == sanitized_ip).first()
            if ip_stats:
                # VPNDetection's verdict outranks ip-api's: a flag it set is
                # not reset by a geolocation write that lands afterwards.
                if ip_stats.vpn_checked and ip_stats.is_proxy:
                    is_proxy = True
                    list_on = {**list_on, "is_proxy": True}
                ip_stats.country_code = country_code
                ip_stats.asn = asn
                ip_stats.asn_org = asn_org
                ip_stats.list_on = list_on
                if city:
                    ip_stats.city = city
                if latitude is not None:
                    ip_stats.latitude = latitude
                if longitude is not None:
                    ip_stats.longitude = longitude
                if country:
                    ip_stats.country = country
                if region:
                    ip_stats.region = region
                if region_name:
                    ip_stats.region_name = region_name
                if timezone:
                    ip_stats.timezone = timezone
                if isp:
                    ip_stats.isp = isp
                if reverse:
                    ip_stats.reverse = reverse
                if is_proxy is not None:
                    ip_stats.is_proxy = is_proxy
                if is_hosting is not None:
                    ip_stats.is_hosting = is_hosting
                session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            self._db.close_session()

    def get_unenriched_ips(
        self, limit: int = 100, country_only_ok: bool = False
    ) -> list[str]:
        """
        Get IPs that still have no geolocation, newest activity first.

        Coordinates are the only completeness test: they are the one field the
        provider always returns on success, and they are what the dashboard map
        needs. City in particular is legitimately empty for many datacenter and
        hosting ranges — including it here meant a successfully enriched row kept
        matching this filter forever, and since the batch is capped, those rows
        monopolised every run and newly seen IPs were never enriched at all.

        Ordering by last_seen keeps the batch pointed at currently active IPs
        rather than whatever the database happens to return first.

        Args:
            limit: Maximum number of IPs to return

        Returns:
            List of IP addresses without geolocation data

            country_only_ok also counts a row with a country but no
            coordinates as enriched, for offline MMDB files that carry no
            coordinates (GeoLite2-Country layout) or lookups that return
            only an ASN.
        """
        missing = or_(
            IpStats.latitude.is_(None),
            IpStats.longitude.is_(None),
        )
        if country_only_ok:
            missing = and_(
                missing,
                IpStats.country_code.is_(None),
                IpStats.country.is_(None),
                IpStats.asn.is_(None),
            )
        session = self._db.session
        try:
            ips = (
                session.query(IpStats.ip)
                .filter(missing)
                .order_by(IpStats.last_seen.desc())
                .limit(limit)
                .all()
            )
            return [ip[0] for ip in ips]
        finally:
            self._db.close_session()

    def get_ips_needing_vpn_check(self, limit: int = 50) -> list[str]:
        """
        IPv4 addresses VPNDetection has not answered for yet, newest activity first.

        Only IPs seen within VPN_CHECK_WINDOW count. That keeps the history out
        (turning the feature on does not backfill the whole table) and bounds
        the retries: an IP whose lookups keep failing drops out once it goes
        quiet, and comes back if it is seen again.

        IPv6 is left out: the verdict is per address, and one /48 can hold
        tens of thousands of them.
        """
        session = self._db.session
        try:
            ips = (
                session.query(IpStats.ip)
                .filter(
                    IpStats.vpn_checked.is_(None),
                    IpStats.last_seen >= datetime.now() - VPN_CHECK_WINDOW,
                    ~IpStats.ip.contains(":"),
                )
                .order_by(IpStats.last_seen.desc())
                .limit(limit)
                .all()
            )
            return [ip[0] for ip in ips]
        finally:
            self._db.close_session()

    def set_vpn_check(self, ip: str, flagged: bool) -> None:
        """Record VPNDetection's answer; it only ever sets is_proxy, never clears it."""
        session = self._db.session
        try:
            ip_stats = (
                session.query(IpStats).filter(IpStats.ip == sanitize_ip(ip)).first()
            )
            if ip_stats:
                ip_stats.vpn_checked = datetime.now()
                if flagged:
                    ip_stats.is_proxy = True
                    ip_stats.list_on = {**(ip_stats.list_on or {}), "is_proxy": True}
                session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            self._db.close_session()

    def get_ips_needing_reevaluation(self, limit: int | None = None) -> list[str]:
        """
        Get IP addresses that need evaluation, most deserving first.

        Includes IPs never analysed at all (last_analysis IS NULL) — that is
        what keeps newly seen addresses from staying uncategorised — as well as
        those explicitly flagged.

        Ordering matters as much as the filter. The caller can only afford a
        fixed number per run, and it used to take them with
        `sorted(ips)[:MAX]` — lexicographically, so with a backlog larger than
        one batch the same low addresses were re-picked every minute and the
        tail of the address space was never analysed at all.

        Ordering by last_analysis (nulls first) is self-rotating instead:
        analysing an IP stamps it with the current time, which sends it to the
        back of the queue, so nothing can starve. last_seen breaks ties toward
        the addresses that are still active.

        `limit` is applied in SQL. Without it this returned every matching row
        — millions of addresses after a flood — just for the caller to discard
        all but a couple of thousand.
        """
        session = self._db.session
        try:
            query = (
                session.query(IpStats.ip)
                .filter(
                    or_(
                        IpStats.need_reevaluation,
                        IpStats.last_analysis.is_(None),
                    )
                )
                .order_by(
                    # `IS NULL DESC` rather than NULLS FIRST: works on both
                    # SQLite and PostgreSQL without a dialect branch.
                    IpStats.last_analysis.is_(None).desc(),
                    IpStats.last_analysis.asc(),
                    IpStats.last_seen.desc(),
                )
            )
            if limit is not None:
                query = query.limit(limit)
            return [ip[0] for ip in query.all()]
        finally:
            self._db.close_session()

    def flag_stale_ips_for_reevaluation(self) -> int:
        """
        Flag IPs for reevaluation where:
        - last_seen is within retention.non-suspicious
        - last_analysis is older than retention.re-evaluate-interval

        Returns:
            Number of IPs flagged for reevaluation
        """
        from config import get_config

        session = self._db.session
        try:
            now = datetime.now()
            config = get_config()
            last_seen_cutoff = now - config.retention_non_suspicious
            last_analysis_cutoff = now - config.retention_reevaluate_interval

            count = (
                session.query(IpStats)
                .filter(
                    IpStats.last_seen >= last_seen_cutoff,
                    IpStats.last_analysis <= last_analysis_cutoff,
                    # `not <column>` is Python truthiness: it collapsed to False,
                    # so this update matched nothing and never flagged an IP.
                    IpStats.need_reevaluation.isnot(True),
                    IpStats.manual_category.isnot(True),
                )
                .update(
                    {IpStats.need_reevaluation: True},
                    synchronize_session=False,
                )
            )
            session.commit()
            return count
        except Exception:
            session.rollback()
            raise
        finally:
            self._db.close_session()

    def flag_all_ips_for_reevaluation(self) -> int:
        """
        Flag ALL IPs for reevaluation, regardless of staleness.
        Skips IPs that have a manual category set.

        Returns:
            Number of IPs flagged for reevaluation
        """
        session = self._db.session
        try:
            count = (
                session.query(IpStats)
                .filter(
                    IpStats.need_reevaluation.isnot(True),
                    IpStats.manual_category.isnot(True),
                )
                .update(
                    {IpStats.need_reevaluation: True},
                    synchronize_session=False,
                )
            )
            session.commit()
            return count
        except Exception:
            session.rollback()
            raise
        finally:
            self._db.close_session()

    def get_ip_stats(self, limit: int = 100) -> list[dict[str, Any]]:
        """
        Retrieve IP statistics ordered by total requests.

        Args:
            limit: Maximum number of records to return

        Returns:
            List of IP stats dictionaries
        """
        session = self._db.session
        try:
            stats = (
                session.query(IpStats)
                .order_by(IpStats.total_requests.desc())
                .limit(limit)
                .all()
            )

            return [
                {
                    "ip": s.ip,
                    "total_requests": s.total_requests,
                    "first_seen": s.first_seen.isoformat() if s.first_seen else None,
                    "last_seen": s.last_seen.isoformat() if s.last_seen else None,
                    "country_code": s.country_code,
                    "city": s.city,
                    "asn": s.asn,
                    "asn_org": s.asn_org,
                    "reputation_score": s.reputation_score,
                    "reputation_source": s.reputation_source,
                    "analyzed_metrics": s.analyzed_metrics,
                    "category": s.category,
                    "manual_category": s.manual_category,
                    "last_analysis": (
                        s.last_analysis.isoformat() if s.last_analysis else None
                    ),
                }
                for s in stats
            ]
        finally:
            self._db.close_session()

    def get_ip_stats_by_ip(self, ip: str) -> dict[str, Any] | None:
        """
        Retrieve IP statistics for a specific IP address.

        In scalable mode, results are cached in Redis with a short TTL (30s)
        to reduce DB load for repeated lookups (e.g. IP category checks on every request).

        Args:
            ip: The IP address to look up

        Returns:
            Dictionary with IP stats or None if not found
        """
        from dashboard_cache import get_cached_short, set_cached_short

        safe_ip = sanitize_ip(ip)

        # Check Redis short-TTL cache first (scalable mode only)
        cached = get_cached_short(f"ipstats:{safe_ip}")
        if cached is not None:
            return cached if cached != "__none__" else None

        session = self._db.session
        try:
            stat = session.query(IpStats).filter(IpStats.ip == safe_ip).first()

            if not stat:
                set_cached_short(f"ipstats:{safe_ip}", "__none__")
                return None

            # Get category history for this IP
            category_history = self.get_category_history(ip)

            result = {
                "ip": stat.ip,
                "total_requests": stat.total_requests,
                "pruned_total": stat.pruned_total,
                "first_seen": stat.first_seen.isoformat() if stat.first_seen else None,
                "last_seen": stat.last_seen.isoformat() if stat.last_seen else None,
                "country_code": stat.country_code,
                "city": stat.city,
                "country": stat.country,
                "region": stat.region,
                "region_name": stat.region_name,
                "timezone": stat.timezone,
                "latitude": stat.latitude,
                "longitude": stat.longitude,
                "isp": stat.isp,
                "reverse": stat.reverse,
                "asn": stat.asn,
                "asn_org": stat.asn_org,
                "is_proxy": stat.is_proxy,
                "is_hosting": stat.is_hosting,
                "list_on": stat.list_on or {},
                "reputation_score": stat.reputation_score,
                "reputation_source": stat.reputation_source,
                "analyzed_metrics": stat.analyzed_metrics or {},
                "category": stat.category,
                "category_scores": stat.category_scores or {},
                "manual_category": stat.manual_category,
                "ban_override": stat.ban_override,
                "last_analysis": (
                    stat.last_analysis.isoformat() if stat.last_analysis else None
                ),
                "category_history": category_history,
            }
            set_cached_short(f"ipstats:{safe_ip}", result)
            return result
        finally:
            self._db.close_session()

    def count_category(self, category: str) -> int:
        """Count the total number of ips in a given category."""
        session = self._db.session
        try:
            count = session.query(IpStats).filter(IpStats.category == category).count()
            return count or 0
        except Exception as e:
            applogger.error(f"Error counting {category}: {e}")
            return 0
        finally:
            self._db.close_session()

    def count_by_category(self) -> dict[str | None, int]:
        """IPs per category in one pass, instead of one COUNT per category."""
        session = self._db.session
        try:
            return dict(
                session.query(IpStats.category, func.count())
                .group_by(IpStats.category)
                .all()
            )
        except Exception as e:
            applogger.error(f"Error counting categories: {e}")
            return {}
        finally:
            self._db.close_session()

    def count_category_seen_since(self, category: str, since: datetime) -> int:
        """Count IPs in a category whose last request is at or after ``since``."""
        session = self._db.session
        try:
            return (
                session.query(IpStats)
                .filter(IpStats.category == category, IpStats.last_seen >= since)
                .count()
            )
        except Exception as e:
            applogger.error(f"Error counting recent {category}: {e}")
            return 0
        finally:
            self._db.close_session()

    def get_attention_summary(self, hours: int = 24, limit: int = 6) -> dict[str, Any]:
        """What needs a look now: attackers active in the window, newest
        activity first, plus three counts for the same window.

        Every filter hits an indexed column (last_seen, first_seen, and the
        credential timestamp), so this stays cheap on large databases.
        """
        since = datetime.now() - timedelta(hours=hours)
        session = self._db.session
        try:
            active = session.query(IpStats).filter(
                IpStats.category == "attacker", IpStats.last_seen >= since
            )
            rows = active.order_by(IpStats.last_seen.desc()).limit(limit).all()
            return {
                "hours": hours,
                "active_attackers": active.count(),
                "new_ips": session.query(IpStats)
                .filter(IpStats.first_seen >= since)
                .count(),
                # Credentials are stamped in UTC (models default utcnow).
                "credentials": session.query(CredentialAttempt)
                .filter(
                    CredentialAttempt.timestamp
                    >= datetime.utcnow() - timedelta(hours=hours)
                )
                .count(),
                "attackers": [
                    {
                        "ip": r.ip,
                        "total_requests": r.total_requests,
                        "city": r.city,
                        "country": r.country,
                        "country_code": r.country_code,
                        "first_seen": r.first_seen,
                        "last_seen": r.last_seen,
                        "is_new": bool(r.first_seen and r.first_seen >= since),
                    }
                    for r in rows
                ],
            }
        except Exception as e:
            applogger.error(f"Error building attention summary: {e}")
            return {
                "hours": hours,
                "active_attackers": 0,
                "new_ips": 0,
                "credentials": 0,
                "attackers": [],
            }
        finally:
            self._db.close_session()

    def get_attackers_paginated(
        self,
        page: int = 1,
        page_size: int = 25,
        sort_by: str = "total_requests",
        sort_order: str = "desc",
    ) -> dict[str, Any]:
        """
        Retrieve paginated list of attacker IPs ordered by specified field.

        Args:
            page: Page number (1-indexed)
            page_size: Number of results per page
            sort_by: Field to sort by (total_requests, first_seen, last_seen)
            sort_order: Sort order (asc or desc)

        Returns:
            Dictionary with attackers list and pagination info
        """
        session = self._db.session
        try:
            offset = (page - 1) * page_size

            # Validate sort parameters
            valid_sort_fields = {"total_requests", "first_seen", "last_seen"}
            sort_by = sort_by if sort_by in valid_sort_fields else "total_requests"
            sort_order = (
                sort_order.lower() if sort_order.lower() in {"asc", "desc"} else "desc"
            )

            # Get total count of attackers (direct count avoids subquery with all columns)
            total_attackers = (
                session.query(func.count(IpStats.ip))
                .filter(IpStats.category == "attacker")
                .scalar()
                or 0
            )

            # Build query with sorting
            query = session.query(IpStats).filter(IpStats.category == "attacker")

            if sort_by == "total_requests":
                query = query.order_by(
                    IpStats.total_requests.desc()
                    if sort_order == "desc"
                    else IpStats.total_requests.asc()
                )
            elif sort_by == "first_seen":
                query = query.order_by(
                    IpStats.first_seen.desc()
                    if sort_order == "desc"
                    else IpStats.first_seen.asc()
                )
            elif sort_by == "last_seen":
                query = query.order_by(
                    IpStats.last_seen.desc()
                    if sort_order == "desc"
                    else IpStats.last_seen.asc()
                )

            # Get paginated attackers
            attackers = query.offset(offset).limit(page_size).all()

            total_pages = (total_attackers + page_size - 1) // page_size

            return {
                "attackers": [
                    {
                        "ip": a.ip,
                        "total_requests": a.total_requests,
                        "first_seen": (
                            a.first_seen.isoformat() if a.first_seen else None
                        ),
                        "last_seen": a.last_seen.isoformat() if a.last_seen else None,
                        "country_code": a.country_code,
                        "city": a.city,
                        "latitude": a.latitude,
                        "longitude": a.longitude,
                        "asn": a.asn,
                        "asn_org": a.asn_org,
                        "reputation_score": a.reputation_score,
                        "reputation_source": a.reputation_source,
                        "category": a.category,
                        "category_scores": a.category_scores or {},
                    }
                    for a in attackers
                ],
                "pagination": {
                    "page": page,
                    "page_size": page_size,
                    "total_attackers": total_attackers,
                    "total_pages": total_pages,
                },
            }
        finally:
            self._db.close_session()

    def get_all_ips_paginated(
        self,
        page: int = 1,
        page_size: int = 25,
        sort_by: str = "total_requests",
        sort_order: str = "desc",
        categories: list[str] | None = None,
        cursor: str | None = None,
        geolocated: bool = False,
    ) -> dict[str, Any]:
        """
        Retrieve paginated list of all IPs (or filtered by categories) ordered by specified field.

        Uses column projection to only SELECT the fields needed for map rendering,
        avoiding loading heavy JSON blobs and unused columns from IpStats.

        Args:
            page: Page number (1-indexed)
            page_size: Number of results per page
            sort_by: Field to sort by (total_requests, first_seen, last_seen)
            sort_order: Sort order (asc or desc)
            categories: Optional list of categories to filter by

        Returns:
            Dictionary with IPs list and pagination info
        """
        session = self._db.session
        try:
            offset = (page - 1) * page_size

            # Validate sort parameters
            valid_sort_fields = {"total_requests", "first_seen", "last_seen"}
            sort_by = sort_by if sort_by in valid_sort_fields else "total_requests"
            sort_order = (
                sort_order.lower() if sort_order.lower() in {"asc", "desc"} else "desc"
            )

            # Only SELECT columns needed for map rendering — skip heavy JSON
            # blobs (analyzed_metrics, category_scores, list_on) and unused
            # columns (ban_*, is_proxy, is_hosting, reputation_updated, etc.)
            map_columns = [
                IpStats.ip,
                IpStats.total_requests,
                IpStats.first_seen,
                IpStats.last_seen,
                IpStats.country_code,
                IpStats.city,
                IpStats.latitude,
                IpStats.longitude,
                IpStats.asn,
                IpStats.asn_org,
                IpStats.reputation_score,
                IpStats.reputation_source,
                IpStats.category,
            ]

            query = session.query(*map_columns)
            count_query = session.query(func.count(IpStats.ip))
            if categories:
                query = query.filter(IpStats.category.in_(categories))
                count_query = count_query.filter(IpStats.category.in_(categories))
            if geolocated:
                # The map plots only these: a sixth of ip_stats on the demo.
                located = (IpStats.latitude.isnot(None), IpStats.longitude.isnot(None))
                query = query.filter(*located)
                count_query = count_query.filter(*located)

            # COUNT(*) has no shortcut on PostgreSQL: it walks every row.
            # The map fetches pages sequentially, so an uncached count is paid
            # once per page — with a flooded ip_stats that is what makes
            # /api/all-ips hang. One cached value serves every page and every
            # sort order. It shares the table-cache TTL and is dropped by
            # invalidate_table_cache() after a write, so it cannot go stale
            # past a purge. Standalone mode has no table cache and counts live.
            from dashboard_cache import (
                get_cached_table,
                set_cached_table,
                table_row_count,
            )

            count_key = (
                f"ip_stats:count:{','.join(sorted(categories))}"
                if categories
                else "ip_stats:count:all"
            ) + (":geo" if geolocated else "")
            total_ips = get_cached_table(count_key)
            if total_ips is None:  # 0 is a valid count, so test for None
                total_ips = (
                    count_query.scalar() or 0
                    if categories or geolocated
                    else table_row_count(session, IpStats)
                )
                set_cached_table(count_key, total_ips)

            # Apply sorting
            sort_column = {
                "total_requests": IpStats.total_requests,
                "first_seen": IpStats.first_seen,
                "last_seen": IpStats.last_seen,
            }[sort_by]
            # Keyset paging: a cursor resumes after the last row sent, where an
            # OFFSET re-reads every row before the page (34s deep in the map).
            desc = sort_order == "desc"
            if cursor:
                value, _, after_ip = cursor.rpartition("|")
                value = (
                    int(value)
                    if sort_by == "total_requests"
                    else datetime.fromisoformat(value)
                )
                key = tuple_(sort_column, IpStats.ip)
                after = tuple_(literal(value), literal(after_ip))
                query = query.filter(key < after if desc else key > after)
            order = (sort_column, IpStats.ip)
            query = query.order_by(*(c.desc() if desc else c.asc() for c in order))
            rows = (query if cursor else query.offset(offset)).limit(page_size).all()
            next_cursor = None
            if len(rows) == page_size:
                last = getattr(rows[-1], sort_by)
                last = last.isoformat() if isinstance(last, datetime) else last
                next_cursor = f"{last}|{rows[-1].ip}"

            return {
                "ips": [
                    {
                        "ip": row.ip,
                        "total_requests": row.total_requests,
                        "first_seen": (
                            row.first_seen.isoformat() if row.first_seen else None
                        ),
                        "last_seen": (
                            row.last_seen.isoformat() if row.last_seen else None
                        ),
                        "country_code": row.country_code,
                        "city": row.city,
                        "latitude": row.latitude,
                        "longitude": row.longitude,
                        "asn": row.asn,
                        "asn_org": row.asn_org,
                        "reputation_score": row.reputation_score,
                        "reputation_source": row.reputation_source,
                        "category": row.category,
                    }
                    for row in rows
                ],
                "pagination": pagination(page, page_size, total_ips),
                "next_cursor": next_cursor,
            }
        finally:
            self._db.close_session()

    def get_live_attackers(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return the newest geolocated attackers for the map's live feed.

        This deliberately avoids the paginated attacker query: live mode polls
        often and does not need a ``COUNT(*)`` on every tick.  Rows only become
        eligible once both coordinates are present, so an attack that is
        enriched a few seconds after it was recorded will appear on the next
        poll rather than being lost behind a timestamp cursor. A direct
        honeypot hit is eligible immediately; the analyzer's ``attacker``
        classification is also accepted for hostile behavior detected away
        from a generated honeypot path.
        """
        session = self._db.session
        try:
            limit = min(max(1, limit), 250)
            rows = (
                session.query(
                    IpStats.ip,
                    IpStats.total_requests,
                    IpStats.first_seen,
                    IpStats.last_seen,
                    IpStats.country_code,
                    IpStats.city,
                    IpStats.latitude,
                    IpStats.longitude,
                    IpStats.category,
                )
                # Same text as the partial index predicate, so it applies.
                .filter(text(LIVE_ATTACKERS_WHERE))
                .order_by(IpStats.last_seen.desc(), IpStats.ip.asc())
                .limit(limit)
                .all()
            )
            return [
                {
                    "ip": row.ip,
                    "total_requests": row.total_requests,
                    "first_seen": (
                        row.first_seen.isoformat() if row.first_seen else None
                    ),
                    "last_seen": row.last_seen.isoformat() if row.last_seen else None,
                    "country_code": row.country_code,
                    "city": row.city,
                    "latitude": row.latitude,
                    "longitude": row.longitude,
                    "category": row.category,
                }
                for row in rows
            ]
        finally:
            self._db.close_session()

    def _timedout_candidates(self, session, ban_duration_seconds: int) -> list[IpStats]:
        """
        Rows currently serving an automatic time-ban, newest ban first.

        Currently timed out := ban_timestamp set and within
        ban_duration_seconds * ban_multiplier, ban_override is NULL
        (force ban/unban are shown elsewhere), and not timeout_exempt.

        A coarse SQL lower-bound on ban_timestamp bounds the scan; the exact
        per-row window is computed in Python (dialect-agnostic, mirrors the
        per-request logic in get_ban_info).
        """
        coarse_floor = datetime.now() - timedelta(
            seconds=ban_duration_seconds * _MAX_BAN_MULTIPLIER
        )
        rows = (
            session.query(IpStats)
            .filter(
                IpStats.ban_timestamp.isnot(None),
                IpStats.ban_override.is_(None),
                or_(
                    IpStats.timeout_exempt.is_(None),
                    IpStats.timeout_exempt.is_(False),
                ),
                IpStats.ban_timestamp >= coarse_floor,
            )
            .order_by(IpStats.ban_timestamp.desc())
            .all()
        )
        now = datetime.now()
        live = []
        for r in rows:
            multiplier = r.ban_multiplier or 1
            effective = ban_duration_seconds * multiplier
            elapsed = (now - r.ban_timestamp).total_seconds()
            if elapsed < effective:
                live.append(r)
        return live

    def get_banned_ips(
        self, ban_duration_seconds: int, limit: int = 200_000
    ) -> list[str]:
        """Every IP that might currently be banned -- a superset, deliberately.

        Feeds the in-process fast path in ban_cache, which may only skip the
        real check for IPs this does NOT return. So the predicate errs wide: it
        takes any row with a force ban or a ban_timestamp inside the widest
        possible window, and leaves exemptions and exact expiry to
        get_ban_info. A stray IP costs one slow lookup; a missing one would let
        a banned client through.

        Reads one column, not whole ORM rows: this runs against every banned IP
        on a schedule, and _timedout_candidates' hydration is wasted here.
        """
        coarse_floor = datetime.now() - timedelta(
            seconds=ban_duration_seconds * _MAX_BAN_MULTIPLIER
        )
        session = self._db.session
        try:
            rows = (
                session.query(IpStats.ip)
                .filter(
                    or_(
                        IpStats.ban_override.is_(True),
                        IpStats.ban_timestamp >= coarse_floor,
                    )
                )
                .limit(limit)
                .all()
            )
            return [r[0] for r in rows if r[0]]
        finally:
            self._db.close_session()

    def get_timedout_ips(self, ban_duration_seconds: int) -> list[str]:
        """IP strings currently serving an automatic time-ban (for export)."""
        session = self._db.session
        try:
            return [
                r.ip for r in self._timedout_candidates(session, ban_duration_seconds)
            ]
        finally:
            self._db.close_session()

    def count_timed_out(self, ban_duration_seconds: int) -> int:
        """Count of IPs currently serving an automatic time-ban."""
        session = self._db.session
        try:
            return len(self._timedout_candidates(session, ban_duration_seconds))
        finally:
            self._db.close_session()

    def get_timedout_ips_paginated(
        self,
        ban_duration_seconds: int,
        page: int = 1,
        page_size: int = 25,
        sort_by: str = "time_left",
        sort_order: str = "desc",
    ) -> dict[str, Any]:
        """Paginated view of currently timed-out IPs with remaining time.

        Sortable by ``time_left`` (remaining_ban_seconds), ``violations``, or
        ``multiplier``; any other value falls back to newest-ban-first order.
        """
        session = self._db.session
        try:
            candidates = self._timedout_candidates(session, ban_duration_seconds)

            now = datetime.now()
            all_items = []
            for r in candidates:
                multiplier = r.ban_multiplier or 1
                effective = ban_duration_seconds * multiplier
                elapsed = (now - r.ban_timestamp).total_seconds()
                remaining = max(0, int(effective - elapsed))
                all_items.append(
                    {
                        "ip": r.ip,
                        "remaining_ban_seconds": remaining,
                        "total_violations": r.total_violations or 0,
                        "ban_multiplier": multiplier,
                        "category": r.category,
                        "country_code": r.country_code,
                        "city": r.city,
                        "last_seen": r.last_seen.isoformat() if r.last_seen else None,
                    }
                )

            sort_keys = {
                "time_left": "remaining_ban_seconds",
                "violations": "total_violations",
                "multiplier": "ban_multiplier",
            }
            if sort_by in sort_keys:
                all_items.sort(
                    key=lambda d: d[sort_keys[sort_by]],
                    reverse=(sort_order != "asc"),
                )

            total = len(all_items)
            page = max(1, page)
            start = (page - 1) * page_size
            items = all_items[start : start + page_size]

            return {
                "items": items,
                "sort_by": sort_by,
                "sort_order": sort_order,
                "pagination": pagination(page, page_size, total),
            }
        finally:
            self._db.close_session()

    def get_timeout_exempt_paginated(
        self,
        page: int = 1,
        page_size: int = 25,
    ) -> dict[str, Any]:
        """Get all IPs with timeout_exempt=True, paginated."""
        session = self._db.session
        try:
            base_query = session.query(IpStats).filter(IpStats.timeout_exempt.is_(True))
            total = (
                session.query(func.count(IpStats.ip))
                .filter(IpStats.timeout_exempt.is_(True))
                .scalar()
                or 0
            )
            total_pages = max(1, (total + page_size - 1) // page_size)

            results = (
                base_query.order_by(IpStats.last_seen.desc())
                .offset((max(1, page) - 1) * page_size)
                .limit(page_size)
                .all()
            )

            items = []
            for r in results:
                items.append(
                    {
                        "ip": r.ip,
                        "category": r.category,
                        "total_requests": r.total_requests,
                        "country_code": r.country_code,
                        "city": r.city,
                        "last_seen": r.last_seen.isoformat() if r.last_seen else None,
                    }
                )

            return {
                "items": items,
                "pagination": {
                    "page": max(1, page),
                    "page_size": page_size,
                    "total": total,
                    "total_pages": total_pages,
                },
            }
        finally:
            self._db.close_session()

    def get_ips_for_export(
        self,
        categories: list[str],
        max_last_seen_age: timedelta | None = None,
    ) -> list[str]:
        """
        Return IP strings filtered by categories, for banlist export.
        Only SELECT the ip column for minimal overhead.
        Includes force-banned IPs (ban_override=True) regardless of category
        or last-seen age, and manually categorized IPs regardless of age.
        Excludes force-unbanned IPs (ban_override=False).
        """
        session = self._db.session
        try:
            # UNION, not OR: an OR across both seq-scans ip_stats (12s vs 14ms).
            categorized = session.query(IpStats.ip).filter(
                IpStats.category.in_(categories),
                IpStats.ban_override.isnot(False),
            )
            if max_last_seen_age is not None:
                cutoff = datetime.now() - max_last_seen_age
                categorized = categorized.filter(
                    (IpStats.last_seen >= cutoff) | (IpStats.manual_category.is_(True))
                )

            query = categorized.union(
                session.query(IpStats.ip).filter(IpStats.ban_override.is_(True))
            )
            return [row.ip for row in query.all()]
        finally:
            self._db.close_session()

    def track_ip(self, ip: str) -> bool:
        """Add an IP to the tracked list with a snapshot of its current stats."""
        session = self._db.session
        sanitized_ip = sanitize_ip(ip)
        existing = session.query(TrackedIp).filter(TrackedIp.ip == sanitized_ip).first()
        if existing:
            return True  # already tracked

        # Snapshot essential data from ip_stats
        stats = session.query(IpStats).filter(IpStats.ip == sanitized_ip).first()
        tracked = TrackedIp(
            ip=sanitized_ip,
            tracked_since=datetime.now(),
            category=stats.category if stats else None,
            total_requests=stats.total_requests if stats else 0,
            country_code=stats.country_code if stats else None,
            city=stats.city if stats else None,
            last_seen=stats.last_seen if stats else None,
        )
        session.add(tracked)
        try:
            session.commit()
            return True
        except Exception as e:
            session.rollback()
            applogger.error(f"Error tracking IP {sanitized_ip}: {e}")
            return False
        finally:
            self._db.close_session()

    def untrack_ip(self, ip: str) -> bool:
        """Remove an IP from the tracked list."""
        session = self._db.session
        sanitized_ip = sanitize_ip(ip)
        tracked = session.query(TrackedIp).filter(TrackedIp.ip == sanitized_ip).first()
        if not tracked:
            return False
        session.delete(tracked)
        try:
            session.commit()
            return True
        except Exception as e:
            session.rollback()
            applogger.error(f"Error untracking IP {sanitized_ip}: {e}")
            return False
        finally:
            self._db.close_session()

    def is_ip_tracked(self, ip: str) -> bool:
        """Check if an IP is currently tracked."""
        session = self._db.session
        sanitized_ip = sanitize_ip(ip)
        try:
            return (
                session.query(TrackedIp).filter(TrackedIp.ip == sanitized_ip).first()
                is not None
            )
        finally:
            self._db.close_session()

    def get_tracked_ips_paginated(
        self,
        page: int = 1,
        page_size: int = 25,
    ) -> dict[str, Any]:
        """Get all tracked IPs, paginated. Reads only from tracked_ips table."""
        session = self._db.session
        try:
            total = session.query(func.count(TrackedIp.ip)).scalar() or 0

            tracked_rows = (
                session.query(TrackedIp)
                .order_by(TrackedIp.tracked_since.desc())
                .offset((page - 1) * page_size)
                .limit(page_size)
                .all()
            )

            items = []
            for t in tracked_rows:
                items.append(
                    {
                        "ip": t.ip,
                        "tracked_since": (
                            t.tracked_since.isoformat() if t.tracked_since else None
                        ),
                        "category": t.category,
                        "total_requests": t.total_requests or 0,
                        "country_code": t.country_code,
                        "city": t.city,
                        "last_seen": t.last_seen.isoformat() if t.last_seen else None,
                    }
                )

            return {
                "tracked_ips": items,
                "pagination": pagination(page, page_size, total),
            }
        finally:
            self._db.close_session()
