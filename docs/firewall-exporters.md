# Firewall Exporters

Krawl provides a real-time **Export API** to export IP lists for firewall integration.

## Export API

The `GET /api/export-ips` endpoint queries the database directly and returns a downloadable text file formatted for your firewall. This is the recommended approach for automated integrations (cron jobs, firewall scripts, etc.).

**Endpoint:** `<DASHBOARD-PATH>/api/export-ips`

**Parameters:**

| Parameter | Required | Description |
|-----------|----------|-------------|
| `categories` | Yes | Comma-separated list of IP categories to include |
| `fwtype` | No | Output format (default: `raw`) |
| `merge_banlists` | No | Also include IPs pulled from the configured upstream banlists (default: `false`) |
| `exclude_cdn` | No | Comma-separated CDN providers whose published ranges are dropped from the output |
| `max_last_seen_age` | No | Leave out automatically categorized IPs not seen within this duration (default: `30d`; `0` for all time). See [Inactive IPs](#inactive-ips-max_last_seen_age). |

**Available categories:**

| Category | Description |
|----------|-------------|
| `attacker` | Malicious actors performing attacks (SQLi, XSS, path traversal, etc.) |
| `bad_crawler` | Non-compliant crawlers and bots violating robots.txt |
| `regular_user` | Normal human visitors |
| `good_crawler` | Legitimate web crawlers (Google, Bing, etc.) |

**Inactive IPs (`max_last_seen_age`):**

Krawl keeps an IP's category after the IP goes quiet. `max_last_seen_age` leaves
out IPs whose last request is older than the given age, without changing their
category or history. **Without the parameter, exports cover the last 30 days.**
Pass `max_last_seen_age=0` to export all time:

- Accepted values: `12h`, `30d`, `2w`, `6m` (30 days), `1y`, or a bare number of
  days. `0` means all time; an empty value means the
  30-day default. Anything else returns HTTP 400.
- Always kept: IPs you banned by hand and IPs whose category you set by hand.
- Not filtered: `timed_out` IPs, which already expire after
  `ban_duration_seconds`, and IPs merged from upstream banlists
  (`merge_banlists`), which have no last-seen date.
- The public banlist URL (`banlist.export_path`) takes the same parameter,
  with the same default. The [Cloudflare sync](cloudflare_banlist.md) does not:
  it always covers all time.

```bash
# Attackers and bad crawlers seen in the last 90 days, as CrowdSec decisions
curl "https://your-krawl-instance/<DASHBOARD-PATH>/api/export-ips?categories=attacker,bad_crawler&max_last_seen_age=90d&fwtype=crowdsec"

# Every attacker ever recorded
curl "https://your-krawl-instance/<DASHBOARD-PATH>/api/export-ips?categories=attacker&max_last_seen_age=0"
```

**CDN exclusion (`exclude_cdn`):**

Behind a CDN, the address Krawl records can be an edge node rather than the attacker.
Blocking those ranges takes the CDN itself offline for your users, so the exporter can
drop them from the output. Ranges are fetched live from each provider's published list
at export time and cached for an hour — nothing is stored, so the lists never go stale.

| Provider | Source |
|----------|--------|
| `cloudflare` | `cloudflare.com/ips-v4`, `ips-v6` |
| `fastly` | `api.fastly.com/public-ip-list` |
| `cloudfront` | AWS CloudFront published ranges |
| `google` | `gstatic.com/ipranges/goog.json` |
| `bunny` | `bunnycdn.com/api/system/edgeserverlist` |

```bash
curl "https://your-krawl-instance/<DASHBOARD-PATH>/api/export-ips?categories=attacker&exclude_cdn=cloudflare,fastly,cloudfront,google,bunny"
```

In the dashboard's export dialog these are checkboxes under **Skip CDN providers**, with
all five selected by default. If a provider's list can't be fetched, the export still
succeeds — that provider's ranges just aren't excluded, and a warning is logged.

**Available formats (`fwtype`):**

| Format | Description | Output |
|--------|-------------|--------|
| `raw` | Plain text, one IP per line | `192.168.1.1\n192.168.1.2` |
| `iptables` | IPTables DROP rules | `iptables -A INPUT -s 192.168.1.1 -j DROP` (`ip6tables` for IPv6) |
| `nftables` | NFTables set-based rules | `add set inet filter blacklist { ... }` and a drop rule (`blacklist6` for IPv6) |

**Examples:**

```bash
# Export attacker IPs as a raw list
curl "https://your-krawl-instance/<DASHBOARD-PATH>/api/export-ips?categories=attacker&fwtype=raw"

# Export attackers + bad crawlers as iptables rules
curl "https://your-krawl-instance/<DASHBOARD-PATH>/api/export-ips?categories=attacker,bad_crawler&fwtype=iptables"

# Export all categories as nftables rules
curl "https://your-krawl-instance/<DASHBOARD-PATH>/api/export-ips?categories=attacker,bad_crawler,regular_user,good_crawler&fwtype=nftables"

# Save a ruleset to read before you run it
curl -fsS -o krawl-banlist.sh \
  "https://your-krawl-instance/<DASHBOARD-PATH>/api/export-ips?categories=attacker&fwtype=iptables"
```

For scheduled updates use the scripts in `plugins/iptables/` and `plugins/nftables/`.
They download only the IP list, check that every line is an IP address and build the
rules themselves. Don't pipe a downloaded ruleset into a root shell from cron: whoever
can change that response would run commands on the firewall host.

**Notes:**
- This endpoint does not require authentication
- Private/local IPs (10.x, 172.16-31.x, 192.168.x) and the server's own IP are automatically excluded
- IPs force-banned by an admin (`ban_override=True`) are always included regardless of category
- IPs force-unbanned by an admin (`ban_override=False`) are always excluded

### Dashboard UI

The same functionality is available from the dashboard via the **Export IPs Banlist** button, which opens a modal where you can select categories and format before downloading.

## CrowdSec decisions (`fwtype=crowdsec`)

CrowdSec is not a firewall: it takes a list of decisions and lets its bouncers
enforce them. `fwtype=crowdsec` therefore emits the JSON decisions that
`cscli decisions import` reads, one object per IP:

```json
[
  {
    "duration": "4h",
    "scope": "ip",
    "type": "ban",
    "value": "203.0.113.7"
  }
]
```

The duration comes from `CROWDSEC_BAN_DURATION` in `src/firewall/__init__.py`
(4 hours): short enough that a stale export ages out by itself if the sync
stops, long enough that a half-hourly sync refreshes rather than churns.

`cscli decisions import` accepts only csv, json or values, and picks the
parser from the file extension, so save the export as a `.json` file or pass
`--format json`:

```bash
out="$(mktemp)"
curl -fsS "<DASHBOARD-PATH>/api/export-ips?categories=attacker&fwtype=crowdsec" -o "$out"
cscli decisions import -i "$out" --format json
rm -f "$out"
```

Each sync renews the decision of every exported attacker. IPs not seen for 30
days drop out of the export and expire in CrowdSec; set `max_last_seen_age` to
change that window.

An empty IP list returns an empty body rather than a header, so importing a
quiet export is a no-op instead of an error. See `plugins/crowdsec/` for a
ready-made script and cron example.

## Architecture

Each output format is a function in `src/firewall/__init__.py`, registered by name
in the `FORMATS` dict. `format_banlist(fwtype, ips)` looks the name up and raises
`ValueError` for an unknown format.

## Adding Firewall Exporters

Add a function that turns a list of IPs into rules, then register it:

```python
def _yourfirewall(ips: list[str]) -> str:
    """Generate firewall rules from a list of IP addresses."""
    return "\n".join(f"block {ip}" for ip in ips)


FORMATS = {..., "yourfirewall": _yourfirewall}
```

The key becomes a valid `fwtype` parameter in the Export API immediately; empty
IP lists are short-circuited to an empty response by `format_banlist`.
