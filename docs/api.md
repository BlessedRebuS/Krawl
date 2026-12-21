# External APIs

> These are the third-party services Krawl calls out to. For Krawl's own endpoints
> (IP stats, banlist export, attachments, webhooks), see the [Dashboard API](dashboard-api.md).

Krawl calls a set of external APIs to enrich IP data, resolve geolocation, and check reputation. All external calls happen in background tasks — they never block incoming requests.

## IP Geolocation

| Service | URL | Used for |
|---------|-----|----------|
| [ip-api.com](http://ip-api.com) | `http://ip-api.com/json/{ip}` | Country, city, ISP, ASN, proxy/hosting flags |
| [VPNDetection](https://vpndetection.io) (optional) | `https://api.vpndetection.io/{ip}` | VPN, Tor and proxy flags for `is_proxy` (IPv4), only with `enrichment.vpndetection_enabled` set |

- **Called by**: `fetch_ip_rep` background task (runs every 5 minutes)
- **Timeout**: 5 seconds
- **Rate limits**: ip-api.com allows 45 requests/minute on the free tier. Krawl processes up to 50 unenriched IPs per task run.
- **Caching**: Results are persisted to the database after enrichment — the API is only called once per IP.
- **Fallback**: If the API is unreachable, the IP remains unenriched and is retried on the next task run.
- **Note**: Private/internal IPs are skipped automatically.
- **VPNDetection**: off unless `enrichment.vpndetection_enabled` (or `KRAWL_VPNDETECTION_ENABLED`) is `true`. It runs as its own pass in the same task, independent of the ip-api lookup, so a VPNDetection failure never holds back country or map data ([terms](https://vpndetection.io/terms), [privacy](https://vpndetection.io/privacy)).
    - **Which IPs**: IPv4 addresses seen in the last hour that it has not answered for yet, up to 50 per run. Turning it on does not look up the IPs already in the database, and IPv6 is skipped.
    - **Result**: an address it flags as a VPN, a Tor node or a proxy is marked `is_proxy`, and that flag outranks ip-api's. A flag it leaves out leaves ip-api's flag as it is.
    - **Retries**: a failed lookup is asked again on the next run for as long as the IP stays active; three failures end the pass for that run.
    - **Key**: optional, in `enrichment.vpndetection_api_key` (or `KRAWL_VPNDETECTION_API_KEY`), free at [app.vpndetection.io](https://app.vpndetection.io). The proxy flags take a paid one.

### Offline geolocation (MMDB)

`enrichment.offline_mmdb_enabled` (or `KRAWL_OFFLINE_MMDB_ENABLED`) switches IP enrichment to local MMDB files. It is off by default, and lookups then go to ip-api.com as before. When it is on, lookups read only the files below and ip-api.com is never called, even if a file is missing or cannot be read.

| Setting | File | Fields used |
|---------|------|-------------|
| `enrichment.offline_mmdb_path` | GeoLite2-City or GeoLite2-Country layout | Country, region, city, coordinates and time zone (City layout); country only (Country layout) |
| `enrichment.offline_asn_mmdb_path` (optional) | GeoLite2-ASN layout | ASN and organisation |

- Any source that publishes these layouts works. The files are read in place and reopened when they change on disk, so updating them needs no restart.
- Mount the files into the container, for example `- ./geoip:/app/geoip:ro` in Docker Compose.
- A missing or unreadable file is logged once, and the IPs stay unenriched until it is fixed.
- MMDB files carry no reverse DNS, proxy or hosting flags, so those stay empty. With a Country layout file there are no coordinates, so the map shows no point for those IPs.
- Offline mode replaces only the geolocation lookup. The reputation lookup on [iprep.lcrawl.com](#ip-reputation) and, when enabled, VPNDetection still run, so IP addresses still leave the server unless those are blocked too.
- In Kubernetes, mount the files with the chart's `extraVolumes` / `extraVolumeMounts`.

Free sources (check each licence; most require attribution):

- [MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) City, Country and ASN: free account and licence key, and MaxMind's `geoipupdate` tool can keep them current.
- [DB-IP Lite](https://db-ip.com/db/lite.php) City and ASN in MMDB format, no signup, updated monthly, CC BY 4.0.
- IP2Location LITE MMDB: DB1 (Country layout), DB11 (City layout) and ASN (ASN layout). Get them with a free signup at [ip2location.com/register?id=lite](https://www.ip2location.com/register?id=lite), which gives a token for scripted updates, or by direct download from [download.ip2location.com/lite](https://download.ip2location.com/lite/). They are updated on the 1st and 15th of each month and licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), which requires attribution, for example: "This site or product includes IP2Location LITE data available from https://www.ip2location.com."

## IP Reputation

| Service | URL | Used for |
|---------|-----|----------|
| [iprep.lcrawl.com](https://iprep.lcrawl.com) | `https://iprep.lcrawl.com/api/iprep/?cidr={ip}` | Blocklist status and reputation data |

- **Called by**: `fetch_ip_rep` background task (same task as geolocation, every 5 minutes)
- **Timeout**: 10 seconds
- **Caching**: Results are persisted to the database alongside geolocation data.
- **Fallback**: If the API fails, geolocation enrichment still proceeds — the blocklist data is simply empty for that IP.

## Server IP Discovery

These services are used **once at startup** to determine the server's own public IP address. This IP is then excluded from traffic statistics.

| Service | URL |
|---------|-----|
| [api.ipify.org](https://api.ipify.org) | `https://api.ipify.org` |
| [ident.me](http://ident.me) | `http://ident.me` |
| [ifconfig.me](https://ifconfig.me) | `https://ifconfig.me` |

- **Timeout**: 5 seconds per service
- **Fallback**: Services are tried in sequence — if one fails, the next is attempted. If all fail, a warning is logged and Krawl continues without filtering its own IP.

## Reverse Geocoding

| Service | URL | Used for |
|---------|-----|----------|
| [nominatim.openstreetmap.org](https://nominatim.openstreetmap.org) | `https://nominatim.openstreetmap.org/reverse` | Reverse geocoding (latitude/longitude to address) |

- Listed for reference; usage depends on dashboard features.
