# Krawl Helm Chart

A Helm chart for deploying the Krawl honeypot application on Kubernetes.

## Prerequisites

- Kubernetes 1.19+
- Helm 3.0+
- Persistent Volume provisioner (for standalone mode database persistence)
- PostgreSQL and Redis (for scalable mode — bundled via the chart or external/managed)

## Installation

### From OCI Registry

```bash
helm install krawl oci://ghcr.io/blessedrebus/krawl-chart \
  --version 3.1.2 \
  --namespace krawl-system \
  --create-namespace \
  -f values.yaml  # optional
```

### From the Helm Repository

For tools that do not support OCI registries. It lists stable releases only, from 3.1.0 onwards.

```bash
helm repo add krawl https://blessedrebus.github.io/Krawl/charts
helm repo update
helm install krawl krawl/krawl-chart \
  --namespace krawl-system \
  --create-namespace \
  -f values.yaml  # optional
```

### From local chart

```bash
helm install krawl ./helm -n krawl-system --create-namespace -f values.yaml
```

Minimal example values files are provided: [`values-minimal.yaml`](values-minimal.yaml) (scalable) and [`values-standalone.yaml`](values-standalone.yaml) (standalone).

Once installed, get your service IP:

```bash
kubectl get svc krawl -n krawl-system
```

Then access the deception server at `http://<EXTERNAL-IP>:5000`

## Deployment Modes

The chart supports two deployment modes controlled by the `mode` value:

- **`scalable`** (default): PostgreSQL + Redis backends. Supports multiple replicas. No SQLite PVC needed. Deployment strategy is `RollingUpdate`. PostgreSQL and Redis are bundled by default.
- **`standalone`**: SQLite database with in-memory cache. Single replica only. Requires a PVC for the database file. Deployment strategy is `Recreate`.

Minimal example values files are provided: [`values-minimal.yaml`](values-minimal.yaml) (scalable) and [`values-standalone.yaml`](values-standalone.yaml) (standalone).

### Scalable with bundled PostgreSQL and Redis (default)

```bash
helm install krawl ./helm -n krawl-system --create-namespace \
  --set postgres.password=your-password \
  --set redis.password=your-redis-password \
  --set replicaCount=2
```

Instead of choosing a PostgreSQL password you can let the chart make one with
`--set postgres.generatePassword=true`.

This deploys PostgreSQL and Redis StatefulSets with Services in the same namespace. Persistence is enabled by default.

> [!CAUTION]
> The minimal values below use placeholder passwords. **Change `postgres.password` and `redis.password` before deploying to production.**

Minimal `values-minimal.yaml` for scalable mode:

> **Tip**: By default the image tag follows the chart's `appVersion`. Override
> `image.tag` only when you intentionally want another image. Every Helm upgrade
> rolls the application pods by default, so a reused tag is pulled again; immutable
> version or digest-based deployments remain preferable for reproducibility.

```yaml
mode: scalable
replicaCount: 2

image:
  repository: ghcr.io/blessedrebus/krawl
  tag: "latest"
  pullPolicy: Always

ingress:
  enabled: true
  className: traefik
  hosts:
    - host: krawl.example.com
      paths:
        - path: /
          pathType: Prefix

postgres:
  enabled: true
  password: "change-me"

redis:
  enabled: true

config:
  dashboard:
    secret_path: null
  database:
    retention_days: 30
  server:
    port: 5000
    delay: 100
```

### Scalable with external PostgreSQL and Redis

Connect to existing PostgreSQL and Redis instances (e.g., managed services or separately deployed):

```bash
helm install krawl ./helm -n krawl-system --create-namespace \
  --set postgres.enabled=false \
  --set postgres.host=your-postgres-host \
  --set postgres.password=your-password \
  --set redis.enabled=false \
  --set redis.host=your-redis-host \
  --set redis.password=your-redis-password \
  --set replicaCount=2
```

> **Note**: Set `postgres.enabled=false` and `redis.enabled=false` when using external databases to skip the bundled StatefulSets.

### Standalone

```bash
helm install krawl ./helm -n krawl-system --create-namespace -f values-standalone.yaml
```

Minimal `values-standalone.yaml`:

```yaml
mode: standalone
replicaCount: 1

image:
  repository: ghcr.io/blessedrebus/krawl
  tag: "latest"
  pullPolicy: Always

ingress:
  enabled: true
  className: traefik
  hosts:
    - host: krawl.example.com
      paths:
        - path: /
          pathType: Prefix

# PostgreSQL and Redis are not needed in standalone mode
postgres:
  enabled: false

redis:
  enabled: false

database:
  persistence:
    enabled: true
    size: 1Gi
    accessMode: ReadWriteOnce

config:
  dashboard:
    secret_path: null
  database:
    path: "data/krawl.db"
    retention_days: 30
  server:
    port: 5000
    delay: 100
```

For full details on modes, Redis cache tiers, and data migration, see the [Deployment Modes documentation](../docs/deployment-modes.md).

## Configuration

The following table lists the main configuration parameters of the Krawl chart and their default values.

### Global Settings

| Parameter | Description | Default |
|-----------|-------------|---------|
| `mode` | Deployment mode (`standalone` or `scalable`) | `scalable` |
| `replicaCount` | Number of pod replicas (>1 only in scalable mode) | `1` |
| `image.repository` | Image repository | `ghcr.io/blessedrebus/krawl` |
| `image.tag` | Image tag (empty uses the chart `appVersion`) | `""` |
| `image.pullPolicy` | Image pull policy | `Always` |
| `rolloutOnUpgrade` | Restart application pods on every Helm upgrade, including when an image tag is reused | `true` |

### Service Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `service.type` | Service type | `LoadBalancer` |
| `service.port` | Service port | `5000` |
| `service.externalTrafficPolicy` | External traffic policy | `Local` |

### Ingress Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `ingress.enabled` | Enable ingress | `true` |
| `ingress.className` | Ingress class name | `traefik` |
| `ingress.hosts[0].host` | Ingress hostname | `krawl.example.com` |

### External Traefik / Reverse Proxy Setup

If you're using Traefik in a separate namespace (e.g., `cattle-system`) or running a reverse proxy like nginx in front of Traefik, you must configure both the Traefik service and deployment to preserve the real client IP. This ensures Krawl receives the actual attacker IP instead of the proxy's IP.

**Apply these patches to your Traefik deployment** (replace `cattle-system` with your Traefik namespace and `<IP>` with your actual IP if needed):

1. **Patch the Traefik Service** to use local traffic policy:

```bash
kubectl patch svc traefik -n cattle-system -p '{"spec":{"externalTrafficPolicy":"Local"}}'
```

2. **Patch the Traefik Deployment** to add trusted IPs to the entrypoints:

```bash
kubectl patch deployment traefik -n cattle-system --type=json -p='[
  {"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--entrypoints.web.forwardedHeaders.trustedIPs=<IP>"},
  {"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--entrypoints.websecure.forwardedHeaders.trustedIPs=<IP>"}
]'
```

> **Note**: These patches must be reapplied after any Traefik upgrade. Consider adding them to your cluster initialization automation or Traefik Helm values if using a Traefik Helm chart.

The Krawl service already includes `externalTrafficPolicy: Local` by default to preserve source IPs at the service level.

### Server Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.server.port` | Server port | `5000` |
| `config.server.delay` | Response delay in milliseconds | `100` |
| `config.server.timezone` | IANA timezone (e.g., "America/New_York") | `null` |

### Links Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.links.min_length` | Minimum link length | `5` |
| `config.links.max_length` | Maximum link length | `15` |
| `config.links.min_per_page` | Minimum links per page | `10` |
| `config.links.max_per_page` | Maximum links per page | `15` |
| `config.links.char_space` | Character space for link generation | `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789` |
| `config.links.max_counter` | Maximum counter value | `10` |

### Canary Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.canary.token_url` | Canary token URL | `null` |
| `config.canary.token_tries` | Number of canary token tries | `10` |

### Dashboard Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.dashboard.secret_path` | Secret dashboard path (auto-generated if null) | `null` |
| `config.dashboard.cache_warmup` | Pre-compute dashboard data every 5 minutes (`KRAWL_DASHBOARD_CACHE_WARMUP`) | `true` |
| `config.dashboard.warmup_pages` | Pages pre-warmed per table panel (`KRAWL_DASHBOARD_WARMUP_PAGES`) | `10` |
| `config.dashboard.warmup_aggregation` | Pre-compute full top_paths/top_ua aggregations (`KRAWL_DASHBOARD_WARMUP_AGGREGATION`) | `true` |
| `config.dashboard.top_n_min_count` | Minimum access count to appear in top-N panels (`KRAWL_DASHBOARD_TOP_N_MIN_COUNT`) | `5` |
| `config.dashboard.branding.name` | Name in the dashboard wordmark and heading (`KRAWL_DASHBOARD_BRAND_NAME`) | `Krawl` |
| `config.dashboard.branding.url` | Where the wordmark links; `null` renders it as plain text (`KRAWL_DASHBOARD_BRAND_URL`) | Krawl's repository |
| `config.dashboard.branding.logo` | Image URL shown instead of the GitHub mark (`KRAWL_DASHBOARD_BRAND_LOGO`) | `null` |
| `config.dashboard.branding.show_version` | Show the version beside the name (`KRAWL_DASHBOARD_BRAND_SHOW_VERSION`) | `true` |
| `config.dashboard.branding.contact` | Contact shown under the header icons: an address, a URL, or plain text (`KRAWL_DASHBOARD_BRAND_CONTACT`) | `null` |
| `dashboardPassword` | Password for protected panels (injected via Secret as `KRAWL_DASHBOARD_PASSWORD` env, auto-generated if empty) | `""` |
| `dashboardExistingSecret.name` | Externally-managed Secret holding the dashboard password (and optionally the path). When set, the chart-managed Secret is not created. | `""` |
| `dashboardExistingSecret.passwordKey` | Key holding the dashboard password | `dashboard-password` |
| `dashboardExistingSecret.pathKey` | Key holding the dashboard secret path. When set, `KRAWL_DASHBOARD_SECRET_PATH` is injected from the Secret and overrides `config.dashboard.secret_path`. | `""` |
| `aiExistingSecret.name` | Externally-managed Secret holding the AI/LLM API key. When set, the chart-managed AI Secret is not created. | `""` |
| `aiExistingSecret.key` | Key holding the API key | `ai-api-key` |
| `canaryTokenUrl` | Canary token URL. Stored in a chart-managed Secret and injected as `KRAWL_CANARY_TOKEN_URL`, keeping it out of the ConfigMap. | `""` |
| `canaryExistingSecret.name` | Externally-managed Secret holding the canary token URL | `""` |
| `canaryExistingSecret.key` | Key holding the URL | `canary-token-url` |
| `cloudflare.enabled` | Enable CloudFlare WAF/banlist sync (`KRAWL_CLOUDFLARE_ENABLED`) | `false` |
| `cloudflare.accountId` / `cloudflare.authToken` | CloudFlare credentials, stored in a chart-managed Secret. Injected as env, take precedence over `data/webhooks.json`, and are never written back to disk. | `""` |
| `cloudflare.existingSecret.name` | Externally-managed Secret holding the CloudFlare credentials | `""` |
| `cloudflare.existingSecret.accountIdKey` / `.authTokenKey` | Keys in that Secret | `cloudflare-account-id` / `cloudflare-auth-token` |
| `extraEnv` | Extra env vars for the Krawl container (list of `name`/`value` or `valueFrom` entries) | `[]` |
| `extraEnvFrom` | Extra `envFrom` sources (`secretRef` / `configMapRef`) — escape hatch for External Secrets Operator / Vault | `[]` |
| `extraVolumes` | Extra pod volumes, e.g. a PVC or ConfigMap holding the MMDB files for offline geolocation | `[]` |
| `extraVolumeMounts` | Extra mounts for the Krawl container, paired with `extraVolumes` | `[]` |

### API Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.api.server_url` | API server URL | `null` |
| `config.api.server_port` | API server port | `8080` |
| `config.api.server_path` | API server path | `/api/v2/users` |

### Database Configuration (Standalone)

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.database.path` | Database file path | `data/krawl.db` |
| `config.database.retention_days` | Data retention in days | `30` |
| `database.persistence.enabled` | Enable persistent volume (standalone only) | `true` |
| `database.persistence.size` | Persistent volume size | `1Gi` |
| `database.persistence.accessMode` | Access mode | `ReadWriteOnce` |
| `database.persistence.storageClassName` | Storage class name | `` (default) |
| `database.persistence.existingClaim` | Use an existing PVC | `` |

### PostgreSQL Configuration (Scalable)

| Parameter | Description | Default |
|-----------|-------------|---------|
| `postgres.enabled` | Deploy a bundled PostgreSQL StatefulSet | `true` |
| `postgres.host` | PostgreSQL hostname (also used as Service name when bundled) | `postgres` |
| `postgres.port` | PostgreSQL port | `5432` |
| `postgres.user` | PostgreSQL username | `krawl` |
| `postgres.password` | PostgreSQL password, read by the database only when its volume is created ([changing it](#postgresql-password)) | `krawl` |
| `postgres.generatePassword` | Make a random password on a new install, and keep the one already in the cluster otherwise | `false` |
| `postgres.database` | PostgreSQL database name | `krawl` |
| `postgres.existingSecret.name` | Externally-managed Secret for the PostgreSQL credentials (skips the chart-managed Secret; used by the Krawl Deployment, bundled StatefulSet and migration Job) | `""` |
| `postgres.existingSecret.passwordKey` | Key holding the password | `postgres-password` |
| `postgres.existingSecret.userKey` | Key holding the username (empty = use `postgres.user`) | `""` |
| `postgres.existingSecret.hostKey` | Key holding the host (empty = use `postgres.host`) | `""` |
| `postgres.existingSecret.portKey` | Key holding the port (empty = use `postgres.port`) | `""` |
| `postgres.existingSecret.databaseKey` | Key holding the database name (empty = use `postgres.database`) | `""` |
| `postgres.image.repository` | PostgreSQL image repository (bundled only) | `postgres` |

| `postgres.image.tag` | PostgreSQL image tag | `16-alpine` |
| `postgres.image.pullPolicy` | Image pull policy | `IfNotPresent` |
| `postgres.persistence.enabled` | Enable persistent storage for PostgreSQL | `true` |
| `postgres.persistence.size` | PVC size | `5Gi` |
| `postgres.persistence.accessMode` | PVC access mode | `ReadWriteOnce` |
| `postgres.persistence.storageClassName` | Storage class name | `` |
| `postgres.resources` | CPU/memory resource requests and limits | `1Gi` limit / `512Mi` request |
| `postgres.config` | Server settings passed as `-c name=value` flags; set a key to `null` to drop it | see below |
| `postgres.shmSize` | Size of `/dev/shm` (tmpfs); `""` leaves the Kubernetes 64Mi default | `256Mi` |

#### PostgreSQL tuning

The chart overrides a few server defaults that are far too small for the table
sizes Krawl reaches on a busy sensor:

| Setting | Chart default | Server default |
|---------|---------------|----------------|
| `shared_buffers` | `256MB` | `128MB` |
| `effective_cache_size` | `512MB` | `4GB` |
| `work_mem` | `16MB` | `4MB` |
| `maintenance_work_mem` | `128MB` | `64MB` |
| `random_page_cost` | `4` | `4` |
| `effective_io_concurrency` | `1` | `1` |
| `checkpoint_timeout` | `15min` | `5min` |
| `max_wal_size` | `2GB` | `1GB` |
| `wal_compression` | `lz4` | `off` |
| `synchronous_commit` | `off` | `on` |

The last two are deliberately left at their rotational-disk defaults. On
SSD-backed storage set `random_page_cost: "1.1"` and
`effective_io_concurrency: "100"`; both are actively harmful on spinning or
network-replicated volumes, so the chart does not assume SSD.

The write-path settings matter most on a busy sensor, where `ip_stats` is
updated on nearly every request. The first change to a page after a checkpoint
writes the whole 8 KB page into the WAL, so fewer, evenly spaced checkpoints cut
WAL volume directly, and `wal_compression` shrinks the full-page images that
remain. `max_wal_size` is a soft cap that `pg_wal` only grows towards during
write bursts. `synchronous_commit: "off"` lets a commit return before its WAL is
flushed; a crash can lose the last fraction of a second of access logs but
cannot corrupt the database (unlike `fsync=off`). It helps most on network or
replicated storage (Longhorn, Ceph, EBS), where each flush costs milliseconds.
Set it to `"on"` if you need every commit durable. On one production sensor
(10 GB database) these settings took WAL from ~4 GB/h to ~190 MB/h and volume
writes from 8–15 MB/s to under 0.5 MB/s.

Busy-sensor profile, for databases around 10 GB:

```yaml
postgres:
  persistence:
    size: 20Gi
  config:
    shared_buffers: 1GB
    effective_cache_size: 2560MB
    maintenance_work_mem: 256MB
    max_wal_size: 3GB
  resources:
    limits:
      memory: 3Gi
```

Lowering `retention.non-suspicious` on an existing install makes the next
`db-retention` run delete the whole backlog at once, which is a large I/O
spike. Lower it in steps if the database is already big.

`postgres.shmSize` mounts `/dev/shm` as an in-memory `emptyDir`. Kubernetes
gives a container only 64Mi there, and PostgreSQL allocates dynamic shared
memory segments per parallel worker — one per index during a parallel `VACUUM`.
On a table with several large indexes the default is exhausted and the vacuum
fails with `could not resize shared memory segment ... No space left on device`.
Because tmpfs usage is charged to the container, `shmSize` comes out of the
same memory limit as everything else.

Keep the memory limit comfortably above `shared_buffers`. The kernel page cache
counts against the container's cgroup, and PostgreSQL leans on it as a second
caching tier — so a tight limit squeezes both tiers at once. An OOM kill also
discards the cumulative statistics file, which resets the counters autovacuum
uses to schedule itself; a database that keeps getting killed can stop being
vacuumed or analyzed altogether.

### Redis Configuration (Scalable)

| Parameter | Description | Default |
|-----------|-------------|---------|
| `redis.enabled` | Deploy a bundled Redis StatefulSet | `true` |
| `redis.host` | Redis hostname (also used as Service name when bundled) | `redis` |
| `redis.port` | Redis port | `6379` |
| `redis.db` | Redis database number | `0` |
| `redis.password` | Redis password | `` |
| `redis.existingSecret.name` | Externally-managed Secret for the Redis credentials (skips the chart-managed Secret; used by the Krawl Deployment and bundled StatefulSet) | `""` |
| `redis.existingSecret.passwordKey` | Key holding the password | `redis-password` |
| `redis.existingSecret.hostKey` | Key holding the host (empty = use `redis.host`) | `""` |
| `redis.existingSecret.portKey` | Key holding the port (empty = use `redis.port`) | `""` |
| `redis.image.repository` | Redis image repository (bundled only) | `redis` |
| `redis.image.tag` | Redis image tag | `7-alpine` |
| `redis.image.pullPolicy` | Image pull policy | `IfNotPresent` |
| `redis.persistence.enabled` | Enable persistent storage for Redis | `true` |
| `redis.persistence.size` | PVC size | `1Gi` |
| `redis.persistence.accessMode` | PVC access mode | `ReadWriteOnce` |
| `redis.persistence.storageClassName` | Storage class name | `` |
| `redis.resources` | CPU/memory resource requests and limits | `{}` |

### Migration Job (SQLite to PostgreSQL)

A one-shot Kubernetes Job that copies data from an existing SQLite PVC into PostgreSQL. See [Deployment Modes](../docs/deployment-modes.md) for step-by-step instructions.

| Parameter | Description | Default |
|-----------|-------------|---------|
| `migration.enabled` | Create the migration Job | `false` |
| `migration.sqliteFilename` | SQLite filename inside the PVC | `krawl.db` |
| `migration.batchSize` | Rows per INSERT batch | `1000` |
| `migration.dropExisting` | Drop existing PostgreSQL tables before migrating | `false` |
| `migration.existingClaim` | Override the source PVC name | `<release>-krawl-db` |
| `migration.backoffLimit` | Job retry attempts | `3` |
| `migration.ttlSecondsAfterFinished` | Auto-cleanup completed Job after (seconds) | `3600` |

### Behavior Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.behavior.probability_error_codes` | Error code probability (0-100) | `0` |

### Analyzer Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.analyzer.http_risky_methods_threshold` | HTTP risky methods threshold | `0.1` |
| `config.analyzer.violated_robots_threshold` | Violated robots.txt threshold | `0.1` |
| `config.analyzer.uneven_request_timing_threshold` | Uneven request timing threshold | `0.5` |
| `config.analyzer.uneven_request_timing_time_window_seconds` | Time window for request timing analysis | `300` |
| `config.analyzer.user_agents_used_threshold` | User agents threshold | `2` |
| `config.analyzer.attack_urls_threshold` | Attack URLs threshold | `1` |
| `config.analyzer.tlsh_enabled` | TLSH-hash captured payloads/files for near-duplicate campaign clustering (`KRAWL_TLSH_ENABLED`) | `true` |
| `config.analyzer.tlsh_cluster_threshold` | TLSH distance below which a payload joins an existing campaign (`KRAWL_TLSH_CLUSTER_THRESHOLD`) | `150` |
| `config.analyzer.tlsh_campaign_min_events` | A campaign shows only when its payload was seen more than this many times (`KRAWL_TLSH_CAMPAIGN_MIN_EVENTS`) | `10` |
| `config.analyzer.referer_enabled` | Capture the inbound HTTP Referer header for bait-chain tracking (`KRAWL_REFERER_ENABLED`) | `true` |

### Task Batch Sizes

Rows each scheduled task handles per run; the remainder is picked up next run.
Raise them when a backlog never drains — bigger batches cost pod memory.

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.tasks.analyze_ips_batch` | IPs scored per `analyze-ips` run (`KRAWL_TASKS_ANALYZE_IPS_BATCH`) | `2000` |
| `config.tasks.extract_metadata_batch` | Logs parsed per `extract-request-metadata` run (`KRAWL_TASKS_EXTRACT_METADATA_BATCH`) | `500` |
| `config.tasks.extract_files_batch` | Logs scanned per `extract-captured-files` run (`KRAWL_TASKS_EXTRACT_FILES_BATCH`) | `500` |
| `config.tasks.hash_payloads_batch` | Logs hashed per `hash-payloads` run (`KRAWL_TASKS_HASH_PAYLOADS_BATCH`) | `500` |
| `config.tasks.hash_payloads_chunk` | Raw requests held in memory at once inside a `hash-payloads` batch (`KRAWL_TASKS_HASH_PAYLOADS_CHUNK`) | `50` |
| `config.tasks.hash_files_batch` | Captured files back-filled per `hash-payloads` run (`KRAWL_TASKS_HASH_FILES_BATCH`) | `50` |
| `config.tasks.cleanup_batch` | Rows per `pre-retention-cleanup` pass (`KRAWL_TASKS_CLEANUP_BATCH`) | `1000` |
| `config.tasks.retention_delete_batch` | Rows per `db-retention` delete transaction (`KRAWL_TASKS_RETENTION_DELETE_BATCH`) | `10000` |

### Crawl Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.crawl.infinite_pages_for_malicious` | Infinite pages for malicious crawlers | `true` |
| `config.crawl.max_pages_limit` | Maximum pages limit for legitimate crawlers | `250` |
| `config.crawl.ban_duration_seconds` | IP ban duration in seconds | `600` |

### Ignored IPs

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.ignored_ips` | List of IPs / CIDR ranges (IPv4/IPv6) never tracked, banned, exported, or persisted — and purged from the database on startup | loopback, RFC1918, link-local, CGNAT ranges |

### Banlist Federation

Publish this instance's banlist on an unauthenticated path and merge lists pulled from other Krawl instances (or any plain-text IP list).

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.banlist.export_path` | Public banlist download path, e.g. `/public_banlist.txt`. Supports the same `?categories=` / `?fwtype=` / `?max_last_seen_age=` parameters as the main API, and also defaults to IPs seen in the last 30 days (`max_last_seen_age=0` for all time). Empty = disabled | `""` |
| `config.banlist.sources` | Upstream banlist URLs to fetch and merge | `[]` |
| `config.banlist.refresh_interval` | Seconds between upstream fetches | `3600` |

### Enrichment

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.enrichment.vpndetection_enabled` | Also look each newly seen IPv4 attacker up on VPNDetection and mark its VPN, Tor and proxy hits `is_proxy` | `false` |
| `config.enrichment.vpndetection_api_key` | Optional VPNDetection key; stored in a chart-managed Secret and injected as `KRAWL_VPNDETECTION_API_KEY` | `""` |
| `config.enrichment.offline_mmdb_enabled` | Read geolocation from local MMDB files instead of ip-api.com; mount the files with `extraVolumes` / `extraVolumeMounts` | `false` |
| `config.enrichment.offline_mmdb_path` | Path to a local MMDB file in the GeoLite2-City or GeoLite2-Country layout | `""` |
| `config.enrichment.offline_asn_mmdb_path` | Optional path to a local MMDB file in the GeoLite2-ASN layout | `""` |

### Tarpit

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.tarpit.enabled` | Trap AI agents with slow responses and random text | `false` |
| `config.tarpit.delay_seconds` | Extra delay added to each response when the tarpit is active | `5` |

### Deception Pages

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.deception.import_pages` | Auto-import HTML deception pages from `src/templates/deception/` at startup | `true` |
| `config.deception.custom_js` | Your own JavaScript, without `<script>` tags, added to every deception and trap page (never to the dashboard) | `""` |
| `customTemplate.enabled` | Mount a custom honeypot page template at `/etc/krawl/templates/custom_page.html` | `false` |
| `customTemplate.content` | Inline HTML for that template | Example page |

### Metrics and Monitoring

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.metrics.enabled` | Expose Prometheus metrics at `/<dashboard.secret_path>/metrics` | `true` |
| `config.logging.level` | Log level (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`) | `INFO` |
| `serviceMonitor.enabled` | Create a Prometheus Operator `ServiceMonitor`. Requires `config.metrics.enabled` and an explicitly set `config.dashboard.secret_path` (the metrics path is derived from it) | `false` |
| `serviceMonitor.interval` / `.scrapeTimeout` | Scrape interval and timeout | `30s` / `10s` |
| `serviceMonitor.labels` | Extra labels so your Prometheus `serviceMonitorSelector` matches (e.g. `release: kube-prometheus-stack`) | `{}` |
| `serviceMonitor.honorLabels` / `.relabelings` / `.metricRelabelings` | Passed through to the ServiceMonitor endpoint | `false` / `[]` / `[]` |
| `grafanaDashboard.enabled` | Ship the Krawl Grafana dashboard as a ConfigMap for the Grafana sidecar to discover | `false` |
| `grafanaDashboard.label` / `.labelValue` | Label the sidecar watches for | `grafana_dashboard` / `"1"` |
| `grafanaDashboard.namespace` | Namespace the sidecar watches, when not the release namespace (e.g. `cattle-monitoring-system`) | `""` |
| `grafanaDashboard.annotations` | Extra annotations on the dashboard ConfigMap | `{}` |

### Bundled Local LLM (optional)

Deploy Ollama and/or llama.cpp alongside Krawl for AI deception pages without an external provider. Point `config.ai.openai_base_url` at `http://<release-name>-ollama:8080/v1` or `http://<release-name>-llamacpp:8080/v1`.

| Parameter | Description | Default |
|-----------|-------------|---------|
| `llm.ollama.enabled` | Deploy Ollama | `false` |
| `llm.ollama.model` / `.pullModel` | Model to serve and whether to pull it on startup | `qwen:1.8b` / `true` |
| `llm.ollama.persistence.enabled` / `.size` | Persistent volume for downloaded models | `true` / `5Gi` |
| `llm.llamaCpp.enabled` | Deploy llama.cpp | `false` |

### Resource Limits

| Parameter | Description | Default |
|-----------|-------------|---------|
| `resources.limits.cpu` | CPU limit | `500m` |
| `resources.limits.memory` | Memory limit | `512Mi` |
| `resources.requests.cpu` | CPU request | `100m` |
| `resources.requests.memory` | Memory request | `128Mi` |
| `runtime.limitConcurrency` | Maximum in-flight Uvicorn requests per pod before shedding with 503 | `512` |
| `runtime.backlog` | TCP accept backlog per pod | `256` |
| `runtime.keepAliveSeconds` | Idle HTTP keep-alive timeout | `5` |
| `runtime.gracefulShutdownSeconds` | Uvicorn graceful shutdown deadline | `30` |
| `runtime.limitMaxRequests` | Recycle a pod process after this many requests (`0` disables) | `0` |
| `runtime.terminationGracePeriodSeconds` | Kubernetes termination grace period | `45` |
| `runtime.preStopDelaySeconds` | Delay before SIGTERM so endpoints propagate | `5` |
| `service.sessionAffinity` | Service affinity (`None` recommended because scalable state is shared) | `None` |
| `probes.*` | Startup, readiness and liveness probe timing | see `values.yaml` |

### Network Policy

| Parameter | Description | Default |
|-----------|-------------|---------|
| `networkPolicy.enabled` | Enable network policy | `true` |

### Retrieving Dashboard Path

Check server startup logs or get the secret with 

```bash
kubectl get secret krawl-server -n krawl-system \
  -o jsonpath='{.data.dashboard-path}' | base64 -d && echo
```

## Usage Examples

### Scalable with bundled PostgreSQL and Redis (default)

```bash
helm install krawl oci://ghcr.io/blessedrebus/krawl-chart --version 3.1.2 \
  --set replicaCount=3 \
  --set postgres.password=your-password \
  --set redis.password=your-redis-password \
  --set ingress.hosts[0].host=honeypot.example.com
```

### Scalable with external PostgreSQL and Redis

```bash
helm install krawl oci://ghcr.io/blessedrebus/krawl-chart --version 3.1.2 \
  --set replicaCount=3 \
  --set postgres.enabled=false \
  --set postgres.host=your-postgres-host \
  --set postgres.password=your-password \
  --set redis.enabled=false \
  --set redis.host=your-redis-host \
  --set redis.password=your-redis-password \
  --set ingress.hosts[0].host=honeypot.example.com
```

### Standalone with custom settings

```bash
helm install krawl oci://ghcr.io/blessedrebus/krawl-chart --version 3.1.2 \
  --set mode=standalone \
  --set postgres.enabled=false \
  --set redis.enabled=false \
  --set ingress.hosts[0].host=honeypot.example.com \
  --set config.canary.token_url=https://canarytokens.com/your-token
```

### Run migration from SQLite to PostgreSQL

See [Deployment Modes — Migration](../docs/deployment-modes.md#migrating-data-from-standalone-to-scalable) for detailed step-by-step instructions.

```bash
helm upgrade krawl ./helm \
  --set replicaCount=0 \
  --set migration.enabled=true \
  --set postgres.password=your-password
```

## Upgrading

```bash
helm upgrade krawl oci://ghcr.io/blessedrebus/krawl-chart --version 3.1.2 -f values.yaml
```

### PostgreSQL password

PostgreSQL reads its password only when the volume is created, so an upgrade never needs a new one
and changing just the value locks Krawl out. To change it on a running install:

```bash
kubectl exec -it -n krawl-system statefulset/krawl-postgres -- psql -U krawl -d krawl -c '\password krawl'
helm upgrade krawl oci://ghcr.io/blessedrebus/krawl-chart --version 3.1.2 -f values.yaml \
  --set postgres.password=the-same-new-password
```

`postgres.generatePassword=true` keeps the password already stored in the `krawl-postgres` Secret,
so it is safe to turn on for an existing install, but it does not replace a default password there.
Leave it off with Argo CD and other tools that render the chart without reading the cluster.

## Uninstalling

```bash
helm uninstall krawl -n krawl-system
```

## Troubleshooting

### Check chart syntax

```bash
helm lint ./helm
```

### Dry run to verify values

```bash
helm install krawl ./helm --dry-run --debug
```

### Check deployed configuration

```bash
kubectl get configmap krawl-config -o yaml
```

### View pod logs

```bash
kubectl logs -l app.kubernetes.io/name=krawl
```

## Chart Files

- `Chart.yaml` - Chart metadata
- `values.yaml` - Default configuration values
- `values-minimal.yaml` - Minimal scalable mode example
- `values-standalone.yaml` - Minimal standalone mode example
- `files/grafana-dashboard.json` - Grafana dashboard embedded by the dashboard ConfigMap
- `templates/` - Kubernetes resource templates
  - `deployment.yaml` - Krawl deployment (branches on `mode` for strategy, env vars, volumes)
  - `service.yaml` - Service configuration
  - `configmap.yaml` - Application configuration
  - `secret.yaml` - Dashboard password secret
  - `secret-scalable.yaml` - PostgreSQL and Redis password secrets (scalable mode only)
  - `secret-ai.yaml` - AI/LLM API key secret (`aiExistingSecret` skips it)
  - `secret-canary.yaml` - Canary token URL secret
  - `secret-cloudflare.yaml` - CloudFlare account ID and auth token secret
  - `postgres.yaml` - Bundled PostgreSQL StatefulSet, Service, and PVC (scalable mode, `postgres.enabled`)
  - `redis.yaml` - Bundled Redis StatefulSet, Service, and PVC (scalable mode, `redis.enabled`)
  - `pvc.yaml` - Persistent volume claim (standalone mode only)
  - `migration-job.yaml` - SQLite to PostgreSQL migration Job
  - `ingress.yaml` - Ingress configuration
  - `network-policy.yaml` - Network policies
  - `servicemonitor.yaml` - Prometheus Operator ServiceMonitor (`serviceMonitor.enabled`)
  - `grafana-dashboard.yaml` - Grafana dashboard ConfigMap (`grafanaDashboard.enabled`), rendering `files/grafana-dashboard.json`
  - `custom-template-configmap.yaml` - Custom honeypot page template (`customTemplate.enabled`)
  - `llm.yaml` - Bundled Ollama / llama.cpp workloads (`llm.*.enabled`)
  - `_helpers.tpl` - Shared template helpers

## Support

For issues and questions, please visit the [Krawl GitHub repository](https://github.com/BlessedRebuS/Krawl).
