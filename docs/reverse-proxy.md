# Deploying Behind a Reverse Proxy or CDN

You can configure a reverse proxy or CDN so all web requests land on Krawl by default, and hide your real content behind a secret URL.

## How Krawl Detects the Real Client IP

Krawl reads proxy headers in priority order to determine the real client IP:

| Priority | Header | Set by |
|----------|--------|--------|
| 1 | `CF-Connecting-IP` | Cloudflare |
| 2 | `X-Forwarded-For` | Standard proxy header (nginx, Traefik, HAProxy, etc.) |
| 3 | `X-Real-IP` | nginx convention |

The first header present wins. This means **Cloudflare and similar CDNs work out of the box**, they set `CF-Connecting-IP` which Krawl picks up immediately.

## Customizing the Header Priority

The checked headers and their order are configurable. If your proxy uses a non-standard header, or you want to change the priority, update the `proxy_headers` list.

### config.yaml

Edit `server.proxy_headers` in `config.yaml`:

```yaml
server:
  proxy_headers: [CF-Connecting-IP, X-Forwarded-For, X-Real-IP]
```

Headers are checked in list order — put the one your proxy sets first. For example, if you're behind AWS ALB (which sets `X-Forwarded-For`), move it to the top:

```yaml
server:
  proxy_headers: [X-Forwarded-For, X-Real-IP]
```

Or set `KRAWL_PROXY_HEADERS=X-Forwarded-For,X-Real-IP`.

### Helm Values

Set `config.server.proxy_headers` in your values file:

```yaml
config:
  server:
    proxy_headers:
      - CF-Connecting-IP
      - X-Forwarded-For
      - X-Real-IP
```

## Trusting Only Your Proxy

By default Krawl believes these headers from anyone. A visitor who can reach Krawl can then
choose the IP it is logged under: frame someone else's address, avoid a ban, or get around the
per-IP lockout of the dashboard login. Krawl logs a warning at startup while this is the case.

Set `trusted_proxies` to the addresses your proxy connects **from**, and the headers count only
on those connections. Everyone else is logged under the address they really connect from:

```yaml
server:
  proxy_headers: [X-Forwarded-For]
  trusted_proxies: ["172.18.0.0/16"]
```

Or set `KRAWL_TRUSTED_PROXIES=172.18.0.0/16` (comma-separated), or `config.server.trusted_proxies`
in the Helm values.

| Setup | `trusted_proxies` |
|-------|-------------------|
| nginx on the same host | `127.0.0.1` (`172.16.0.0/12` if Krawl runs in Docker) |
| Proxy in another container | The subnet of their Docker network |
| Kubernetes ingress | The pod CIDR of your cluster |
| Cloudflare in front of nginx | The nginx address **and** the [Cloudflare ranges](https://www.cloudflare.com/ips/) |

Keep two things in mind:

- **List only headers your proxy sets** in `proxy_headers`. Most proxies pass unknown headers
  through, so with nginx alone a visitor could still send `CF-Connecting-IP`.
- **List every proxy in the chain.** Krawl reads `X-Forwarded-For` from the right and stops at the
  first address that is not trusted. If one is missing, all visitors get that proxy's IP.

To check it, open the site through your proxy and look for your own IP in the dashboard.

Docker can hide the real source address (Docker Desktop, or the userland proxy): every direct
connection then seems to come from the Docker gateway. In that case do not publish Krawl's port
to the internet, only the proxy's.

## NGINX Configuration

```nginx
location / {
    proxy_pass http://your-krawl-instance:5000;
    proxy_pass_header Server;

    # Required for Krawl to see the real client IP
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}

location /my-hidden-service {
    proxy_pass https://my-hidden-service;
}
```

> **Important**: The `X-Real-IP` and `X-Forwarded-For` headers are essential. Without them, Krawl sees the proxy's IP instead of the attacker's IP, which breaks IP tracking, reputation scoring, and geolocation.

## Decoy Subdomains

You can create multiple "interesting" looking subdomains that all point to Krawl:

- `admin.example.com`
- `portal.example.com`
- `sso.example.com`
- `login.example.com`
- `vpn.example.com`

Additionally, you may configure your reverse proxy to forward all non-existing subdomains (e.g. `nonexistent.example.com`) to Krawl, so any crawlers guessing subdomains at random will automatically end up at your honeypot.

### Wildcard Subdomain Deception

Pointing a wildcard DNS record (`*.example.com`) at Krawl means any subdomain an attacker guesses, whether it exists or not, lands on your honeypot. This is useful for:

- **Subdomain enumeration scanners**: bots that brute-force thousands of subdomains (`admin.`, `staging.`, `dev.`, `test.`, `vpn.`) hunting for services you haven't registered. With a wildcard DNS record, every guess resolves to Krawl instead of NXDOMAIN, giving early visibility into who's mapping your attack surface. Note that any subdomain you *do* register with its own SSL certificate gets logged publicly regardless (see [crt.sh](https://crt.sh)). Requesting a **wildcard SSL certificate** for `*.rebus.ninja` avoids that leak: one CT log entry instead of one per real subdomain.
- **Abandoned or leaked subdomains**: subdomains referenced in old commits, DNS records, or leaked configs that no longer point at real services. A wildcard catches anyone still probing them.
- **Multi-tenant or multi-brand setups**: if you operate multiple domains or brands, a single Krawl instance can serve as the catch-all for all of them by adding a wildcard Ingress or nginx `server_name` per domain.

### NGINX Wildcard Example

```nginx
server {
    listen 80;
    server_name *.example.com;

    location / {
        proxy_pass http://your-krawl-instance:5000;
        proxy_pass_header Server;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

### Traefik Wildcard Ingress Example

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: krawl
  namespace: krawl-system
spec:
  ingressClassName: traefik
  rules:
    - host: '*.your-krawl-instance.com'
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: krawl
                port:
                  number: 5000
    - host: your-krawl-instance.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: krawl
                port:
                  number: 5000
```