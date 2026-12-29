# Nftables + Krawl Integration

Automatically block malicious IPs detected by Krawl using nftables firewall rules.

## Prerequisites

- Modern Linux system with nftables installed (Ubuntu 22+, Debian 12+, RHEL 9+)
- Krawl running with API accessible
- Root/sudo access
- Curl for HTTP requests
- Cron for scheduling

## Check if your system uses nftables

```bash
sudo nft list tables
```

If this returns tables, use nftables. Otherwise, use iptables.

## Quick Setup

### 1. Get the script

Copy [`krawl-nftables.sh`](krawl-nftables.sh) to the firewall host, set `KRAWL_URL` at the top to
your Krawl address and dashboard path, and make it executable. Keep it writable by root
only, since it runs as root:

```bash
sudo install -o root -g root -m 755 krawl-nftables.sh /usr/local/sbin/krawl-nftables.sh
```

### 2. Test it

```bash
sudo /usr/local/sbin/krawl-nftables.sh
```

### 3. Schedule with Cron

```bash
sudo crontab -e
```

Add this line to update rules every hour:
```bash
0 * * * * /usr/local/sbin/krawl-nftables.sh
```

## Commands

### View blocked IPs
```bash
sudo nft list set inet filter blacklist
```

### Count blocked IPs
```bash
sudo nft list set inet filter blacklist | grep "elements" | wc -w
```

### Manually block an IP
```bash
sudo nft add element inet filter blacklist { 192.0.2.100 }
```

### Manually unblock an IP
```bash
sudo nft delete element inet filter blacklist { 192.0.2.100 }
```

### View all rules
```bash
sudo nft list table inet filter
```

### Clear all blocked IPs
```bash
sudo nft flush set inet filter blacklist
```

## How It Works

1. The script downloads the plain IP list from Krawl (`/api/export-ips?categories=attacker&fwtype=raw`)
2. It ignores every line that is not an IP address, so nothing received is ever executed
3. It creates the `inet filter` table and `input` chain if they are missing, and adds the IPs to the `blacklist` set (`blacklist6` for IPv6)
4. It adds one drop rule per set, once

Everything is applied in one transaction, and existing rules and elements are kept.

## Upgrading from an older script

Versions up to 3.0.5 downloaded a shell script from Krawl to a fixed file in `/tmp` and ran
it as root. Replace your copy with the current script: anyone able to change that response,
or to create that file first, could run commands as root. The rules that version downloaded were
also invalid, so no IP was blocked: check with `sudo nft list set inet filter blacklist`.
