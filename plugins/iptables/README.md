# Iptables + Krawl Integration

Automatically block malicious IPs detected by Krawl using iptables firewall rules.

## Prerequisites

- Linux system with iptables installed
- Krawl running with API accessible
- Root/sudo access
- Curl for HTTP requests
- Cron for scheduling

## Quick Setup

### 1. Get the script

Copy [`krawl-iptables.sh`](krawl-iptables.sh) to the firewall host, set `KRAWL_URL` at the top to
your Krawl address and dashboard path, and make it executable. Keep it writable by root
only, since it runs as root:

```bash
sudo install -o root -g root -m 755 krawl-iptables.sh /usr/local/sbin/krawl-iptables.sh
```

### 2. Test it

```bash
sudo /usr/local/sbin/krawl-iptables.sh
```

### 3. Schedule with Cron

```bash
sudo crontab -e
```

Add this line to update rules every hour:
```bash
0 * * * * /usr/local/sbin/krawl-iptables.sh
```

## Commands

### View blocked IPs
```bash
sudo iptables -L INPUT -n | grep DROP
```

### Manually block an IP
```bash
sudo iptables -A INPUT -s 192.0.2.100 -j DROP
```

### Manually unblock an IP
```bash
sudo iptables -D INPUT -s 192.0.2.100 -j DROP
```

### List all rules with statistics
```bash
sudo iptables -L INPUT -n -v
```

### Save rules (survive reboot)
```bash
sudo iptables-save > /etc/iptables/rules.v4
```

### Load rules on boot
```bash
sudo apt-get install iptables-persistent
sudo iptables-save > /etc/iptables/rules.v4
```

## How It Works

1. The script downloads the plain IP list from Krawl (`/api/export-ips?categories=attacker&fwtype=raw`)
2. It ignores every line that is not an IP address, so nothing received is ever executed
3. It adds one `DROP` rule to the `INPUT` chain for each IP that has none yet (`ip6tables` for IPv6)

Existing rules are never removed or duplicated, so it can run as often as you like.

## Upgrading from an older script

Versions up to 3.0.5 downloaded a shell script from Krawl to a fixed file in `/tmp` and ran
it as root. Replace your copy with the current script: anyone able to change that response,
or to create that file first, could run commands as root. Your existing rules are kept.
