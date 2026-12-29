#!/bin/bash
# Blocks the attackers known to Krawl with an nftables set and one drop rule.
#
# Only the IP list is downloaded. Every line must be a plain IP address, and
# this script builds the rules itself, so nothing received is ever executed.
# Safe to run repeatedly: existing elements stay, and nothing is duplicated.
set -euo pipefail

# Configuration
KRAWL_URL="https://your-krawl-instance/your-dashboard-path"

SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO="sudo"

OCTET='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
IPV4="^${OCTET}(\.${OCTET}){3}$"
IPV6='^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$'

LIST="$(curl -fsS "${KRAWL_URL}/api/export-ips?categories=attacker&fwtype=raw" | tr -d '\r')" || {
  echo "Error: failed to fetch the IP list from Krawl" >&2
  exit 1
}
if [ -z "${LIST}" ]; then
  echo "Nothing to block"
  exit 0
fi

V4="$(grep -E "${IPV4}" <<<"${LIST}" | sort -u || true)"
V6="$(grep -E "${IPV6}" <<<"${LIST}" | sort -u || true)"
SKIPPED="$(grep -Evc "${IPV4}|${IPV6}" <<<"${LIST}" || true)"
[ "${SKIPPED}" -eq 0 ] || echo "Warning: skipped ${SKIPPED} lines that are not IP addresses" >&2
if [ -z "${V4}${V6}" ]; then
  echo "Error: no IP address in the response, check KRAWL_URL" >&2
  exit 1
fi

# An existing input chain is used as it is, whatever its priority or policy.
CHAIN="$(${SUDO} nft list chain inet filter input 2>/dev/null || true)"

# add_set <set name> <address type> <ip|ip6> <IPs, one per line>
add_set() {
  [ -n "$4" ] || return 0
  echo "add set inet filter $1 { type $2; }"
  echo "add element inet filter $1 { $(paste -sd, <<<"$4") }"
  grep -q "$3 saddr @$1 " <<<"${CHAIN}" ||
    echo "add rule inet filter input $3 saddr @$1 counter drop"
}

# One transaction: either everything is applied or nothing is.
{
  echo "add table inet filter"
  [ -n "${CHAIN}" ] ||
    echo "add chain inet filter input { type filter hook input priority 0; }"
  add_set blacklist ipv4_addr ip "${V4}"
  add_set blacklist6 ipv6_addr ip6 "${V6}"
} | ${SUDO} nft -f -

echo "Krawl nftables rules updated: $(printf '%s\n%s\n' "${V4}" "${V6}" | grep -c .) IPs in the export"
