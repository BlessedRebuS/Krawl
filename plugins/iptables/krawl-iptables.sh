#!/bin/bash
# Blocks the attackers known to Krawl with one iptables DROP rule per IP.
#
# Only the IP list is downloaded. Every line must be a plain IP address, and
# this script builds the rules itself, so nothing received is ever executed.
# Safe to run repeatedly: existing rules stay, and only missing ones are added.
set -euo pipefail

# Configuration
KRAWL_URL="https://your-krawl-instance/your-dashboard-path"

SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO="sudo"

OCTET='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
IPV4="^${OCTET}(\.${OCTET}){3}$"
IPV6='^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$'

# add_missing <iptables|ip6tables> <prefix length> <IPs, one per line>
add_missing() {
  local cmd="$1" prefix="$2" ips="$3" new
  # Lines of the wanted rules that are not in the INPUT chain yet.
  new="$(awk -v prefix="${prefix}" '
    NR == FNR { have[$0] = 1; next }
    $0 != "" {
      rule = "-A INPUT -s " tolower($0) "/" prefix " -j DROP"
      if (!(rule in have)) { have[rule] = 1; print rule }
    }' <(${SUDO} "${cmd}" -w -S INPUT) <(printf '%s\n' "${ips}"))"
  # An IPv6 address has several spellings: ask ip6tables about the leftovers.
  if [ "${cmd}" = ip6tables ] && [ -n "${new}" ]; then
    new="$(while read -r _ chain rule; do
      # shellcheck disable=SC2086  # the rule is built above, split on purpose
      ${SUDO} ip6tables -w -C ${chain} ${rule} 2>/dev/null </dev/null ||
        echo "-A ${chain} ${rule}"
    done <<<"${new}")"
  fi
  [ -n "${new}" ] || return 0
  printf '*filter\n%s\nCOMMIT\n' "${new}" | ${SUDO} "${cmd}-restore" -w --noflush
  ADDED=$((ADDED + $(wc -l <<<"${new}")))
}

LIST="$(curl -fsS "${KRAWL_URL}/api/export-ips?categories=attacker&fwtype=raw" | tr -d '\r')" || {
  echo "Error: failed to fetch the IP list from Krawl" >&2
  exit 1
}
if [ -z "${LIST}" ]; then
  echo "Nothing to block"
  exit 0
fi

V4="$(grep -E "${IPV4}" <<<"${LIST}" || true)"
V6="$(grep -E "${IPV6}" <<<"${LIST}" || true)"
SKIPPED="$(grep -Evc "${IPV4}|${IPV6}" <<<"${LIST}" || true)"
[ "${SKIPPED}" -eq 0 ] || echo "Warning: skipped ${SKIPPED} lines that are not IP addresses" >&2
if [ -z "${V4}${V6}" ]; then
  echo "Error: no IP address in the response, check KRAWL_URL" >&2
  exit 1
fi

ADDED=0
[ -z "${V4}" ] || add_missing iptables 32 "${V4}"
if [ -n "${V6}" ]; then
  if command -v ip6tables-restore >/dev/null; then
    add_missing ip6tables 128 "${V6}"
  else
    echo "Warning: ip6tables not found, IPv6 addresses not blocked" >&2
  fi
fi

echo "Krawl iptables rules updated: ${ADDED} added"
