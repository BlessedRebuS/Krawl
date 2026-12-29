#!/bin/bash
# Imports Krawl's attacker list into CrowdSec as ban decisions.
# CrowdSec owns enforcement, so Krawl only supplies the decisions and a duration.

# Configuration
KRAWL_URL="https://your-krawl-instance/your-dashboard-path"
CATEGORIES="attacker"
# Optional: also export IPs pulled from the configured upstream banlists
MERGE_BANLISTS="false"
# Optional: leave out IPs not seen within this age (e.g. 30d), so their
# CrowdSec decisions expire. Empty exports every categorized IP.
MAX_LAST_SEEN_AGE=""

OUT="$(mktemp /tmp/krawl_crowdsec.XXXXXX.json)"
trap 'rm -f "${OUT}"' EXIT

# Fetch CrowdSec decisions from the Krawl export API
curl -fsS "${KRAWL_URL}/api/export-ips?categories=${CATEGORIES}&fwtype=crowdsec&merge_banlists=${MERGE_BANLISTS}&max_last_seen_age=${MAX_LAST_SEEN_AGE}" -o "${OUT}" || {
  echo "Error: Krawl export failed"
  exit 1
}

# curl -f already failed on HTTP errors, so an empty body means no IP matched.
if [ ! -s "${OUT}" ]; then
  echo "Nothing to import"
  exit 0
fi

# Import them. Decisions already present are skipped by CrowdSec.
if ! cscli decisions import -i "${OUT}" --format json; then
  echo "Error: cscli decisions import failed"
  exit 1
fi

echo "Krawl decisions imported into CrowdSec"
