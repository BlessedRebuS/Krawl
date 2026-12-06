#!/usr/bin/env bash
# Self-check for release-plan.sh. Run: bash .github/scripts/release-plan.test.sh
set -uo pipefail

SCRIPT="$(dirname "$0")/release-plan.sh"
OUT="$(mktemp)"
LOG="$(mktemp)"
trap 'rm -f "$OUT" "$LOG"' EXIT
CASE=""
RC=0

# run <case name> <branch> <chart version> <app version> <existing tags...>
run() {
  CASE="$1"
  local branch="$2" chart="$3" app="$4"
  shift 4
  : > "$OUT"
  local existing
  existing="$(printf '%s\n' "$@")"
  # TAGS_ONLY, when set, stands for the tags that exist in git; without it
  # every existing name is a real tag.
  BRANCH="$branch" CHART_VERSION="$chart" APP_VERSION="$app" \
    EXISTING="$existing" TAGGED="${TAGS_ONLY-$existing}" GITHUB_OUTPUT="$OUT" \
    bash "$SCRIPT" > "$LOG" 2>&1
  RC=$?
}

fail() {
  echo "FAIL [$CASE]: $1"
  echo "--- outputs"; cat "$OUT"
  echo "--- log"; cat "$LOG"
  exit 1
}

expect() { grep -qxF "$1=$2" "$OUT" || fail "expected $1=$2"; }
expect_ok() { [ "$RC" -eq 0 ] || fail "expected exit 0, got $RC"; }
expect_error() { [ "$RC" -ne 0 ] || fail "expected a non-zero exit"; }
expect_log() { grep -qF "$1" "$LOG" || fail "expected '$1' in the log"; }

run "dev, new version" dev 3.0.1 3.0.1 v3.0.0 v2.4.0
expect_ok
expect build true
expect release true
expect tag v3.0.1-dev
expect version 3.0.1-dev
expect base_version 3.0.1
expect prerelease true
expect latest false
expect notes_start_tag v3.0.0

run "dev, pre-release already cut" dev 3.0.1 3.0.1 v3.0.0 v3.0.1-dev
expect_ok
expect build true
expect release false

run "main, new version" main 3.0.1 3.0.1 v3.0.0 v3.0.1-dev
expect_ok
expect build true
expect release true
expect tag v3.0.1
expect version 3.0.1
expect prerelease false
expect latest true
expect notes_start_tag v3.0.0

run "main, already released" main 3.0.1 3.0.1 v3.0.0 v3.0.1
expect_ok
expect build false
expect release false
expect_log "::warning::"

run "notes start tag uses version sort" main 2.10.1 2.10.1 v2.9.0 v2.10.0
expect_ok
expect notes_start_tag v2.10.0

run "hotfix below a newer release" main 3.0.1 3.0.1 v3.0.0 v3.1.0
expect_ok
expect notes_start_tag v3.0.0

run "hotfix below a newer release does not take latest" main 3.0.1 3.0.1 v3.0.0 v3.1.0
expect_ok
expect latest false

# A draft has a release name but no git tag yet; notes cannot start from it.
TAGS_ONLY="v3.0.0" run "unpublished draft is not a notes start tag" main 3.0.2 3.0.2 v3.0.0 v3.0.1
expect_ok
expect release true
expect notes_start_tag v3.0.0

run "first release ever" main 1.0.0 1.0.0
expect_ok
expect release true
expect notes_start_tag ""

run "version and appVersion differ" main 3.0.1 3.0.0 v3.0.0
expect_error
expect_log "::error::"

run "malformed version" main 3.0 3.0 v3.0.0
expect_error

run "unsupported branch" feature-x 3.0.1 3.0.1 v3.0.0
expect_error

echo ok
