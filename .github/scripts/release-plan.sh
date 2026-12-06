#!/usr/bin/env bash
# Decides what release.yml does for a push: build? release? under which tag?
#
# Inputs (env):
#   BRANCH         dev or main
#   CHART_VERSION  `version` from helm/Chart.yaml, plain x.y.z
#   APP_VERSION    `appVersion` from helm/Chart.yaml, must equal CHART_VERSION
#   EXISTING       newline-separated tag names: git tags plus release tag
#                  names, drafts included. Duplicates are fine.
#   TAGGED         newline-separated git tags only. A draft release has a
#                  name in EXISTING but no tag yet.
#
# Outputs (key=value appended to $GITHUB_OUTPUT):
#   build, release, tag, version, base_version, prerelease, latest,
#   notes_start_tag
#
# Kept free of git and gh calls so release-plan.test.sh can exercise it.
set -euo pipefail

die() {
  echo "::error::$1"
  exit 1
}

V="${CHART_VERSION:-}"
STABLE='^v[0-9]+\.[0-9]+\.[0-9]+$'

[[ "v$V" =~ $STABLE ]] || die "Chart.yaml version '$V' is not a plain x.y.z version"
[ "$V" = "${APP_VERSION:-}" ] ||
  die "Chart.yaml version ($V) and appVersion (${APP_VERSION:-}) differ; the release pipeline needs them equal"

case "${BRANCH:-}" in
  dev)
    tag="v$V-dev" version="$V-dev" prerelease=true latest=false
    ;;
  main)
    tag="v$V" version="$V" prerelease=false latest=true
    ;;
  *)
    die "releases are cut from dev and main only, not '${BRANCH:-}'"
    ;;
esac

# latest follows the highest stable version. A hotfix on an older line must not
# pull it back from a newer release, drafts included: their image is out.
if [ "$latest" = true ]; then
  highest="$({
    grep -E "$STABLE" <<< "${EXISTING:-}" || true
    echo "v$V"
  } | sort -V | tail -n1)"
  [ "$highest" = "v$V" ] || latest=false
fi

if grep -qxF "$tag" <<< "${EXISTING:-}"; then
  release=false
else
  release=true
fi

# dev rebuilds on every push so the -dev image follows the branch. main builds
# a version once: rebuilding would overwrite an image people already pulled.
build=true
if [ "$BRANCH" = main ] && [ "$release" = false ]; then
  build=false
  echo "::warning::$tag is already released: nothing is built or published. Bump the version in helm/Chart.yaml to ship this change."
fi

# Highest stable tag strictly below this version, so the notes of a stable
# release do not start at its own -dev tag, and a hotfix on an older line does
# not start at a newer one. Taken from real git tags: the notes cannot start at
# the name of a draft that was never published.
notes_start_tag="$(
  {
    grep -E "$STABLE" <<< "${TAGGED:-}" || true
    echo "v$V"
  } | sort -V -u | awk -v t="v$V" '$0 == t { print prev; exit } { prev = $0 }'
)"

{
  echo "build=$build"
  echo "release=$release"
  echo "tag=$tag"
  echo "version=$version"
  echo "base_version=$V"
  echo "prerelease=$prerelease"
  echo "latest=$latest"
  echo "notes_start_tag=$notes_start_tag"
} >> "${GITHUB_OUTPUT:-/dev/stdout}"
