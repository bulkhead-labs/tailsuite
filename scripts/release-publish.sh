#!/bin/sh
# Upload the draft release, assert its assets, push the Homebrew formula,
# and publish last (decision 0045). Only the release job runs this.
set -eu
PATH="$PATH:/usr/local/bin:/usr/bin:/bin"

fail() {
  printf 'release publish: %s\n' "$*" >&2
  exit 1
}

tag=${GITHUB_REF_NAME:-}
[ -n "$tag" ] || fail "GITHUB_REF_NAME is not set"
printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || fail "tag ${tag} is not vX.Y.Z"
[ "${GITHUB_REF:-}" = "refs/tags/${tag}" ] || fail "GITHUB_REF ${GITHUB_REF:-} is not refs/tags/${tag}"
: "${GITHUB_TOKEN:?GITHUB_TOKEN is not set}"
: "${HOMEBREW_TAP_TOKEN:?HOMEBREW_TAP_TOKEN is not set}"
repo="bulkhead-labs/tailsuite"

names=$(.tmp/tailsuite-release release-assets --version "$tag" --dist dist) || fail "could not list release assets"
[ -n "$names" ] || fail "no release assets found"

set -- release create "$tag" --draft --verify-tag --repo "$repo" --title "tailsuite ${tag}" --notes "tailsuite ${tag}"
# shellcheck disable=SC2086 # asset names are validated and contain no whitespace
for name in $names; do
  set -- "$@" "dist/${name}"
done
GH_TOKEN="$GITHUB_TOKEN" gh "$@" >/dev/null || fail "creating the draft release failed"

asset_json=$(GH_TOKEN="$GITHUB_TOKEN" gh release view "$tag" --repo "$repo" --json assets --jq '.assets[].name') || fail "could not read the draft release assets"
actual=$(printf '%s\n' "$asset_json" | sort)
# shellcheck disable=SC2086 # asset names are validated and contain no whitespace
expected=$(printf '%s\n' $names | sort)
[ "$actual" = "$expected" ] || fail "draft release asset list does not match the expected list"

HOMEBREW_TAP_TOKEN="$HOMEBREW_TAP_TOKEN" sh scripts/push-formula.sh dist/Formula/tailsuite.rb "$tag" || fail "pushing the Homebrew formula failed"

GH_TOKEN="$GITHUB_TOKEN" gh release edit "$tag" --repo "$repo" --draft=false >/dev/null || fail "publishing the release failed"
printf 'Published tailsuite %s\n' "$tag"
