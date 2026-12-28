#!/bin/sh
# Preflight for the release job (decision 0045): nothing publishes unless
# this passes. Values come from the runner's environment; secrets are
# checked for presence only and never printed.
set -eu
PATH="$PATH:/usr/local/bin:/usr/bin:/bin"

fail() {
  printf 'release preflight: %s\n' "$*" >&2
  exit 1
}

tag=${GITHUB_REF_NAME:-}
[ -n "$tag" ] || fail "GITHUB_REF_NAME is not set"
printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || fail "tag ${tag} is not vX.Y.Z"
[ "${GITHUB_REF:-}" = "refs/tags/${tag}" ] || fail "GITHUB_REF ${GITHUB_REF:-} is not refs/tags/${tag}"
[ "${GITHUB_REPOSITORY:-}" = "bulkhead-labs/tailsuite" ] || fail "release must run in bulkhead-labs/tailsuite"
[ -n "${GITHUB_SHA:-}" ] || fail "GITHUB_SHA is not set"
[ -n "${GITHUB_RUN_ID:-}" ] || fail "GITHUB_RUN_ID is not set"
[ -n "${GITHUB_ACTOR:-}" ] || fail "GITHUB_ACTOR is not set"
[ -n "${GITHUB_TOKEN:-}" ] || fail "GITHUB_TOKEN is not set"
[ -n "${HOMEBREW_TAP_TOKEN:-}" ] || fail "HOMEBREW_TAP_TOKEN is not set (the GitHub App token; decision 0047)"
[ -n "${GHCR_TOKEN:-}" ] || fail "GHCR_TOKEN is not set in the release environment (a classic PAT owned by the tag pusher; decision 0047)"

# The Action at this commit installs the release that action/version names,
# so it must be this one (decision 0052).
action_version=$(cat "$(dirname -- "$0")/../action/version") || fail "action/version can't be read"
[ "$action_version" = "$tag" ] || fail "action/version says ${action_version}, not ${tag}: set it on main before the tag"

head=$(git rev-parse HEAD)
[ "$head" = "$GITHUB_SHA" ] || fail "checked-out commit ${head} is not GITHUB_SHA ${GITHUB_SHA}"
tag_commit=$(git rev-parse "refs/tags/${tag}^{commit}" 2>/dev/null) || fail "tag ${tag} is missing from the checkout"
[ "$tag_commit" = "$head" ] || fail "tag ${tag} points to ${tag_commit}, not HEAD ${head}"

releases=$(GH_TOKEN="$GITHUB_TOKEN" gh api "repos/${GITHUB_REPOSITORY}/releases?per_page=100" --paginate --jq '.[].tag_name') || fail "could not list releases"
if printf '%s\n' "$releases" | grep -Fxq "$tag"; then
  fail "a release or draft already exists for ${tag}"
fi

tap="bulkhead-labs/homebrew-tap-tailsuite"
accessible=$(GH_TOKEN="$HOMEBREW_TAP_TOKEN" gh api --paginate installation/repositories --jq '.repositories[].full_name') \
  || fail "could not list repositories the minted tap token can access"
[ "$accessible" = "$tap" ] || fail "the minted tap token must be able to access exactly ${tap}"
# Write access is granted by the App token mint step's permission-contents: write.

printf '%s' "$GHCR_TOKEN" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin >/dev/null || fail "GHCR login failed"
docker buildx version >/dev/null 2>&1 || fail "docker buildx is not available"
if docker buildx imagetools inspect "ghcr.io/bulkhead-labs/tailsuite:${tag}" >/dev/null 2>&1; then
  fail "ghcr.io/bulkhead-labs/tailsuite:${tag} already exists"
fi
goreleaser check >/dev/null || fail "goreleaser check failed"

printf 'Preflight passed for tailsuite %s\n' "$tag"
