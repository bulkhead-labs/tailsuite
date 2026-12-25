#!/bin/sh
# Push Formula/tailsuite.rb to bulkhead-labs/homebrew-tap-tailsuite's default branch
# with HOMEBREW_TAP_TOKEN, the GitHub App installation token (decisions 0045, 0047).
# Usage: scripts/push-formula.sh <formula-file> <tag>
set -eu

file=${1:?missing formula file}
tag=${2:?missing tag}
: "${HOMEBREW_TAP_TOKEN:?missing HOMEBREW_TAP_TOKEN}"
repository="bulkhead-labs/homebrew-tap-tailsuite"
path="Formula/tailsuite.rb"

[ -s "$file" ] || { echo "push-formula: $file is missing or empty" >&2; exit 1; }
printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' \
  || { echo "push-formula: tag ${tag} is not vX.Y.Z" >&2; exit 1; }

branch=$(GH_TOKEN="$HOMEBREW_TAP_TOKEN" gh api "repos/${repository}" --jq .default_branch)
[ -n "$branch" ] || { echo "push-formula: could not read ${repository}'s default branch" >&2; exit 1; }
printf '%s\n' "$branch" | grep -Eq '^[A-Za-z0-9._/-]+$' \
  || { echo "push-formula: refusing unsafe default branch name for ${repository}" >&2; exit 1; }

errfile=$(mktemp "${TMPDIR:-/tmp}/push-formula.XXXXXX")
trap 'rm -f "$errfile"' EXIT
trap 'exit 1' HUP INT TERM
if existing=$(GH_TOKEN="$HOMEBREW_TAP_TOKEN" gh api "repos/${repository}/contents/${path}?ref=${branch}" --jq .sha 2>"$errfile"); then
  :
else
  # A missing formula is a 404; any other error must fail closed.
  if grep -q 'HTTP 404' "$errfile" || printf '%s\n' "$existing" | grep -Eq '"status"[[:space:]]*:[[:space:]]*"404"'; then
    existing=""
  else
    cat "$errfile" >&2
    echo "push-formula: could not read ${repository}/${path} on ${branch}" >&2
    exit 1
  fi
fi
if [ -n "$existing" ]; then
  printf '%s\n' "$existing" | grep -Eq '^[0-9a-f]{40}$' \
    || { echo "push-formula: existing sha for ${path} is not a 40-hex commit id" >&2; exit 1; }
fi
content=$(base64 < "$file" | tr -d '\n\r')
printf '%s\n' "$content" | grep -Eq '^[A-Za-z0-9+/=]+$' \
  || { echo "push-formula: encoded content is not safe base64" >&2; exit 1; }
# Values are validated above, so no JSON escaping is needed.
if [ -n "$existing" ]; then
  body=$(printf '{"message":"tailsuite %s","content":"%s","branch":"%s","sha":"%s"}' "$tag" "$content" "$branch" "$existing")
else
  body=$(printf '{"message":"tailsuite %s","content":"%s","branch":"%s"}' "$tag" "$content" "$branch")
fi
printf '%s' "$body" | GH_TOKEN="$HOMEBREW_TAP_TOKEN" gh api --method PUT "repos/${repository}/contents/${path}" --input - >/dev/null
echo "Pushed ${path} for ${tag} to ${repository} (${branch})"
