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

branch=$(GH_TOKEN="$HOMEBREW_TAP_TOKEN" gh api "repos/${repository}" --jq .default_branch)
[ -n "$branch" ] || { echo "push-formula: could not read ${repository}'s default branch" >&2; exit 1; }

existing=$(GH_TOKEN="$HOMEBREW_TAP_TOKEN" gh api "repos/${repository}/contents/${path}?ref=${branch}" --jq .sha 2>/dev/null || true)
content=$(base64 < "$file" | tr -d '\n\r')
body=$(jq -n --arg message "tailsuite ${tag}" --arg content "$content" --arg branch "$branch" --arg sha "$existing" \
  '{message: $message, content: $content, branch: $branch} + (if $sha != "" then {sha: $sha} else {} end)')
printf '%s' "$body" | GH_TOKEN="$HOMEBREW_TAP_TOKEN" gh api --method PUT "repos/${repository}/contents/${path}" --input - >/dev/null
echo "Pushed ${path} for ${tag} to ${repository} (${branch})"
