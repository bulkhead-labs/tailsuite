#!/usr/bin/env bash
# Install the one release that action/version names (decision 0052). The
# script that does it is scripts/install.sh.in, from the same commit as this
# file: it checks the release's signature against the exact identity of its
# release workflow before it runs anything (0013, 0045). Any failure ends the
# job; there's no fallback.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)

fail() {
  printf '::error title=tailsuite::%s\n' "$1"
  printf "## tailsuite: couldn't install\n\n%s The reason is in the job's log.\n\n" "$1" >> "$GITHUB_STEP_SUMMARY"
  exit 1
}

# What's wrong with the job is said before anything is downloaded.
bash "$here/run.sh" check

home="${RUNNER_TEMP:?}/tailsuite-action"
rm -rf -- "$home"
mkdir -p -- "$home"

version=$(cat -- "$here/version")
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "This copy of the Action doesn't name one exact release."

marker='@TAILSUITE_VERSION@'
template=$(cat -- "$here/../scripts/install.sh.in")
script=${template/"$marker"/"$version"}
if [ "$script" = "$template" ] || [[ "$script" == *"$marker"* ]]; then
  fail "This copy of the Action has a broken install script."
fi
printf '%s\n' "$script" > "$home/install.sh"

# pinned: a cosign that's already on the runner isn't trusted with this.
TAILSUITE_COSIGN=pinned TAILSUITE_INSTALL_DIR="$home/bin" TMPDIR="$home" sh "$home/install.sh" \
  || fail "tailsuite $version couldn't be installed and verified, so nothing was tested."
