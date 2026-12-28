#!/bin/sh
# Build and verify the GoReleaser snapshot archive, then run the built-artifact
# user journey (issue #13, decision 0046).
#
# Usage:
#   scripts/journey.sh [--engine headscale|tailscale] [--record-fixtures]
#   scripts/journey.sh --installed-bin /path/to/tailsuite [--engine ...] [--record-fixtures]
#   scripts/journey.sh --action
#
# --action runs the GitHub Action's own steps on synthetic pull requests
# instead (decision 0052), with the snapshot binary in place of the release
# it would install. With --installed-bin nothing is replaced: the Action
# installs the release that action/version names.
#
# The default builds a GoReleaser snapshot, checks checksums.txt, checks the
# binary's snapshot version and both embedded Linux agents, and runs the
# journey with TAILSUITE_BIN pointing at that extracted binary. --installed-bin
# is for the release tier's installed release binary. Temporary data lives
# under RUNNER_TEMP or /var/tmp, never /tmp.
set -eu

fail() {
  printf 'journey: %s\n' "$*" >&2
  exit 1
}

usage() {
  sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'
}

engine=headscale
record=0
action=0
installed_bin=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --engine)
      [ "$#" -ge 2 ] || fail "--engine needs a value"
      engine=$2
      shift 2
      ;;
    --engine=*)
      engine=${1#*=}
      shift
      ;;
    --record-fixtures)
      record=1
      shift
      ;;
    --action)
      action=1
      shift
      ;;
    --installed-bin)
      [ "$#" -ge 2 ] || fail "--installed-bin needs a path"
      installed_bin=$2
      shift 2
      ;;
    --installed-bin=*)
      installed_bin=${1#*=}
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      fail "unknown option: $1 (use --help)"
      ;;
  esac
done
case "$engine" in
  headscale|tailscale) ;;
  *) fail "engine must be headscale or tailscale, not ${engine}" ;;
esac
if [ "$record" = 1 ] && [ "$engine" != tailscale ]; then
  fail "--record-fixtures is for --engine tailscale"
fi
if [ "$action" = 1 ] && [ "$engine" != headscale ]; then
  fail "--action always runs headscale"
fi
if [ "$engine" = tailscale ]; then
  if [ -z "${TAILSCALE_OAUTH_CLIENT_ID:-}" ] || [ -z "${TAILSCALE_OAUTH_CLIENT_SECRET:-}" ]; then
    fail "the tailscale engine needs TAILSCALE_OAUTH_CLIENT_ID and TAILSCALE_OAUTH_CLIENT_SECRET"
  fi
fi

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

tmpbase=${RUNNER_TEMP:-/var/tmp}
[ -d "$tmpbase" ] || fail "temp base ${tmpbase} doesn't exist"
tmp=$(mktemp -d "${tmpbase}/tailsuite-journey.XXXXXX") || fail "could not create a temp dir under ${tmpbase}"
trap 'rm -rf "$tmp"' 0 1 2 15
mkdir -p "$tmp/work" "$tmp/bin"
TMPDIR="$tmp/work"
export TMPDIR

bin=""
if [ -n "$installed_bin" ]; then
  if [ ! -f "$installed_bin" ] || [ ! -x "$installed_bin" ]; then
    fail "--installed-bin ${installed_bin} is not an executable file"
  fi
  bin=$installed_bin
  case "$bin" in
    /*) ;;
    *) bin=$(cd -- "$(dirname -- "$bin")" && pwd)/$(basename -- "$bin") ;;
  esac
  version_out=$("$bin" version 2>&1) || fail "installed binary did not run"
  printf '%s\n' "$version_out" | sed -n '1p' | grep -Eq '^tailsuite v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)? ' \
    || fail "installed binary reported an unexpected version: $(printf '%s\n' "$version_out" | sed -n '1p')"
  printf '%s\n' "$version_out" | grep -Fqx 'node agent: linux/amd64, linux/arm64' >/dev/null 2>&1 \
    || fail "installed binary does not embed both Linux node agents"
else
  command -v goreleaser >/dev/null 2>&1 || fail "goreleaser is not on PATH (run inside nix develop .#default)"
  command -v go >/dev/null 2>&1 || fail "go is not on PATH (run inside nix develop .#default)"
  command -v jq >/dev/null 2>&1 || fail "jq is not on PATH (run inside nix develop .#default)"
  goreleaser check >/dev/null || fail "goreleaser check failed"
  goreleaser release --snapshot --clean --skip=publish,sign >/dev/null || fail "goreleaser snapshot build failed"
  version=$(jq -r .version dist/metadata.json) || fail "could not read dist/metadata.json"
  if [ -z "$version" ] || [ "$version" = null ]; then
    fail "dist/metadata.json has no version"
  fi
  if ! (cd dist && sha256sum -c checksums.txt >/dev/null); then
    fail "dist/checksums.txt verification failed"
  fi
  archive="dist/tailsuite_${version}_linux_amd64.tar.gz"
  [ -f "$archive" ] || fail "snapshot archive ${archive} is missing"
  tar -xzf "$archive" -C "$tmp/bin" || fail "could not extract ${archive}"
  bin="$tmp/bin/tailsuite"
  [ -x "$bin" ] || fail "archive did not contain an executable tailsuite"
  version_out=$("$bin" version 2>&1) || fail "snapshot binary did not run"
  printf '%s\n' "$version_out" | grep -Fq "tailsuite v${version} " \
    || fail "snapshot binary reported: $(printf '%s\n' "$version_out" | sed -n '1p')"
  printf '%s\n' "$version_out" | grep -Fqx 'node agent: linux/amd64, linux/arm64' >/dev/null 2>&1 \
    || fail "snapshot binary does not embed both Linux node agents"
  printf 'journey: verified snapshot %s and both embedded agents\n' "$version"
fi

if [ "$action" = 1 ]; then
  if [ -n "$installed_bin" ]; then
    TAILSUITE_ACTION_RELEASED=1
    export TAILSUITE_ACTION_RELEASED
  fi
  TAILSUITE_BIN="$bin" go test -count=1 -timeout 30m -tags journey -v ./internal/ghaction/ || fail "the Action's tests failed"
  exit 0
fi

report_dir=${TAILSUITE_JOURNEY_REPORT_DIR:-$root/.tmp/journey}
mkdir -p "$report_dir" || fail "could not create report dir ${report_dir}"
rm -f "$report_dir/report.json" "$report_dir/junit.xml" "$report_dir/summary.txt" \
  "$report_dir/fixture-candidate.json" "$report_dir/fixture-diff.txt"

TAILSUITE_BIN="$bin"
TAILSUITE_ENGINE="$engine"
TAILSUITE_REPO_ROOT="$root"
TAILSUITE_JOURNEY_REPORT_DIR="$report_dir"
export TAILSUITE_BIN TAILSUITE_ENGINE TAILSUITE_REPO_ROOT TAILSUITE_JOURNEY_REPORT_DIR
if [ "$record" = 1 ]; then
  TAILSUITE_RECORD_FIXTURES=1
  export TAILSUITE_RECORD_FIXTURES
else
  unset TAILSUITE_RECORD_FIXTURES 2>/dev/null || true
fi

status=0
go test -count=1 -timeout 30m -tags journey ./internal/journey/ || status=$?
if [ -f "$report_dir/summary.txt" ]; then
  cat "$report_dir/summary.txt"
fi
exit "$status"
