#!/usr/bin/env bash
# Runs one part of the integration tests, as one job of journey.yml does
# (decision 0064). Needs Docker. The same parts run the unit tests too.
#
#   bash scripts/integration.sh PART [go test flags]
#   bash scripts/integration.sh --list PART [go test flags]
#
# PART is one of the names under `case` below. --list prints the arguments of
# `go test`, one per line, and runs no test. scripts/integration_test.go reads
# them, and fails if a test is in no part or in two.
#
# A new test needs no change here: it runs in its package's part, the second if
# there are two, and a new package runs in rest. When a package's tests take
# more than half of the limit in journey.yml, move names from its second part to
# its first, below. If both are full, add a part here and in the matrix of
# journey.yml.
#
# Bash for pipefail, and nothing newer than macOS's bash 3.2.
set -euo pipefail
cd "$(dirname "$0")/.."

# The tests of each first part. The second part skips the same pattern, so the
# two are exact opposites. Whole names only, and no "/", which would split
# subtests between the two.
cli='^(TestDiff|TestInitUpTestDown)$'
runner='^(TestBaselineClean|TestANameTheLabCantReadIsNeverClosed|TestAStoppedAgentIsUnknown|TestAClosedUDPPortIsNeverADeny|TestALiveTCPServiceNeverVouchesForUDP|TestBaselineOverUDP|TestTheStartupMatrix|TestLANsWithAnExitNode|TestMembers)$'
headscale='^(TestNothingGoesPastTheLAN|TestNothingGoesPastTheStandIn|TestPortForms)$'

module=github.com/bulkhead-labs/tailsuite

list=0
if [ "${1:-}" = --list ]; then
  list=1
  shift
fi
part=${1:-}
[ "$#" -eq 0 ] || shift

# One package at a time: some tests list every lab on the Docker engine (0046).
set -- -v -count=1 -p 1 -tags integration "$@"
case $part in
  cli-1) set -- "$@" -run "$cli" "$module/cmd/tailsuite" ;;
  cli-2) set -- "$@" -skip "$cli" "$module/cmd/tailsuite" ;;
  runner-1) set -- "$@" -run "$runner" "$module/internal/runner" ;;
  runner-2) set -- "$@" -skip "$runner" "$module/internal/runner" ;;
  headscale-1) set -- "$@" -run "$headscale" "$module/internal/engine/headscale" ;;
  headscale-2) set -- "$@" -skip "$headscale" "$module/internal/engine/headscale" ;;
  rest)
    # Every package without a part of its own. In a variable first, so that a
    # `go list` that fails stops the script.
    packages=$(go list -tags integration ./...)
    packages=$(grep -vxF \
      -e "$module/cmd/tailsuite" \
      -e "$module/internal/runner" \
      -e "$module/internal/engine/headscale" <<<"$packages")
    # shellcheck disable=SC2086 # one argument per package
    set -- "$@" $packages
    ;;
  *)
    echo "integration.sh: no part is named '$part'" >&2
    exit 2
    ;;
esac

# scripts/integration_test.go reads the arguments as they are here. Don't change
# them below, and don't set a variable such as GOFLAGS anywhere in this script:
# it reads neither.
if [ "$list" -eq 1 ]; then
  printf '%s\n' "$@"
  exit
fi

tmp=$(mktemp -d "${RUNNER_TEMP:-/var/tmp}/tailsuite-integration.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

go generate ./internal/agentbin
go test "$@" 2>&1 | tee "$tmp/log"

# `go test` succeeds when a pattern matches no test, and when a package has
# none. A part that ran nothing proves nothing.
if grep -E '^ok .*\[no tests to run\]$' "$tmp/log" >&2 || ! grep -q '^ok ' "$tmp/log"; then
  echo "integration.sh: a package in part '$part' ran no tests" >&2
  exit 1
fi
