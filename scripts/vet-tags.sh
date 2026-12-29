#!/bin/sh
# Vets the code under every build tag it uses, one tag at a time as the tests
# are run, and fails on a Go file that nothing below builds, so a new tag
# can't go unchecked (decision 0018). Needs no credentials and runs no tests.
set -eu
cd "$(dirname "$0")/.."

tmp=$(mktemp -d "${RUNNER_TEMP:-/var/tmp}/tailsuite-vet.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

src='{{range .GoFiles}}{{$.Dir}}/{{.}}{{"\n"}}{{end}}'
tests='{{range .TestGoFiles}}{{$.Dir}}/{{.}}{{"\n"}}{{end}}{{range .XTestGoFiles}}{{$.Dir}}/{{.}}{{"\n"}}{{end}}'
status=0

# Linux first, whatever this runs on: it's where the labs' tests run.
export GOOS=linux
for tag in "" integration tailscale journey tofu ui; do
  echo "go vet -tags '$tag'"
  go vet -tags "$tag" ./... || status=1
  go list -tags "$tag" -f "$src$tests" ./... >>"$tmp/built"
done

echo "go vet, macOS"
GOOS=darwin go vet ./... || status=1
GOOS=darwin go list -f "$src$tests" ./... >>"$tmp/built"

# There is no Windows release (0045) and the tests don't build there, so this
# builds the commands and packages only.
echo "go build, Windows"
GOOS=windows go build ./... || status=1
GOOS=windows go list -f "$src" ./... >>"$tmp/built"

# Every Go file here, new ones included, less those deleted or renamed but
# not staged, which git still lists. Go never builds testdata.
git ls-files --cached --others --exclude-standard '*.go' >"$tmp/files"
[ -s "$tmp/files" ]
git ls-files --deleted '*.go' >"$tmp/deleted"
sort -u "$tmp/files" >"$tmp/listed"
sort -u "$tmp/deleted" >"$tmp/gone"
comm -23 "$tmp/listed" "$tmp/gone" | grep -v '/testdata/' | sed "s|^|$PWD/|" | sort -u >"$tmp/all"
sort -u "$tmp/built" >"$tmp/seen"
comm -23 "$tmp/all" "$tmp/seen" >"$tmp/missed"
if [ -s "$tmp/missed" ]; then
  echo "Nothing above builds these files. Add their tag to scripts/vet-tags.sh:" >&2
  cat "$tmp/missed" >&2
  status=1
fi
exit "$status"
