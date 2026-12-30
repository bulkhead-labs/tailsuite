#!/bin/sh
# GoReleaser before-hook: for a release tag, copy the current shipped tofu
# module and lock to shipped/<tag>/, so the binary embeds every release's
# module (decisions 0032, 0045). It adds nothing for a snapshot, which embeds the
# released modules that are committed (0066) and current/.
# Usage: scripts/shipped-tofu.sh <is-snapshot> <tag>
set -eu

is_snapshot=${1:?missing snapshot flag}
tag=${2:?missing tag}

if [ "$is_snapshot" = "true" ]; then
  exit 0
fi
case "$tag" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "shipped-tofu: not a release tag: $tag" >&2; exit 1 ;;
esac
case "$tag" in
  */*|*..*|*[!0-9A-Za-z._-]*)
    echo "shipped-tofu: invalid release tag: $tag" >&2
    exit 1
    ;;
esac

src="internal/tofu/shipped/current"
dst="internal/tofu/shipped/${tag}"
mkdir -p "$dst"
cp "${src}/tailsuite.tf" "${dst}/tailsuite.tf"
cp "${src}/.terraform.lock.hcl" "${dst}/.terraform.lock.hcl"
