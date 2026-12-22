#!/bin/sh
# Build the release helper that GoReleaser's sign entries call.
set -eu
mkdir -p .tmp
go build -trimpath -o .tmp/tailsuite-release ./cmd/tailsuite-release
