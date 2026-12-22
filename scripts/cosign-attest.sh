#!/bin/sh
# Attest one built blob with cosign keyless (decision 0045).
# Called by GoReleaser's signs entries; needs the helper built by
# scripts/build-helper.sh and the run ID in the environment.
# Usage: scripts/cosign-attest.sh <predicate-type> <artifact> <bundle> <tag> <commit>
set -eu

type=${1:?missing predicate type}
artifact=${2:?missing artifact}
signature=${3:?missing bundle path}
tag=${4:?missing release tag}
commit=${5:?missing commit SHA}
run_id=${GITHUB_RUN_ID:?missing GITHUB_RUN_ID}

predicate=""
predicate_tmp=""
cleanup() { if [ -n "$predicate_tmp" ]; then rm -f "$predicate_tmp"; fi; }
trap cleanup 0 1 2 15

case "$type" in
  slsaprovenance1)
    predicate_tmp="${artifact}.slsaprovenance1.predicate.json"
    .tmp/tailsuite-release provenance --version "$tag" --commit "$commit" --run-id "$run_id" --blob "$artifact" --out "$predicate_tmp"
    predicate="$predicate_tmp"
    ;;
  cyclonedx)
    predicate="${artifact}.sbom.json"
    [ -s "$predicate" ] || { echo "cosign-attest: no SBOM at $predicate" >&2; exit 1; }
    ;;
  *)
    echo "cosign-attest: unsupported predicate type: $type" >&2
    exit 1
    ;;
esac

cosign attest-blob --yes --type "$type" --predicate "$predicate" --bundle "$signature" "$artifact"
