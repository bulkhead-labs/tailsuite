#!/bin/sh
# After GoReleaser has built, checksummed, SBOM'd, signed and attested the
# release blobs: render the install script, the workflow file users copy
# (0052), the formula and the provenance, sign them, build and push the
# multi-arch image, and sign and attest the image and generated files
# (decision 0045).
set -eu
PATH="$PATH:/usr/local/bin:/usr/bin:/bin"

fail() {
  printf 'release build: %s\n' "$*" >&2
  exit 1
}

tag=${GITHUB_REF_NAME:-}
[ -n "$tag" ] || fail "GITHUB_REF_NAME is not set"
printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || fail "tag ${tag} is not vX.Y.Z"
[ "${GITHUB_REF:-}" = "refs/tags/${tag}" ] || fail "GITHUB_REF ${GITHUB_REF:-} is not refs/tags/${tag}"
commit=${GITHUB_SHA:-}
run_id=${GITHUB_RUN_ID:-}
[ -n "$commit" ] || fail "GITHUB_SHA is not set"
[ -n "$run_id" ] || fail "GITHUB_RUN_ID is not set"

if docker buildx imagetools inspect "ghcr.io/bulkhead-labs/tailsuite:${tag}" >/dev/null 2>&1; then
  fail "ghcr.io/bulkhead-labs/tailsuite:${tag} already exists"
fi
(cd dist && sha256sum -c checksums.txt >/dev/null) || fail "checksums.txt does not match the built artifacts"

[ -x .tmp/tailsuite-release ] || sh scripts/build-helper.sh
helper=.tmp/tailsuite-release

"$helper" install-script --version "$tag" --template scripts/install.sh.in --out dist/install.sh
"$helper" user-workflow --version "$tag" --commit "$commit" --template action/tailsuite-pr.yml.in --out dist/tailsuite-pr.yml
"$helper" formula --version "$tag" --checksums dist/checksums.txt --out dist/Formula/tailsuite.rb
"$helper" provenance --version "$tag" --checksums dist/checksums.txt --commit "$commit" --run-id "$run_id" --out dist/provenance.json

sign_blob() {
  [ -s "$1" ] || fail "cannot sign missing file $1"
  cosign sign-blob --yes --bundle "$1.sigstore.json" "$1" >/dev/null 2>&1 || fail "cosign sign-blob failed for $1"
}

sign_blob dist/install.sh
sign_blob dist/tailsuite-pr.yml
sign_blob dist/provenance.json

# The release runner's default docker builder is single-platform; a
# container driver builds both platforms from the prebuilt GoReleaser
# binaries. The BuildKit image is pinned by digest (v0.35.1, 2026-11-19).
builder="tailsuite-release-${run_id}"
cleanup_builder() { docker buildx rm "$builder" >/dev/null 2>&1 || true; }
trap cleanup_builder 0 1 2 15
docker buildx create --name "$builder" --driver docker-container \
  --driver-opt "image=moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c" \
  --use --bootstrap >/dev/null || fail "docker buildx create failed"

docker buildx build \
  --push \
  --platform linux/amd64,linux/arm64 \
  --tag "ghcr.io/bulkhead-labs/tailsuite:${tag}" \
  --build-arg "VERSION=${tag}" \
  --build-arg "REVISION=${commit}" \
  --metadata-file dist/buildx-metadata.json \
  . >/dev/null || fail "docker buildx build failed"

[ -s dist/buildx-metadata.json ] || fail "docker buildx wrote no metadata"
digest=$(jq -r '."containerimage.digest" // empty' dist/buildx-metadata.json) || fail "could not read the image digest"
printf '%s\n' "$digest" | grep -Eq '^sha256:[0-9a-f]{64}$' || fail "buildx returned no sha256 digest: ${digest}"
image_ref="ghcr.io/bulkhead-labs/tailsuite@${digest}"

"$helper" digests --version "$tag" --digest "$digest" --out dist/digests.txt
cosign sign --yes "$image_ref" >/dev/null 2>&1 || fail "cosign sign failed for ${image_ref}"
syft "$image_ref" --output "cyclonedx-json=dist/image.sbom.json" >/dev/null 2>&1 || fail "syft failed for ${image_ref}"
"$helper" provenance --version "$tag" --commit "$commit" --run-id "$run_id" --image-digest "$digest" --out dist/image.provenance.json
cosign attest --yes --type cyclonedx --predicate dist/image.sbom.json "$image_ref" >/dev/null 2>&1 || fail "cosign attest cyclonedx failed for ${image_ref}"
cosign attest --yes --type slsaprovenance1 --predicate dist/image.provenance.json "$image_ref" >/dev/null 2>&1 || fail "cosign attest slsaprovenance1 failed for ${image_ref}"

sign_blob dist/digests.txt
sign_blob dist/image.sbom.json
sign_blob dist/image.provenance.json

"$helper" check-dist --version "${tag#v}" --dist dist --signed >/dev/null
printf 'Built and signed artifacts for %s (container %s)\n' "$tag" "$image_ref"
