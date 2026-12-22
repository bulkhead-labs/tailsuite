#!/bin/sh
# Verify a published release from the public channels (decision 0045).
# Runs in the verify job with only contents: read and no secrets. It checks
# every signature and attestation against the exact release-workflow
# identity, the checksums, provenance, the container digest and image,
# the downloaded binary, the install script for real, and the tap formula.
set -eu
PATH="$PATH:/usr/local/bin:/usr/bin:/bin"

fail() {
  printf 'release verify: %s\n' "$*" >&2
  exit 1
}

tag=${GITHUB_REF_NAME:-}
[ -n "$tag" ] || fail "GITHUB_REF_NAME is not set"
printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || fail "tag ${tag} is not vX.Y.Z"
[ "${GITHUB_REF:-}" = "refs/tags/${tag}" ] || fail "GITHUB_REF ${GITHUB_REF:-} is not refs/tags/${tag}"
[ "${GITHUB_REPOSITORY:-}" = "bulkhead-labs/tailsuite" ] || fail "verify must run in bulkhead-labs/tailsuite"
[ -n "${GITHUB_SHA:-}" ] || fail "GITHUB_SHA is not set"
[ -n "${GITHUB_RUN_ID:-}" ] || fail "GITHUB_RUN_ID is not set"
version=${tag#v}
repo="bulkhead-labs/tailsuite"
identity="https://github.com/${repo}/.github/workflows/release.yml@refs/tags/${tag}"
issuer="https://token.actions.githubusercontent.com"

sh scripts/build-helper.sh
helper=.tmp/tailsuite-release

work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/tailsuite-verify.XXXXXX") || fail "could not create a temporary directory"
cleanup() { rm -rf "$work"; }
trap cleanup 0 1 2 15
dir="$work/release"
mkdir -p "$dir" "$work/bin" "$work/install"

expected_names=$("$helper" asset-names --version "$tag") || fail "could not list expected assets"

release_json="$work/release.json"
curl -fsSL --proto '=https' --tlsv1.2 --retry 2 \
  "https://api.github.com/repos/${repo}/releases/tags/${tag}" -o "$release_json" || fail "could not read the published release"
jq -e --arg tag "$tag" '.tag_name == $tag and .draft == false and .prerelease == false' "$release_json" >/dev/null \
  || fail "release ${tag} is not a published non-prerelease release"

api_names=$(jq -r '.assets[].name' "$release_json") || fail "could not list release assets"
actual_names=$(printf '%s\n' "$api_names" | sort)
expected_sorted=$(printf '%s\n' "$expected_names" | sort)
[ "$actual_names" = "$expected_sorted" ] || fail "published release assets do not match the expected list"

while IFS= read -r name; do
  [ -n "$name" ] || continue
  case "$name" in
    */*|*..*|*[!A-Za-z0-9._+-]*) fail "unsafe asset name: ${name}" ;;
  esac
  curl -fsSL --proto '=https' --tlsv1.2 --retry 2 \
    "https://github.com/${repo}/releases/download/${tag}/${name}" -o "${dir}/${name}" \
    || fail "could not download ${name}"
done <<EOF
$expected_names
EOF

"$helper" release-assets --version "$tag" --dist "$dir" >/dev/null || fail "downloaded release is incomplete"

verify_blob() {
  blob=$1
  bundle="${blob}.sigstore.json"
  [ -s "$bundle" ] || fail "missing signature bundle for ${blob}"
  cosign verify-blob \
    --bundle "$bundle" \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer "$issuer" \
    --certificate-github-workflow-repository "$repo" \
    --certificate-github-workflow-ref "refs/tags/${tag}" \
    --certificate-github-workflow-trigger push \
    "$blob" >/dev/null 2>&1 || fail "signature verification failed for ${blob}"
}

verify_attestation() {
  blob=$1
  type=$2
  bundle=$3
  [ -s "$bundle" ] || fail "missing ${type} attestation for ${blob}"
  cosign verify-blob-attestation \
    --bundle "$bundle" \
    --type "$type" \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer "$issuer" \
    --certificate-github-workflow-repository "$repo" \
    --certificate-github-workflow-ref "refs/tags/${tag}" \
    --certificate-github-workflow-trigger push \
    --check-claims=true \
    "$blob" >/dev/null 2>&1 || fail "${type} attestation verification failed for ${blob}"
}

(cd "$dir" && sha256sum -c checksums.txt >/dev/null) || fail "checksums.txt does not match the downloaded files"

for blob in "${dir}/checksums.txt" "${dir}"/tailsuite_"${version}"_*.tar.gz "${dir}"/tailsuite_"${version}"_*.sbom.json \
  "${dir}/install.sh" "${dir}/provenance.json" "${dir}/digests.txt" \
  "${dir}/image.sbom.json" "${dir}/image.provenance.json"; do
  [ -f "$blob" ] || fail "missing ${blob}"
  verify_blob "$blob"
done

for archive in "${dir}"/tailsuite_"${version}"_*.tar.gz; do
  [ -f "$archive" ] || fail "no archive found at ${archive}"
  verify_attestation "$archive" slsaprovenance1 "${archive}.slsaprovenance1.sigstore.json"
  verify_attestation "$archive" cyclonedx "${archive}.cyclonedx.sigstore.json"
done
verify_attestation "${dir}/checksums.txt" slsaprovenance1 "${dir}/checksums.txt.slsaprovenance1.sigstore.json"

# The release-level provenance names the tag, commit, run and every
# checksummed subject.
jq -e --arg tag "$tag" --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" '
  .buildDefinition.externalParameters.tag == $tag and
  .buildDefinition.externalParameters.ref == ("refs/tags/" + $tag) and
  .buildDefinition.externalParameters.repository == "bulkhead-labs/tailsuite" and
  .buildDefinition.externalParameters.workflow == ".github/workflows/release.yml" and
  .buildDefinition.internalParameters.github.event_name == "push" and
  .buildDefinition.internalParameters.github.repository == "bulkhead-labs/tailsuite" and
  .buildDefinition.internalParameters.github.ref == ("refs/tags/" + $tag) and
  .buildDefinition.internalParameters.github.sha == $sha and
  .buildDefinition.internalParameters.github.run_id == $run and
  .runDetails.builder.id == ("https://github.com/bulkhead-labs/tailsuite/.github/workflows/release.yml@refs/tags/" + $tag) and
  (.buildDefinition.resolvedDependencies | any(.digest.gitCommit == $sha))
' "${dir}/provenance.json" >/dev/null || fail "release provenance does not match this tag, commit and run"

while IFS= read -r line; do
  [ -n "$line" ] || continue
  sum=${line%%  *}
  name=${line#*  }
  jq -e --arg uri "https://github.com/bulkhead-labs/tailsuite/releases/download/${tag}/${name}" --arg sum "$sum" '
    .buildDefinition.resolvedDependencies | any(.uri == $uri and .digest.sha256 == $sum)
  ' "${dir}/provenance.json" >/dev/null || fail "provenance lacks subject ${name}"
done < "${dir}/checksums.txt"

# The container digest asset, the registry tag's digest, the image
# signature and both image attestations must agree.
digest_line=$(grep -Ex 'ghcr\.io/bulkhead-labs/tailsuite@sha256:[0-9a-f]{64}' "${dir}/digests.txt") || fail "digests.txt has no single digest reference"
digest=${digest_line##*@}
image_ref="ghcr.io/bulkhead-labs/tailsuite@${digest}"
raw_manifest="$work/registry-manifest.json"
docker buildx imagetools inspect "ghcr.io/bulkhead-labs/tailsuite:${tag}" --raw > "$raw_manifest" || fail "could not resolve ghcr.io/bulkhead-labs/tailsuite:${tag}"
registry_digest="sha256:$(sha256sum "$raw_manifest" | awk '{print $1}')"
[ "$registry_digest" = "$digest" ] || fail "ghcr.io/bulkhead-labs/tailsuite:${tag} resolves to ${registry_digest}, not ${digest}"

cosign verify \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer "$issuer" \
  --certificate-github-workflow-repository "$repo" \
  --certificate-github-workflow-ref "refs/tags/${tag}" \
  --certificate-github-workflow-trigger push \
  "$image_ref" >/dev/null 2>&1 || fail "image signature verification failed for ${image_ref}"
cosign verify-attestation \
  --type slsaprovenance1 \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer "$issuer" \
  --certificate-github-workflow-repository "$repo" \
  --certificate-github-workflow-ref "refs/tags/${tag}" \
  --certificate-github-workflow-trigger push \
  "$image_ref" >/dev/null 2>&1 || fail "image SLSA attestation verification failed for ${image_ref}"
cosign verify-attestation \
  --type cyclonedx \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer "$issuer" \
  --certificate-github-workflow-repository "$repo" \
  --certificate-github-workflow-ref "refs/tags/${tag}" \
  --certificate-github-workflow-trigger push \
  "$image_ref" >/dev/null 2>&1 || fail "image CycloneDX attestation verification failed for ${image_ref}"

jq -e --arg uri "$image_ref" --arg sum "${digest#sha256:}" --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" '
  .buildDefinition.internalParameters.github.sha == $sha and
  .buildDefinition.internalParameters.github.run_id == $run and
  (.buildDefinition.resolvedDependencies | any(.uri == $uri and .digest.sha256 == $sum))
' "${dir}/image.provenance.json" >/dev/null || fail "image provenance does not match ${image_ref}"

# The downloaded linux/amd64 binary, and the release's install script for
# real (it downloads from the public release and verifies checksums.txt).
tar -xzf "${dir}/tailsuite_${version}_linux_amd64.tar.gz" -C "$work/bin" || fail "could not extract the linux/amd64 archive"
bin_out=$("$work/bin/tailsuite" version) || fail "downloaded tailsuite did not run"
bin_first=$(printf '%s\n' "$bin_out" | sed -n '1p')
case "$bin_first" in
  "tailsuite ${tag} "*) ;;
  *) fail "downloaded binary reported '${bin_first}', want tailsuite ${tag}" ;;
esac
printf '%s\n' "$bin_out" | grep -Fqx 'node agent: linux/amd64, linux/arm64' >/dev/null 2>&1 \
  || fail "downloaded binary lacks the node agent for both Linux architectures"

TAILSUITE_INSTALL_DIR="$work/install" sh "${dir}/install.sh" >/dev/null || fail "install.sh failed for ${tag}"
installed_out=$("$work/install/tailsuite" version) || fail "installed tailsuite did not run"
installed_first=$(printf '%s\n' "$installed_out" | sed -n '1p')
case "$installed_first" in
  "tailsuite ${tag} "*) ;;
  *) fail "install.sh installed '${installed_first}', want tailsuite ${tag}" ;;
esac
printf '%s\n' "$installed_out" | grep -Fqx 'node agent: linux/amd64, linux/arm64' >/dev/null 2>&1 \
  || fail "install.sh installed a binary without both Linux agents"

# The tap's default-branch formula matches this tag and checksums.
tap_json="$work/tap.json"
curl -fsSL --proto '=https' --tlsv1.2 --retry 2 \
  "https://api.github.com/repos/bulkhead-labs/homebrew-tap" -o "$tap_json" || fail "could not read bulkhead-labs/homebrew-tap"
branch=$(jq -r '.default_branch // empty' "$tap_json") || fail "could not read the tap's default branch"
[ -n "$branch" ] || fail "bulkhead-labs/homebrew-tap has no default branch"
case "$branch" in
  */*|*..*|*[!A-Za-z0-9._-]*) fail "unsafe tap branch name: ${branch}" ;;
esac
curl -fsSL --proto '=https' --tlsv1.2 --retry 2 \
  "https://raw.githubusercontent.com/bulkhead-labs/homebrew-tap/${branch}/Formula/tailsuite.rb" -o "$work/Formula.rb" \
  || fail "could not download the tap formula"
"$helper" check-formula --version "$tag" --checksums "${dir}/checksums.txt" --formula "$work/Formula.rb" >/dev/null \
  || fail "Homebrew formula does not match ${tag}'s checksums"

printf 'Verified tailsuite %s\n' "$tag"
