#!/bin/sh
# Verify a published release from the public channels (decision 0045).
# Runs in the verify job with only contents: read and no secrets. It checks
# every signature and attestation against the exact release-workflow
# identity, decodes each attestation's DSSE predicate and matches its
# provenance/SBOM fields (tag, ref, commit, run, subject digest) against
# the signed provenance and SBOM files, checks the checksums, container
# digest and image, the downloaded binary, the install script for real,
# and the tap formula.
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

sha256_of() {
  sha256sum "$1" | awk '{print $1}'
}

checksum_from_list() {
  name=$1
  value=$(awk -v name="$name" '$2 == name { n++; h=$1 } END { if (n == 1) print h; else if (n > 1) print "duplicate" }' "${dir}/checksums.txt")
  case "$value" in
    duplicate) fail "checksums.txt lists ${name} more than once" ;;
    "") fail "checksums.txt has no entry for ${name}" ;;
  esac
  printf '%s' "$value"
}

decode_attestation() {
  bundle=$1
  out=$2
  payload=$(jq -r '.dsseEnvelope.payload // empty' "$bundle") || fail "could not read the DSSE payload from ${bundle}"
  [ -n "$payload" ] || fail "attestation bundle ${bundle} has no DSSE payload"
  printf '%s' "$payload" | base64 -d > "$out" || fail "could not decode the DSSE payload from ${bundle}"
  jq -e 'type == "object" and (.predicateType | type) == "string" and (.predicate | type) == "object" and (.subject | type) == "array"' "$out" >/dev/null \
    || fail "attestation bundle ${bundle} has no in-toto statement"
}

check_blob_provenance() {
  blob=$1
  bundle=$2
  sum=$3
  name=$(basename "$blob")
  decode_attestation "$bundle" "$work/attestation-statement.json"
  jq -e --slurpfile p "${dir}/provenance.json" --arg sum "$sum" \
    --arg uri "https://github.com/${repo}/releases/download/${tag}/${name}" '
    .predicateType == "https://slsa.dev/provenance/v1" and
    ((.subject // []) | length == 1) and
    .subject[0].digest.sha256 == $sum and
    .predicate.buildDefinition.buildType == $p[0].buildDefinition.buildType and
    .predicate.buildDefinition.externalParameters == $p[0].buildDefinition.externalParameters and
    .predicate.buildDefinition.internalParameters == $p[0].buildDefinition.internalParameters and
    .predicate.runDetails == $p[0].runDetails and
    (.predicate.buildDefinition.resolvedDependencies | length == 2) and
    (.predicate.buildDefinition.resolvedDependencies | any(.uri == $uri and .digest.sha256 == $sum)) and
    (.predicate.buildDefinition.resolvedDependencies | any(.digest.gitCommit? == $p[0].buildDefinition.resolvedDependencies[0].digest.gitCommit))
  ' "$work/attestation-statement.json" >/dev/null \
    || fail "SLSA provenance attestation for ${blob} does not match the signed provenance and checksums"
}

check_blob_cyclonedx() {
  blob=$1
  bundle=$2
  sum=$3
  sbom=$4
  decode_attestation "$bundle" "$work/attestation-statement.json"
  jq -e --slurpfile s "$sbom" --arg sum "$sum" '
    .predicateType == "https://cyclonedx.org/bom" and
    ((.subject // []) | length == 1) and
    .subject[0].digest.sha256 == $sum and
    .predicate == $s[0]
  ' "$work/attestation-statement.json" >/dev/null \
    || fail "CycloneDX attestation for ${blob} does not match its signed SBOM"
}

(cd "$dir" && sha256sum -c checksums.txt >/dev/null) || fail "checksums.txt does not match the downloaded files"

for blob in "${dir}/checksums.txt" "${dir}"/tailsuite_"${version}"_*.tar.gz "${dir}"/tailsuite_"${version}"_*.sbom.json \
  "${dir}/install.sh" "${dir}/tailsuite-pr.yml" "${dir}/provenance.json" "${dir}/digests.txt" \
  "${dir}/image.sbom.json" "${dir}/image.provenance.json"; do
  [ -f "$blob" ] || fail "missing ${blob}"
  verify_blob "$blob"
done

for archive in "${dir}"/tailsuite_"${version}"_*.tar.gz; do
  [ -f "$archive" ] || fail "no archive found at ${archive}"
  archive_sum=$(checksum_from_list "$(basename "$archive")")
  verify_attestation "$archive" slsaprovenance1 "${archive}.slsaprovenance1.sigstore.json"
  check_blob_provenance "$archive" "${archive}.slsaprovenance1.sigstore.json" "$archive_sum"
  verify_attestation "$archive" cyclonedx "${archive}.cyclonedx.sigstore.json"
  check_blob_cyclonedx "$archive" "${archive}.cyclonedx.sigstore.json" "$archive_sum" "${archive}.sbom.json"
done
checksums_sum=$(sha256_of "${dir}/checksums.txt")
verify_attestation "${dir}/checksums.txt" slsaprovenance1 "${dir}/checksums.txt.slsaprovenance1.sigstore.json"
check_blob_provenance "${dir}/checksums.txt" "${dir}/checksums.txt.slsaprovenance1.sigstore.json" "$checksums_sum"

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
image_slsa="$work/image-slsa-attestations.jsonl"
cosign verify-attestation \
  --type slsaprovenance1 \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer "$issuer" \
  --certificate-github-workflow-repository "$repo" \
  --certificate-github-workflow-ref "refs/tags/${tag}" \
  --certificate-github-workflow-trigger push \
  "$image_ref" > "$image_slsa" 2>/dev/null || fail "image SLSA attestation verification failed for ${image_ref}"
jq -e -s --slurpfile pred "${dir}/image.provenance.json" --arg digest "${digest#sha256:}" '
  map(.payload | @base64d | fromjson) |
  map(select(
    .predicateType == "https://slsa.dev/provenance/v1" and
    ((.subject // []) | any(.digest.sha256 == $digest)) and
    .predicate == $pred[0]
  )) | length >= 1
' "$image_slsa" >/dev/null || fail "image SLSA attestation predicate does not match the signed image provenance"

image_cdx="$work/image-cdx-attestations.jsonl"
cosign verify-attestation \
  --type cyclonedx \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer "$issuer" \
  --certificate-github-workflow-repository "$repo" \
  --certificate-github-workflow-ref "refs/tags/${tag}" \
  --certificate-github-workflow-trigger push \
  "$image_ref" > "$image_cdx" 2>/dev/null || fail "image CycloneDX attestation verification failed for ${image_ref}"
jq -e -s --slurpfile sbom "${dir}/image.sbom.json" --arg digest "${digest#sha256:}" '
  map(.payload | @base64d | fromjson) |
  map(select(
    .predicateType == "https://cyclonedx.org/bom" and
    ((.subject // []) | any(.digest.sha256 == $digest)) and
    .predicate == $sbom[0]
  )) | length >= 1
' "$image_cdx" >/dev/null || fail "image CycloneDX attestation predicate does not match the signed image SBOM"

jq -e --arg uri "$image_ref" --arg sum "${digest#sha256:}" --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" '
  .buildDefinition.internalParameters.github.sha == $sha and
  .buildDefinition.internalParameters.github.run_id == $run and
  (.buildDefinition.resolvedDependencies | any(.uri == $uri and .digest.sha256 == $sum))
' "${dir}/image.provenance.json" >/dev/null || fail "image provenance does not match ${image_ref}"

# The workflow file users copy runs the Action at this tag's commit, and is
# what this commit's template makes (decision 0052).
"$helper" user-workflow --version "$tag" --commit "$GITHUB_SHA" --template action/tailsuite-pr.yml.in --out "$work/tailsuite-pr.yml" \
  || fail "could not render the workflow file"
cmp -s "$work/tailsuite-pr.yml" "${dir}/tailsuite-pr.yml" || fail "tailsuite-pr.yml does not match ${tag} and its commit"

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
  "https://api.github.com/repos/bulkhead-labs/homebrew-tap-tailsuite" -o "$tap_json" || fail "could not read bulkhead-labs/homebrew-tap-tailsuite"
branch=$(jq -r '.default_branch // empty' "$tap_json") || fail "could not read the tap's default branch"
[ -n "$branch" ] || fail "bulkhead-labs/homebrew-tap-tailsuite has no default branch"
case "$branch" in
  */*|*..*|*[!A-Za-z0-9._-]*) fail "unsafe tap branch name: ${branch}" ;;
esac
curl -fsSL --proto '=https' --tlsv1.2 --retry 2 \
  "https://raw.githubusercontent.com/bulkhead-labs/homebrew-tap-tailsuite/${branch}/Formula/tailsuite.rb" -o "$work/Formula.rb" \
  || fail "could not download the tap formula"
"$helper" check-formula --version "$tag" --checksums "${dir}/checksums.txt" --formula "$work/Formula.rb" >/dev/null \
  || fail "Homebrew formula does not match ${tag}'s checksums"

printf 'Verified tailsuite %s\n' "$tag"
