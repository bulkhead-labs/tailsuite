# 0045: The release pipeline: GoReleaser, a release helper, the install script, the Homebrew formula, the container and verification

Status: **accepted** (2026-12-22). Implements #2. Amended by
[0052](0052-the-github-action.md): a 38th and a 39th asset (the workflow file
users copy, and its signature), a preflight check of `action/version`, and
`TAILSUITE_COSIGN=pinned` in the install script. Amends
[0005](0005-go-single-binary-nix.md) ("goreleaser builds Homebrew, an install
script, a container"), [0013](0013-ci-trust-model.md) (the release job's
steps and its two credentials), [0018](0018-go-toolchain-flake-ci.md) (the
`release` shell, the snapshot job and the scripts check) and
[0032](0032-the-opentofu-module.md) (shipped release modules and the lock
file). It also makes [0027](0027-embedded-agent.md)'s goreleaser note real:
releases build with `go generate ./internal/agentbin` and test with
`TAILSUITE_REQUIRE_AGENT=1`. The full published-channel matrix for Linux
and macOS stays with #13.

## Context

- **0005** promised one signed binary with Homebrew, an install script,
  release binaries, a container image, an SBOM and provenance, built from
  GoReleaser in Nix. **0013** makes the maintainer's tag, the `release`
  environment and the exact release-workflow identity the boundaries;
  nothing publishes from a branch, and every verifier pins the signer
  rather than a gate.
- **The locked GoReleaser is 2.20.1** (2026-11-11; nixpkgs rev
  `c555305170f8`, `nixos-27.05pre1133805.c555305170f8`, 2026-12-02). It no
  longer has the old `brews` formula generator (`homebrew_casks` writes a
  cask, not a Linux/macOS formula), its `dockers_v2` builds and pushes
  only in the publish phase, and OSS has no `before_publish` hook.
- **The release job must be one trusted publisher inside `release`**: a
  draft release is assembled and checked, the tap and registry are written
  with their credentials, and only then is the release published.
- **The prerequisites for the first real release are the maintainer's**:
  `bulkhead-labs/homebrew-tap-tailsuite`, the `ghcr.io/bulkhead-labs/tailsuite`
  package, a GitHub App for the tap token ([0047](0047-github-app-tap-token.md))
  and `GHCR_TOKEN` in `release`.
- **Amended 2026-12-23:** the tap repository is
  `bulkhead-labs/homebrew-tap-tailsuite`, one per product so more taps can
  be added later (the maintainer's call); the install command is
  `brew install bulkhead-labs/tap-tailsuite/tailsuite`. The scripts, verify
  job and docs name it. The trust model is unchanged.
- **Amended 2026-12-23, revised 2026-12-25, by [0047](0047-github-app-tap-token.md):**
  the tap token is minted per release run by a GitHub App using its private
  key stored only in `release` (`TAILSUITE_RELEASE_APP_PRIVATE_KEY`);
  `HOMEBREW_TAP_TOKEN` is no longer a stored secret. `GHCR_TOKEN` stays.

## Decision

### Tools and pins

- **A `release` devShell** in `flake.nix`, from the same locked nixpkgs:
  `go_1_27` (1.27.4), `goreleaser` (2.20.1), `cosign` (3.1.6), `syft`
  (1.57.2), `gh` (2.106.0) and `jq`. The snapshot and release workflows run
  through it; no new GitHub Actions and no cache actions.
- **Versions checked on 2026-12-22, each at least two weeks old:**
  - Go 1.27.4: in the locked nixpkgs and `golang:1.27.4-bookworm`
    (0018; 2026-11-10).
  - GoReleaser 2.20.1: published 2026-11-11 (41 days).
  - cosign 3.1.6: published 2026-11-25 (27 days); v3.1.7 (2026-12-17) was
    too new. The install script pins cosign v3.1.6's four release checksums
    (linux/darwin × amd64/arm64):
    - `cosign-linux-amd64`
      `318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6`
    - `cosign-linux-arm64`
      `bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334`
    - `cosign-darwin-amd64`
      `a91eebd5824c1d40a2f3fb730a65f470ec0acf99e5c63dc7b79c322eeb9b5549`
    - `cosign-darwin-arm64`
      `0ce6045c42e9f21427b3a8b70d54b130ca35cdd88a38358cc303fc6fec7366ba`
    These are from sigstore/cosign v3.1.6's `cosign_checksums.txt`.
  - syft 1.57.2: published 2026-11-16 (36 days); v1.58.0 (2026-12-16) was
    too new. `gh` 2.106.0: published 2026-11-25 (27 days).
  - BuildKit for the container driver's multi-platform build:
    `moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c`,
    published 2026-11-19 (33 days); v0.35.2 (2026-12-10) was too new. The
    default docker driver is single-platform, and the container driver
    needs no QEMU because the Dockerfile only copies prebuilt binaries.
  - Distroless base image
    `gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab`.
    The index has linux/amd64, arm64, arm/v7, s390x and ppc64le manifests;
    the amd64 and arm64 manifests are nonroot (uid 65532) with CA
    certificates and no shell. The same digest is tagged
    `nonroot-b105d3858691c056fca3cc29ca6e33060ca3f2ef`, whose distroless
    commit is 2026-09-10 (103 days old). GCR's rolling `nonroot` tag
    currently resolves to this same digest.
- **The release helper** is `cmd/tailsuite-release` over
  `internal/release`, standard library only and unit-tested. GoReleaser
  builds, archives, checksums, makes SBOMs and signs/attests blobs; the
  helper renders the files GoReleaser 2.20 does not: the version-stamped
  install script, `Formula/tailsuite.rb`, the SLSA v1 provenance predicate
  and `digests.txt`, and checks the expected dist file and asset lists and
  the tap formula.

### GoReleaser (`.goreleaser.yml`)

- **Snapshot** `version_template` is
  `0.0.0-snapshot-{{ .ShortCommit }}`; the binary's link-time version is
  `v0.0.0-snapshot-<short commit>`, which is not a release tag, so
  `tailsuite init --nix` refuses a snapshot. Release tags set
  `internal/version.version` to `vX.Y.Z` (the tag).
- **Before hooks:** `go generate ./internal/agentbin`;
  `scripts/shipped-tofu.sh` copies `internal/tofu/shipped/current/` to
  `internal/tofu/shipped/<tag>/` on release tags only (snapshots embed
  `current/` only); `TAILSUITE_REQUIRE_AGENT=1 go test ./...`;
  `scripts/build-helper.sh` builds the helper at `.tmp/tailsuite-release`.

  **Amended by [0066](0066-tofus-list-says-which-routes-are-on.md):** snapshots also embed the
  released modules that are committed. A change to `current/` commits the one
  before it.

- **Builds:** `cmd/tailsuite` for linux and darwin on amd64 and arm64,
  `CGO_ENABLED=0`, `GOAMD64=v1`, `GOARM64=v8.0`, `-trimpath`, stripped.
- **Archives:** `tailsuite_<version>_<os>_<arch>.tar.gz` containing
  `tailsuite`, `LICENSE` and `README.md`, where `<version>` is the tag
  without `v` (or the snapshot version). `checksums.txt` is SHA-256 over
  the archives and their SBOMs.
- **SBOMs:** syft CycloneDX JSON per archive,
  `tailsuite_<version>_<os>_<arch>.tar.gz.sbom.json`.
- **Signing and attestations** run only when not skipped; snapshots pass
  `--skip=publish,sign` and never sign. Keyless cosign:
  - `sign-blob --yes --bundle=<artifact>.sigstore.json` for checksums,
    archives and SBOMs;
  - `attest-blob --yes` with `slsaprovenance1` for each archive and
    `checksums.txt`, and `cyclonedx` for each archive, each written as
    `<artifact>.slsaprovenance1.sigstore.json` or
    `<artifact>.cyclonedx.sigstore.json`. The provenance predicate (SLSA
    v1) names the repository, `.github/workflows/release.yml`,
    `refs/tags/vX.Y.Z`, the commit SHA, the run ID, the tag and each
    subject's SHA-256 in `buildDefinition`; its builder id is the exact
    release-workflow identity.
- **`goreleaser release --clean --skip=publish`** on a tag stops before
  publishing; the release job does the draft, formula push and publish.

### The install script (`scripts/install.sh.in` → `install.sh`)

- **POSIX sh and shellcheck-clean**, with the release tag stamped in as
  `VERSION="vX.Y.Z"` by the helper; it never looks up "latest". It maps
  `uname -s` Linux/Darwin and `uname -m` x86_64/amd64/arm64/aarch64 to the
  four platforms and refuses anything else.
- **Cosign:** uses a `cosign` already on `PATH`, or downloads the pinned
  cosign v3.1.6 asset for its platform and checks the embedded SHA-256
  constant before running it.
- **Verification:** downloads `checksums.txt` and
  `checksums.txt.sigstore.json` from the release, and verifies the blob
  with `cosign verify-blob` pinned to:
  identity
  `https://github.com/bulkhead-labs/tailsuite/.github/workflows/release.yml@refs/tags/vX.Y.Z`,
  issuer `https://token.actions.githubusercontent.com`, workflow
  repository `bulkhead-labs/tailsuite`, workflow ref
  `refs/tags/vX.Y.Z`, and trigger `push`. It then downloads the archive,
  checks its SHA-256 from the verified `checksums.txt`, extracts
  `tailsuite`, and installs it to `$TAILSUITE_INSTALL_DIR` (default
  `$HOME/.local/bin`).
- **Post-install checks:** `tailsuite version` must start with
  `tailsuite vX.Y.Z ` and print
  `node agent: linux/amd64, linux/arm64` (both embedded agents).
- **Unit tests** run the script with fake `uname`, `curl` and `cosign`
  commands, covering all four platform mappings, unsupported OS/arch
  refusals before any download, the exact cosign verification arguments,
  signature failure, checksum mismatch and missing checksum entries, the
  pinned cosign download URL and checksum refusal, and wrong version or
  missing agent checks. The release verify job runs `install.sh` for real
  on linux/amd64 against the published release.

### The Homebrew formula

- **`Formula/tailsuite.rb`** is rendered by the helper from
  `checksums.txt`: all four platform URLs under
  `https://github.com/bulkhead-labs/tailsuite/releases/download/vX.Y.Z/`
  with their SHA-256, version without `v`, Apache-2.0, `bin.install
  "tailsuite"`, and a `test` that runs `tailsuite version` and checks
  `tailsuite v#{version} ` and both embedded agents.
- **Pushed by the release job** to `bulkhead-labs/homebrew-tap-tailsuite`'s default
  branch through the Contents API (`scripts/push-formula.sh`) with
  `HOMEBREW_TAP_TOKEN`. The formula itself does not verify cosign; the
  docs give `cosign verify-blob` commands. `check-formula` compares the
  tap's formula with the one rendered from the release's `checksums.txt`.

### The container image

- **`Dockerfile`:** `FROM
  gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab`,
  no shell, nonroot (65532), CA certificates; OCI labels;
  `ENTRYPOINT ["/tailsuite"]`. Multi-arch builds use `ARG TARGETARCH` to
  copy `dist/tailsuite_linux_${TARGETARCH}_*/tailsuite`, which carries
  the UI, templates, shipped tofu and both node agents; no Node or Go
  toolchain is in the image.
- **Built and pushed once, by the release job**, with a temporary
  `docker-container` buildx builder (pinned `moby/buildkit:v0.35.1`
  digest, removed afterwards) and
  `docker buildx build --push --platform linux/amd64,linux/arm64` to
  `ghcr.io/bulkhead-labs/tailsuite:vX.Y.Z` only (never `latest`), after
  `docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin` with
  `GHCR_TOKEN` (classic PAT with `write:packages`, the only scope it needs).
  No `packages: write` permission is given to any job.
- **Digest and signatures:** buildx metadata gives the index digest;
  `digests.txt` is the single digest-only reference
  `ghcr.io/bulkhead-labs/tailsuite@sha256:...`. The job runs
  `cosign sign` on that reference, makes `image.sbom.json` with syft and
  attests the image by digest with both `cyclonedx` and `slsaprovenance1`
  (`image.provenance.json`). It signs `install.sh`, `provenance.json`,
  `digests.txt`, `image.sbom.json` and `image.provenance.json` with
  `.sigstore.json` bundles; the formula is rendered and pushed to the tap,
  not signed as an asset.
- **Trade-off:** the distroless image has no OpenTofu. `init`, `export`,
  headscale labs and version work; the Tailscale engine's `tofu` work
  needs a pinned OpenTofu binary mounted or on `PATH`. A container lab
  needs the host's `/var/run/docker.sock` and the project folder mounted,
  plus whatever user/group access the socket requires; the default user
  is nonroot. Docs show the invocation.

### Workflows

- **`ci.yml` adds `snapshot`**, with no `if:` skip, on every PR, push to
  main and manual dispatch: `contents: read`, no environment or secrets,
  pinned checkout (`persist-credentials: false`) and pinned Nix action,
  no caches. It runs `goreleaser check` and
  `goreleaser release --snapshot --clean --skip=publish,sign` in
  `.#release`, verifies `checksums.txt` with `sha256sum -c`, checks the
  four archives, `checksums.txt` and four SBOMs with the helper
  (`check-dist`), extracts and runs the linux/amd64 binary's `version`
  (snapshot version and both agents), asserts `init --nix` refuses the
  snapshot, and builds and runs a linux/amd64 image locally with
  `docker buildx --load` (no push). The `check` job
  audits `release.yml` with actionlint and zizmor, adds shellcheck over
  `scripts/*.sh` and `scripts/install.sh.in`, and runs the helper tests
  with the rest of `go test ./...`.
- **`release.yml` triggers only on `push` tags `v*`.** No
  `workflow_call`, `workflow_dispatch`, `pull_request_target` or
  `workflow_run`; top-level `permissions: contents: read`; workflow-wide
  `concurrency` group `release` with `cancel-in-progress: false`
  serializes releases so two tags cannot race the tap formula or verify;
  a single `release` job in `environment: release` with only
  `contents: write` and `id-token: write` (no `packages: write`, no
  caches, no `vars`), pinned checkout with `fetch-depth: 0` and
  `persist-credentials: false`, pinned Nix action, and no event text in
  `run:`.
  1. **Preflight** (`scripts/release-preflight.sh`): validates the ref is
     `refs/tags/vX.Y.Z` in `bulkhead-labs/tailsuite`, HEAD is the tag
     commit, no release or draft exists for the tag, the minted tap token
     and GHCR_TOKEN are non-empty (never printed), the minted tap token
     can access exactly `bulkhead-labs/homebrew-tap-tailsuite` (the mint
     step's `repositories` input limits it; write access comes from its
     `permission-contents: write`), GHCR login succeeds, buildx exists,
     the GHCR tag `ghcr.io/bulkhead-labs/tailsuite:vX.Y.Z` does not already resolve,
     and `goreleaser check` passes. Nothing publishes before it passes.
  2. **GoReleaser** `release --clean --skip=publish` with the job token
     only; the runner's OIDC token (from `id-token: write`) supplies
     keyless signing.
  3. **`scripts/release-build-artifacts.sh`:** rejects an already
     resolving GHCR tag `ghcr.io/bulkhead-labs/tailsuite:vX.Y.Z`, verifies
     `checksums.txt` with `sha256sum -c`, renders `Formula/tailsuite.rb`
     (pushed later, not signed or uploaded), renders and signs
     `install.sh`, `provenance.json`, `digests.txt`, `image.sbom.json` and
     `image.provenance.json`; builds and pushes the multi-arch image with
     buildx; signs and attests the image by digest; checks the signed dist
     file list.
  4. **`scripts/release-publish.sh`:** creates the draft release with all
     37 assets, asserts the uploaded asset list matches, pushes the
     formula, and only then publishes the release
     (`gh release edit --draft=false`). No secret is echoed; secrets are
     in per-step environments only.
- **`verify` job:** `needs: release`, no environment, no secrets, only
  `permissions: contents: read`, no `id-token`, no caches, pinned
  checkout/Nix action. It builds the helper, reads the public release and
  tap through curl/GitHub's public API, checks the release is published
  with exactly the expected assets, downloads every asset, verifies every
  cosign blob signature and blob attestation against the exact identity
  (repository, ref, trigger pinned), decodes every attestation's DSSE
  predicate and matches its tag/ref/commit/run/subject-digest/SBOM fields
  against the signed `provenance.json` and `image.provenance.json` and
  `image.sbom.json`, checks `checksums.txt`, checks `provenance.json`'s
  tag/commit/run and every subject hash, checks the registry tag resolves
  to `digests.txt`'s digest via `docker buildx imagetools inspect --raw`,
  verifies the image signature and both image attestations by digest,
  runs the downloaded linux/amd64 binary's `version`, runs `install.sh`
  for real into a temp directory, and compares the tap formula with this
  release's checksums. It checks linux/amd64 only; the Linux and macOS
  channel matrix is #13's release tier.
- **Secrets stay exactly where 0013 put them:** only `GHCR_TOKEN` and
  `TAILSUITE_RELEASE_APP_PRIVATE_KEY` in the `release` environment, and no
  repo/org secrets or variables. The tap token is minted per run from the
  App key (0047); the GitHub release and keyless signing use the job's own
  permissions.

### Embedded tofu, lock and version

- **`tailsuite upgrade tofu`** now writes the shipped `.terraform.lock.hcl`
  as well as `tailsuite.tf` (leaving `tailnet.auto.tfvars` alone), and
  replaces a stale lock. A module no release shipped is still refused
  without `--force`, and a refusal changes neither file. Docs note that if
  a project's own `tofu init` wrote a lock, run `tofu init -upgrade` after
  a provider pin moves (or let `upgrade tofu` write the shipped lock).
- **`tailsuite version`** on a release shows `tailsuite vX.Y.Z ...` and
  `node agent: linux/amd64, linux/arm64`; the snapshot shows its snapshot
  version and both agents.

## Maintainer setup (exact)

**Status (2026-12-26):** steps 1–6 were confirmed by the maintainer and the
branch `packages: write` refusal test passed with
`permission_denied: write_package`; the agent's temporary tap write was
revoked; step 8's first tag `v0.1.0` was pushed on 2026-12-26 and its
release workflow (run 51842885530: release, verify, published Linux and
macOS) passed. The agent has no write on the GHCR package (maintainer
confirmed 2026-12-27).

**Amended by [0047](0047-github-app-tap-token.md) (2026-12-23; revised
2026-12-25):** the tap token is minted per run by a private org-owned GitHub
App installed on `bulkhead-labs/homebrew-tap-tailsuite` (Contents: read and
write) using the private key stored only as
`TAILSUITE_RELEASE_APP_PRIVATE_KEY` in `release` (workload federation could
not match tag pushes); its App ID is a literal in `release.yml`. There is no
`HOMEBREW_TAP_TOKEN` secret. `GHCR_TOKEN` stays a classic PAT, because GitHub
Packages supports only classic PATs, and it is owned by the account that
pushes tags (`github.actor` in the preflight `docker login`), with only
`write:packages`.

1. Create `bulkhead-labs/homebrew-tap-tailsuite` yourself (confirm the
   creator; confirm the agent has no write (Read at most) — the agent's
   temporary write on the tap during #2/#119 setup was revoked before
   v0.1.0, `push: false` confirmed), with a default-branch ruleset
   (deletion and non-fast-forward only) that lets your push pass.
2. Create the GHCR container package `ghcr.io/bulkhead-labs/tailsuite`
   yourself, public, not inheriting this repo's access; confirm the agent
   has no write.
3. Create the GitHub App `tailsuite-release` (see
   [0047](0047-github-app-tap-token.md)), install it on the tap repo only,
   and store its private key in `release` as
   `TAILSUITE_RELEASE_APP_PRIVATE_KEY`. App private keys do not expire:
   rotate them at least every 90 days and immediately if exposed, storing
   the new key and deleting the old one.
4. Confirm in the App's settings that the App is installed only on
   `bulkhead-labs/homebrew-tap-tailsuite`.
5. In the existing `release` environment store only:
   - `GHCR_TOKEN`: a classic PAT with `write:packages` (not the UI's
     default `repo`), owned by the account that pushes tags;
   - `TAILSUITE_RELEASE_APP_PRIVATE_KEY`: the GitHub App's private key.
6. After the package exists, run a branch workflow with
   `permissions: packages: write` pushing to the package; it must be
   refused. Post the evidence on #2.
7. Revoke the agent's temporary write on the tap and confirm the agent has
   no write on either the tap or the GHCR package before the first tag.
   (Tap write revoked and `push: false` confirmed before v0.1.0; agent has
   no write on the GHCR package, maintainer confirmed 2026-12-27.)
8. Push a release tag (for example `v0.1.0`) as the maintainer and approve
   the `release` environment deployment. Agents never create tags or
   releases.

## Evidence (checked 2026-12-22; release evidence 2026-12-26)

Checked locally (no tag or release created, no secrets touched):

- `go test ./...`, `TAILSUITE_REQUIRE_AGENT=1 go test ./...`,
  `go vet ./...`, `go build ./...`, `go mod tidy -diff` and
  golangci-lint 2.15.0 pass; the new helper, formula, provenance,
  shipped-tofu and install-script tests cover rendering, refusals,
  mappings, signatures/checksums and the pinned cosign path. The race
  tests need gcc/cgo, which this VM lacks; CI runs them in the Nix shell.
- `goreleaser check` passes with the pinned 2.20.1 binary; a snapshot
  build under the shared lock produced four archives, `checksums.txt` and
  four CycloneDX SBOMs; `check-dist` passed; the snapshot binary printed
  `tailsuite v0.0.0-snapshot-1767297 ...` and
  `node agent: linux/amd64, linux/arm64`; `init --nix` refused it; the
  local image built with `docker buildx --load` and printed the same. A
  two-platform OCI build with the pinned BuildKit container driver
  succeeded (linux/amd64 and linux/arm64).
- `cosign attest-blob --type slsaprovenance1` and `cyclonedx` accept the
  helper's predicates and `verify-blob-attestation` verifies them (tested
  offline with a local key; keyless signing needs the real tag run). The
  verify script's DSSE predicate decoding and field matching were tested
  against cosign-generated bundles offline.
- `shellcheck` 0.12.0 is clean on `scripts/*.sh` and
  `scripts/install.sh.in`; actionlint 1.7.12 and zizmor 1.33.1
  (`--offline`) are clean on the workflows; lychee 0.24.2 passes the
  local docs links; `node --test tests/statuspage/plan.test.cjs` passes
  24 tests; the new `flake.nix` shell is formatted with nixfmt 1.5.0.
  This development VM has no Nix, so `nix flake check` and
  `nix develop .#release` were not run here; CI runs them.
- **Verified 2026-12-25:** the package is public (anonymous registry
  inspect succeeds); a temporary branch workflow with `packages: write`
  and `github.token` logged in to GHCR but its `docker push` was refused
  (`denied: permission_denied: write_package`, run 51804803853; evidence
  on #2).
- **Verified on v0.1.0 (2026-12-26, run 51842885530):** the real GitHub
  App token mint and live preflight; GoReleaser build, SBOMs and keyless
  cosign signing; multi-arch container push to `ghcr.io/bulkhead-labs/tailsuite:v0.1.0`
  and digest verification; formula push to `bulkhead-labs/homebrew-tap-tailsuite`;
  release upload and publish (37 assets); the secret-free `verify` job;
  and the `published` matrix on Linux and macOS (install from `install.sh`,
  headscale journey from the installed binary, container, Homebrew install).
  The first attempt failed only on the GHCR push because `GHCR_TOKEN` was
  owned by the wrong account; replacing it with a classic `write:packages`
  PAT owned by the tag pusher fixed the rerun.

  **Since 2026-12-29:** v0.2.1 went through the same workflow
  ([run 52551391099](https://github.com/bulkhead-labs/tailsuite/actions/runs/52551391099)).
  The release, `verify` and `published` jobs passed, and the release has 39
  assets.

## Why

- **One trusted publisher, verified by exact identity.** GoReleaser does
  the repetitive build/sign work without publishing; the release job
  inside `release` assembles and checks everything before one last
  publish; the secret-free verify job re-checks users' public channels.
- **A version-stamped install script** means no "latest" lookup and no
  separate verification service on Pages; a user downloads the script
  from one immutable release and it verifies that same release's
  checksums.
- **A hand-written, unit-tested formula generator** is necessary because
  GoReleaser 2.20 dropped `brews`; it is deterministic and checked
  against the tap after the push.
- **Exact pins with evidence** keep the base image, cosign download and
  tools reproducible and at least two weeks old.

## Alternatives

- **GoReleaser's `dockers_v2`, old `brews` or publishing GoReleaser
  itself.** `dockers_v2` pushes only in the publish phase, `brews` is
  gone, and OSS has no `before_publish` hook; splitting build/sign from
  the single publishing job keeps the draft checked before anything is
  public.
- **Let the release job use `GITHUB_TOKEN` with `packages: write` for
  GHCR.** Rejected: the package must not inherit the repo's access, and
  the branch `packages: write` refusal is part of the trust boundary.
  Rejected also: a GitHub App token for GHCR, because GitHub Packages
  accepts only classic PATs (or `GITHUB_TOKEN` for a package linked to the
  workflow's repository). The maintainer's classic PAT with `write:packages`
  stays.
- **Sign the container with a key committed in the repo or use
  `latest`.** Keyless OIDC and tag-only images keep verification pinned to
  the release workflow and identity.
- **Write the install script by hand on each release.** Error-prone; the
  helper stamps the tag and the tests cover it.
- **Verify all Linux and macOS channels in this workflow.** That matrix
  is #13's release tier; here the verify job covers Linux/amd64 plus the
  container, install script, provenance and formula.

## Given up

- **The formula generator is ours to maintain** (GoReleaser no longer
  generates formulas).
- **A release is not atomic across GHCR, the tap and GitHub.** Preflight
  and the draft release catch most failures, but a failure after the
  image push or formula push leaves state to fix forward; immutable
  releases burn a tag/version once published.
- **Provenance is generated by the release job**, not a separate hardened
  SLSA L3 builder; it names the job's run and commit and is signed by the
  release identity, not a dedicated provenance service.
- **No Windows binaries** (linux and darwin amd64/arm64 only).
- **The container has no OpenTofu and no shell**, defaults to nonroot,
  and needs Docker socket/group access and mounted project data; the
  Tailscale engine's OpenTofu work needs OpenTofu mounted or on `PATH`.
- **No `latest` container tag**; users pin a tag or digest.
- **The release workflow restores no caches** (0013), so releases build
  from cold Nix/Go/syft state; that is slower by design.
- **The verify job runs linux/amd64 only**; the published-channel matrix
  on Linux and macOS is #13.
- **The first real keyless release (`v0.1.0`, 2026-12-26) passed**
  (release, verify, published channels; see the verified evidence above);
  the agent has no write on the GHCR package (maintainer confirmed
  2026-12-27).
