# tailsuite

**Prove what your tailnet allows.** tailsuite rebuilds your tailnet in a
local lab, on real Tailscale clients, sends real traffic between them, and
shows what can actually reach what. Then it helps you lock it down, proves
the lockdown works on every pull request, and deploys it through OpenTofu.

> **Status: building the first milestone.** **v0.1.0 is released** (2026-12-26)
> via the signed release pipeline: linux/darwin amd64/arm64 archives,
> `install.sh`, the public container `ghcr.io/bulkhead-labs/tailsuite:v0.1.0`
> (all signed keyless with cosign and verified by the release workflow)
> and the Homebrew formula pushed to
> `bulkhead-labs/homebrew-tap-tailsuite` (unsigned). M1's only open
> issue is #113 (the Go 1.27.5 timing bump) ([0045](docs/decisions/0045-release-pipeline.md)).
> Built from source, `init`, `up` (with its local UI), `test`, `down` and
> `export tofu` work on headscale and, with the test organization's OAuth
> client in `TAILSCALE_OAUTH_CLIENT_ID/SECRET`, on Tailscale throwaway
> tailnets (`--engine tailscale` or a profile that names it). On `main`,
> not yet in a release, `test` also sends UDP and pings
> ([0049](docs/decisions/0049-udp-and-icmp-probes.md)), checks every device
> pair on every declared port ([0048](docs/decisions/0048-matrix-run.md)) and
> starts with how many of those paths are open
> ([0050](docs/decisions/0050-the-headline.md)), the local UI's page shows
> the same matrix as a table with each cell's evidence and rules
> ([0054](docs/decisions/0054-the-matrix-on-the-page.md)), `test` checks
> admin ports, wildcard sources and Funnel on its own
> ([0053](docs/decisions/0053-the-baseline-pack.md)), not yet run on real
> Tailscale, `diff` says which declared paths a change opens or closes
> ([0051](docs/decisions/0051-the-diff.md)), and `init` has the `wide-open`
> template. A GitHub Action
> ([0052](docs/decisions/0052-the-github-action.md)) is built and waits for
> v0.2.1, the release it installs. The user-journey suite and its CI
> tiers are built
> ([0046](docs/decisions/0046-journey-suite-and-ci-triggers.md)); its
> import and deploy steps remain explicitly unproven stubs until those
> milestones land. Follow along on the
> [status page](https://bulkhead-labs.github.io/tailsuite/), the
> [plan](docs/plan.md) and the
> [milestones](https://github.com/bulkhead-labs/tailsuite/milestones).

## Why

A new tailnet starts with an allow-all policy: every device can reach every
other device on every port. Most teams love what Tailscale does and never
change that. Existing tools lint the policy or evaluate rules. None of them
sends real traffic to prove what gets through, so nothing catches the gap
between what a policy says and what a network does.

## How it will work

```
tailsuite init --template startup   # a project folder you own; --nix for a pinned dev shell
                                    # or --template wide-open: the same devices, with everything allowed
tailsuite up                        # the lab plus a local UI in your browser, until Ctrl-C
                                    # press Run the tests on the page, or in another terminal:
tailsuite test --profile pr         # (in another terminal) real HTTP, TCP, UDP and pings today; allow and deny, both proven
tailsuite diff --base origin/main   # which paths to declared ports your change opens or closes, proven on two labs
tailsuite export tofu [dest]        # write tofu/ from the declared model (the shipped module and tagged devices)
tailsuite import tailscale          # read-only: your tailnet as a project, with OpenTofu
tailsuite deploy                    # lab tests → tofu plan → blast-radius diff → apply
```

There are two templates, both synthetic. `startup` is a small team's
policy, with tests for what it allows and blocks. `wide-open` has the same
devices under the allow-all rule a new tailnet starts with. Run its tests,
and the terminal and the page both start with this:

> **All 9 paths checked are open.**
> 4 devices. 3 of the open paths reach an admin port (Postgres, 5432).
> This policy is allow-all: grant 1 lets every device reach every other on every port.

Then narrow the policy and watch paths close.

- **Real, not mocked.** Real `tailscaled` in containers, on a real control
  plane: [headscale](https://github.com/juanfont/headscale), or a throwaway
  Tailscale tailnet. Anything the lab can't reproduce shows as UNKNOWN,
  never as a pass.
- **Only what Tailscale documents.** A grant or an ACL with a port or protocol
  in no form Tailscale's docs give, such as `"ip": ["tcp:80,443"]`, stops the
  run before a lab starts, and tailsuite says how to write it. Protocols other
  than TCP, UDP and pings have no probe yet, so a test over one is UNKNOWN.
- **Every deny has a positive control.** A dead service looks exactly like
  a blocked one, so each deny is paired with proof that the target is alive.
- **Silence alone never proves a deny.** A dropped UDP packet looks like a
  lost one. A deny also needs the target's own packet filter to hold nothing
  that would let the traffic in, and proof over the same protocol that the
  target is alive.
- **Every path, not only the ones you thought to test.** After your tests,
  `tailsuite test` tries every pair of devices on every port `lab.yaml`
  declares, and says which are open, which are closed, and which this lab
  can't prove. It starts with the count, any open path to an admin port such
  as SSH or Postgres, and whether the policy is allow-all. A path it couldn't
  prove is never counted as closed.
- **The ports you forgot.** Unless you pick only some tests, a run also tries
  seven TCP admin ports, such as SSH, Docker and Redis, between every pair of
  devices, even where `lab.yaml` declares nothing. It flags a rule with `*` as
  its source that really lets every device in, and a policy that allows Funnel.
  A path your tests expect isn't flagged, and findings fail a run only if its
  profile says `findings: fail`.
- **OpenTofu owns the config; tailsuite owns the machines.** The module that
  configures the lab is the one that configures production. On headscale,
  for now, tailsuite applies the module's values itself.
- **Read-only by default.** Writing to your real tailnet is an explicit,
  gated step.
- **Local first.** Your policy and your credentials stay on your machine or
  in your CI.

## Install

Release `v0.1.0` (2026-12-26) ships linux and darwin
amd64/arm64 binaries, an install script, a Homebrew formula and a
multi-arch container image. The release artifacts are signed keyless with
cosign and pinned to the release workflow's exact identity; the formula is
pushed to the tap. Nothing here looks up "latest".

v0.2.0 (2026-12-29) has no files, and an immutable release can't be given
any. Use v0.1.0 until v0.2.1 is released.

- **Homebrew:**
  `brew install bulkhead-labs/tap-tailsuite/tailsuite` (the formula installs the
  archive; it does not verify cosign by itself).
- **Install script:** download `install.sh` from the
  [release page](https://github.com/bulkhead-labs/tailsuite/releases/tag/v0.1.0)
  and run `sh install.sh`. It verifies the release's
  `checksums.txt` with cosign against the exact identity, verifies the
  archive, installs to `$HOME/.local/bin` (or `$TAILSUITE_INSTALL_DIR`),
  and checks `tailsuite version` and both embedded node agents.
- **Container:** `ghcr.io/bulkhead-labs/tailsuite:vX.Y.Z` (multi-arch,
  nonroot distroless, no shell and no OpenTofu); verify its digest against
  the release's `digests.txt` and its cosign signature/attestations before
  use.
- **Verification:** every signed release file has a cosign
  `.sigstore.json` signature bundle: `checksums.txt`, the four archives and
  their SBOMs, `install.sh`, `provenance.json`, `digests.txt`,
  `image.sbom.json` and `image.provenance.json`, and from v0.2.1
  `tailsuite-pr.yml`. Attestations are bound to
  each archive (SLSA provenance and CycloneDX), `checksums.txt` (SLSA
  provenance), and the container image by digest (SLSA provenance and
  CycloneDX). The Homebrew formula is rendered and pushed to the tap
  separately, not signed or uploaded as a release asset. Everything is
  pinned to
  `https://github.com/bulkhead-labs/tailsuite/.github/workflows/release.yml@refs/tags/vX.Y.Z`,
  issuer `https://token.actions.githubusercontent.com`, workflow
  repository `bulkhead-labs/tailsuite`, ref `refs/tags/vX.Y.Z` and trigger
  `push`. See the [architecture](docs/architecture.md#distribution) for
  the exact `cosign verify-blob` / `cosign verify` commands and container
  mounts.

More in the [architecture](docs/architecture.md) and the
[decisions](docs/decisions/README.md).

## In your CI

**Not usable yet: it needs v0.2.1, which isn't released yet.** From
v0.2.1 on, each release comes with `tailsuite-pr.yml`, a workflow file to copy
into `.github/workflows/`. Then each pull request gets a job page with your
tests' results, the headline, tailsuite's own checks of admin ports, wildcard
sources and Funnel, and the paths the change opens or closes. It needs
`contents: read` and no secrets, and the lab runs on headscale. It's made to
work on pull requests from forks too, but **it hasn't been run from a fork
yet**, and GitHub can hold a new contributor's run until a maintainer approves
it.

- **A failed test fails the job.** If the comparison couldn't run, the job fails
  too.
- **A path that opens doesn't fail the job**, unless a test of yours says it
  shouldn't, or one of tailsuite's own checks finds it and the default profile
  in `lab.yaml` says `findings: fail`. Without that line, nothing those checks
  find fails the job.
- **The comparison covers only the devices and the `listen:` ports in
  `lab.yaml`**, over TCP and UDP. It doesn't say who can ping what.
- **A green check helps you review. It doesn't stop the author.** A pull
  request can change the workflow, your tests and `lab.yaml` along with the
  policy. Read changes to `.github/` and to the project's folder as code, for
  example with CODEOWNERS. An organization ruleset can require a workflow that
  lives in another repository, where your plan has that.
- **`project` names a real folder**, never a symlink or a submodule. The
  Action refuses those, because a pull request could use one to choose what
  it's compared with.
- **When the job passes, the page names the base commit it's about**, also when
  that commit has no project to compare with. If the pull request is pointed
  at another branch, or the base moves on, it needs a new run.
- **Use GitHub's own runners.** Never run a fork's pull request on one of
  yours.
- **The file names the release's commit**, and that commit names the one signed
  release it installs, which it verifies first. To upgrade, copy the next
  release's file.

## Testing

The tiers are in [the plan](docs/plan.md#test-and-release-tiers) and
[decision 0046](docs/decisions/0046-journey-suite-and-ci-triggers.md).

- **Lint and unit:** `go test ./...` (or `nix develop .#ci --command go
  test -race ./...`), plus `golangci-lint`, `scripts/vet-tags.sh` (every build
  tag), `lychee`, `actionlint`, `zizmor`, `shellcheck`, `nixfmt` and the
  release scripts as CI runs them.
- **Integration on headscale:** `nix develop .#ci --command sh -c 'go
  generate ./internal/agentbin && go test -count=1 -p 1 -tags integration ./...'`
  with Docker.
- **User journey (headscale, no credentials):**
  `nix develop .#default --command sh scripts/journey.sh` builds and
  verifies the GoReleaser snapshot archive, then drives the extracted
  binary through init, `up --detach`, `test --json`, the UI link, `export
  tofu` into a fresh project with `runner.Compare`, a scripted change that
  must FAIL the deny test, `diff` on that change, and teardown. Pending
  import/plan/deploy steps report `SKIPPED` and "not proven" until their issues land.
- **GitHub Action (headscale, no credentials):**
  `nix develop .#default --command sh scripts/journey.sh --action` runs the
  Action's own steps on synthetic pull requests, with the snapshot binary in
  place of the release it would install.
- **Real Tailscale (nightly / branch-run):**
  `scripts/journey.sh --engine tailscale --record-fixtures` and
  `go test -count=1 -tags tailscale ./internal/engine/tailscale -v -timeout 20m
  -run`, with `TestBareGrantsCompiledFilter` or `TestPortForms` (every port and
  protocol form), need the test organization's
  `TAILSCALE_OAUTH_CLIENT_ID/SECRET`; on a branch they run through
  `.github/workflows/tailscale.yml` in `branch-run` with the maintainer's
  approval each run, which also runs the full `tailscale`-tagged engine
  integration suite (`go test -count=1 -tags tailscale
  ./internal/engine/tailscale -v -timeout 20m`, #110). Each job fails before
  running if either credential is missing, rather than letting the test skip
  green (#126). `cleanup.yml` runs nightly on `main` and also runs
  `TestCleanupDeletesCreatedTailnet` to prove real cleanup deletion (#110).
  Fixtures are sanitized and compared, never auto-committed.
- **UI smoke:** `nix develop .#default --command go test -count=1 -tags ui
  ./internal/ui/` (pinned Playwright image with Docker).

## Contributing

Development is in the open: every piece of work is a
[GitHub issue](https://github.com/bulkhead-labs/tailsuite/issues), and the
[open design questions](https://github.com/bulkhead-labs/tailsuite/issues?q=is%3Aopen+label%3Atype%3Adesign)
are where to weigh in. See [CONTRIBUTING.md](CONTRIBUTING.md) and
[docs/process.md](docs/process.md).

## Licence

[Apache-2.0](LICENSE). Maintained by [Bulkhead Labs](https://bulkheadlabs.com).

tailsuite is an independent project, not affiliated with or endorsed by
Tailscale Inc. "Tailscale" is a trademark of Tailscale Inc. See
[TRADEMARK.md](TRADEMARK.md).
