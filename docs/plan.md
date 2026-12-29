# Plan

**Last checked against the repo: 2026-12-29.** Current milestone: **M1, in
progress.**

This file is the plan of record. It changes in the same pull request as the
work it describes, and is checked again after every merge
([process](process.md)). If it disagrees with the code or the issues, it's
a bug.

## Goal

Anyone who runs a tailnet can see, in minutes, what it actually allows,
proven with real traffic. Then they can fix it, keep it fixed in CI, and
deploy the fix through OpenTofu, without cloning anything or trusting a
hosted service.

**How we'll know:**

| Measure | Target |
|---|---|
| Install to the first picture of a tailnet | Under 1 minute |
| Install to live, verified results | Under 5 minutes |
| Import to a zero-change `tofu plan` | Under 10 minutes |
| User-journey suite on every release | Green, from the published install channels |
| Results that are wrong rather than UNKNOWN | Zero known; each one is a `type:bug` |

## Principles

1. **Truth over mocks.** Real clients, real control planes, real traffic.
   Anything the lab can't reproduce shows as UNKNOWN or REFUSED, never as a
   pass or a deny ([0001](decisions/0001-truth-over-mocks.md)).
2. **Read-only by default; earn each permission.** Writing to a real
   tailnet is explicit, gated, and uses a credential held only for that
   write ([0007](decisions/0007-read-only-by-default.md)).
3. **Local first.** Policies and credentials stay on the user's machine or
   in their CI.
4. **Real probes, not policy evaluation**: SSH, HTTP(S), TCP, UDP, DNS,
   Postgres, ICMP.
5. **Minutes to value.** A picture first; live results stream in behind it.
6. **Swappable by design.** Sources, engines, sandboxes, probes and outputs
   sit behind interfaces ([architecture](architecture.md)).
7. **Open source, Apache-2.0.** Adoption first. A paid edition may come
   later, as separate modules; the core stays open
   ([0006](decisions/0006-apache-2-dco-open-core.md)).

## Milestones

Live progress is on the
[status page](https://bulkhead-labs.github.io/tailsuite/) and in
[GitHub milestones](https://github.com/bulkhead-labs/tailsuite/milestones).

| | Milestone | Status | What ships | How a user starts here |
|---|---|---|---|---|
| **M1** | [Walking skeleton](https://github.com/bulkhead-labs/tailsuite/milestone/1) | In progress | 3 nodes (laptop, server, db), a policy, 3 tests (allow, deny, positive control), both engines, the local UI, the OpenTofu module that configures the lab, the round-trip check, the release pipeline, the user-journey suite | `brew install` → `tailsuite init` → `tailsuite up`, about 5 minutes |
| **M2** | [Tags, grants and the diff](https://github.com/bulkhead-labs/tailsuite/milestone/2) | In progress | Tags, grants and ports; UDP and ICMP probes ([0049](decisions/0049-udp-and-icmp-probes.md)); the reachability matrix; the blast-radius diff (#140, [0051](decisions/0051-the-diff.md)): built in the terminal, as JSON and as Markdown; the headline (#33, [0050](decisions/0050-the-headline.md)): built; the matrix on the page (#142, [0054](decisions/0054-the-matrix-on-the-page.md)): built; names in rules read from a closed list, and REFUSED when they can't be told (#187, [0056](decisions/0056-names-in-rules.md)): built; the baseline pack (#32, [0053](decisions/0053-the-baseline-pack.md)): built, not yet run on real Tailscale; every port and protocol form (#141, [0055](decisions/0055-port-and-protocol-forms.md)): built, and proven on headscale and on real Tailscale with TCP, UDP and pings; the GitHub Action (#143, [0052](decisions/0052-the-github-action.md)): built, and usable from v0.2.1, the release it installs; the `wide-open` template (#139) | Add tailsuite to their repo's CI |
| **M3** | [SSH, subnets and exit nodes](https://github.com/bulkhead-labs/tailsuite/milestone/3) | Not started | Tailscale SSH (root vs nonroot, check mode, session recording); subnet routers with fake LANs; exit nodes with a fake internet; differential fuzzing across the engines (#42); **engine scorecard #1** | The scenarios people get burned by |
| **M4** | [Users and posture](https://github.com/bulkhead-labs/tailsuite/milestone/4) | Not started | Users and groups; IP sets and app grants (#144); pinned addresses on headscale (#67); posture (OS mimicked, real client versions) and `attrConfig`; equivalence classes; **engine scorecard #2**. The lab is feature complete | |
| **M5** | [Import](https://github.com/bulkhead-labs/tailsuite/milestone/5) | Not started | Read-only import from the Tailscale API or an OpenTofu plan (#36); onboarding with no credentials: a pasted policy or a demo (#35); a library of synthetic sample configs (a homelab, a segmented startup, contractors, subnet-heavy); import to OpenTofu with a zero-change plan as the proof | Connect read-only: their tailnet in 2 minutes, on IaC in 10 |
| **M6** | [Deploy](https://github.com/bulkhead-labs/tailsuite/milestone/6) | Not started | Editing the policy in the UI, and the diff on the page (#34); `tailsuite deploy` with the apply gates; PR mode for GitOps or Terraform-managed tailnets; deploy from the Action | Ship a change safely |
| **M7** | [Public launch](https://github.com/bulkhead-labs/tailsuite/milestone/7) | Not started | Docs site, the in-browser paste page, the generated quick-start repo (#148), the launch post | Zero install |

Status values: Not started, In progress, Done. A milestone is Done when
every issue in it is closed **and** the user-journey suite passes on a
release built from it.

**Engine scorecards.** Both engines are built from M1
([0002](decisions/0002-two-engines.md)). After M3 and M4 they are scored on:

- setup time and run time;
- flaky runs per 100;
- REFUSED or UNKNOWN results on the same suite;
- divergences found by comparing their compiled filters;
- code size per engine, and what broke on upgrades.

The scorecard picks the default engine, and is recorded as a decision.

## Definition of done

Every feature, in every milestone, ticks all of these, or says why not in
its pull request:

1. **Lab:** it runs in the lab on **both engines**, or the engine that can't
   do it reports REFUSED.
2. **Tests:** unit tests, a lab integration test, and a step in the
   user-journey suite if users will touch it.
3. **UI:** it shows in the local UI.
4. **OpenTofu:** it's expressed in the module, and the round trip still
   gives the same results.
5. **Release:** it ships in the binary and works when installed from the
   release artifacts.
6. **Docs:** this plan, the architecture and the README are true after the
   merge.
7. **Decision:** a record in [`decisions/`](decisions/README.md) for any
   trade-off, added to its index.

The [pull request template](../.github/pull_request_template.md) carries
this list, and the `pr-ready` skill checks it before review
([process](process.md)).

## Test and release tiers

| Tier | When | What |
|---|---|---|
| Lint and unit | Every push to a PR or to `main` | Go tests, linters, `go vet` under every build tag ([0018](decisions/0018-go-toolchain-flake-ci.md)), the release helper and install-script tests, shellcheck on the release and Action scripts, the status page tests (`node --test`), the docs link check, the workflow audit, the Nix build, the release snapshot build and its artifact checks; also a plain `go build` without Nix; the DCO sign-off check on PRs |
| Integration | Every push to a ready PR, and on demand (`workflow_dispatch`) | The lab on headscale/Docker/OpenTofu: `go test -p 1 -count=1 -tags integration ./...` (serialized so integration packages don't see each other's Docker labs), including 0021's headscale bare-grants test |
| **User journey** | When a PR is marked ready, on every push to a ready PR, on demand for any branch (`journey.yml`, no secrets) | Installs the binary **from the GoReleaser snapshot archive**, whose checksums, snapshot version and both embedded node agents are verified: `init --template startup` → `up --detach` with the UI link answering → `test --json` (records the template's UNKNOWN/REFUSED, and checks its three open paths, its headline and its baseline checks) → `export tofu` into a fresh copy of the project → `test --json` there → `runner.Compare` agrees → a scripted change makes the deny test FAIL (exit 1) and opens one more path → `diff --base HEAD --json` on that change, uncommitted, reports it as the one path that opens, and the two unproven paths apart → `init --template wide-open` and `test --json --strict` on a lab of its own, with all nine declared paths open, the headline that says so, and baseline findings that don't fail it → `down` and no leftover labelled Docker resources. Pending steps (`import` #36/M5, `tofu plan` zero changes #36/#20, `deploy` #34/M6, re-import #36/M5) are explicit SKIPPED stubs marked unproven; a pending command appearing fails until promoted. Plus a Playwright UI smoke test in the same workflow (0046) |
| GitHub Action | When a PR is marked ready, on every push to a ready PR, on demand for any branch (`journey.yml`, no secrets); on a release, in the `published` job | The steps of `action/action.yml` themselves, on synthetic pull requests with a real merge commit and real labs: one that widens the policy, one whose tests agree with the change, and a hostile one. The snapshot binary stands in for the release it would install, and apart from that its real install step installs v0.1.0. On a release nothing stands in. Its scripts' refusals run with the unit tests ([0052](decisions/0052-the-github-action.md)) |
| Real Tailscale | Nightly on `main`, and on demand on a branch through `branch-run` with the maintainer's approval each run (`tailscale.yml`) | The same journey on throwaway Tailscale tailnets, re-recording the sanitized API fixture the per-PR import step will use (compared, never auto-committed; a first or changed recording fails and uploads the sanitized candidate for a PR; the first sanitized recording is committed). Also `TestBareGrantsCompiledFilter`: two pinned-image nodes, a positive control (8080 allowed, 8081 denied; and since 0049 UDP and pings, allowed and denied), then bare `{"grants": []}` with no `acls` set directly through the API, bounded poll for an empty compiled filter and everything that was open closed, always tearing down the tailnet (0021, 0046). Also `TestPortForms`, every port and protocol form with real traffic, and `TestPortFormsRefused`, what Tailscale answers to the rules tailsuite refuses; both first passed 2026-12-29, in run 52433323334 (0055). The `branch-run` job also runs the full `tailscale`-tagged engine integration suite (`TestTailscaleEngineEndToEnd`, `TestCreateTailnetNameCollision500`, `TestEmptyGrantsValidateRealAnswers` and the two above; the first three first passed 2026-12-25 in run 51834494559, #110 closed), each check even if the one before it failed. `TestBareGrantsCompiledFilter` and `TestTailscaleEngineEndToEnd` passed with UDP and pings on 2026-12-28, in run 52328151568 (0049). `tailsuite test` hasn't sent either there: the journey's templates have no UDP listener and no ping test. The cleanup test skips there without the cleanup secrets |
| Cleanup | Nightly on `main`, and by hand | Deletes leaked `tailsuite-<runID>` tailnets older than 6 h by default (`TS_CLEANUP_MIN_AGE` can raise it), never the explicitly protected original tailnet (`TS_CLEANUP_PROTECTED_TAILNET_ID/NAME` required), with the nightly-only all-scope OAuth client (0043). Then proves real cleanup deletion with `TestCleanupDeletesCreatedTailnet` (passed 2026-12-25 in run 51834479298, #110 closed); a credential guard fails the job if any OAuth variable is missing. Age isn't a lab-lifetime bound: `up` can run longer; protect long-lived labs or raise the age. |
| Upstream canary | Nightly | Latest headscale and Tailscale client images |
| Release | On a tag | `release.yml` in the approved `release` environment builds, signs and publishes the release artifacts (binaries, install script, container image, SBOMs, provenance) and pushes the Homebrew formula; its secret-free `verify` job checks the published artifacts, container digest and image, install script and formula; its secret-free `published` matrix job installs from `install.sh` on Linux and macOS, runs `init` and `export tofu`, runs the headscale journey, the GitHub Action (from v0.2.1 on) and the container digest on Linux, and checks the Homebrew install on macOS when Homebrew is present. Exercised on **v0.1.0** (2026-12-26): release, verify and published (Linux + macOS) all passed (0045, 0046) |

**Running:** lint and unit, including the release snapshot build and
checks, on every push to a PR or to `main`
([0018](decisions/0018-go-toolchain-flake-ci.md),
[0045](decisions/0045-release-pipeline.md)), and the DCO sign-off check
on PRs ([0040](decisions/0040-dco-check-in-ci.md)). On ready PRs and on
demand, `.github/workflows/journey.yml` runs integration on headscale,
the user journey from the snapshot artifact, the Playwright UI smoke
test and the GitHub Action, with no secrets (0046, 0052). A job skipped by its `if:` reports success,
so none of these is ruleset-required yet; the reviewer and `pr-ready`
treat a skipped twin as not run.
**Released: v0.1.0 (2026-12-26).** The release workflow
(`.github/workflows/release.yml`, 0045) runs only on a `v*` tag pushed by
the maintainer and approved in the `release` environment. On v0.1.0
(run 51842885530) the App tap token, preflight, GoReleaser build/SBOM/cosign
signing, multi-arch container push, formula push to
`bulkhead-labs/homebrew-tap-tailsuite`, release upload and publish all
passed; `verify` (exact identity, checksums, provenance, registry digest,
binary, `install.sh`, formula) and the secret-free `published` matrix
(install from `install.sh` on Linux and macOS, headscale journey, container,
Homebrew install) passed too. The next release, v0.2.1, uses the same workflow. The real Tailscale
workflow (`.github/workflows/tailscale.yml`, 0046) has the test
organization's `TAILSCALE_OAUTH_CLIENT_ID/SECRET` in `branch-run` and
`nightly` (the `nightly` copy was set by the maintainer 2026-12-25; the
nightly Tailscale workflows passed on 2026-12-26 and 2026-12-27, runs
51939874627 and 52101504914; each job now fails before running
if either credential is missing, #126); it needs a maintainer's
`branch-run` approval for a recording diff (a nightly journey fails and
uploads a sanitized candidate for a PR) and for the
`TestBareGrantsCompiledFilter` proof; the first sanitized fixture is now
committed. A later `branch-run` (51832008572, 2026-12-25) passed the full
journey (`implemented 7/7 PASS; pending 5 SKIPPED`), matched the fixture and
passed `TestBareGrantsCompiledFilter`; #121, #122, #124 and #126 are closed.
The `branch-run` job also runs the full `tailscale`-tagged engine
integration suite, which passed on 2026-12-25 (run 51834494559: `TestTailscaleEngineEndToEnd`,
`TestCreateTailnetNameCollision500`, `TestEmptyGrantsValidateRealAnswers`,
`TestBareGrantsCompiledFilter`, plus the journey and fixture match).
The cleanup workflow
(`.github/workflows/cleanup.yml`, 0043) has the maintainer's second OAuth
client, secrets and original-tailnet protection in `nightly` (confirmed
by the maintainer 2026-12-25; a manual run on `main` listed 0 candidates,
run 51804509726; and run 51834479298 on 2026-12-25 ran `TestCleanupDeletesCreatedTailnet`
PASS in 5.52 s — real cleanup deletion proven). It guards missing OAuth
variables so the job fails rather than skip the test green.
**Not running locally without credentials:** `tailscale`-tagged engine and
bare-grants tests skip without the test organization's credentials and run
only in the nightly/branch-run workflow. The `tailscale`-tagged round-trip
test skips too, and no workflow runs it: the journey's
`export_tofu_roundtrip` step proves the round trip there
([0044](decisions/0044-tofu-export-and-roundtrip.md)). Each job in
`tailscale.yml` and the `cleanup` job now fail in their first step, naming
only the missing variables, when a required OAuth credential is absent, so
a skipped test cannot leave a job green (#126; 0001, 0046).

**PRs open as drafts.** Drafts get lint and unit tests and the DCO check
only. Marking a PR ready starts the heavy tiers; a draft needs them early
by dispatching `journey.yml` on the branch. Any branch can run the PR
tiers by hand (`workflow_dispatch`, no inputs) before it's ready
([0008](decisions/0008-tests-and-pr-flow.md)); real Tailscale on a branch
goes through `tailscale.yml`'s `branch-run` environment, approved each
run by the maintainer.

**Stability rules:**

- images pinned by digest;
- unique names per run, and teardown always runs;
- assert on results, never timings;
- bounded waits only for policy propagation;
- a flaky test goes on a quarantine list with an issue, never silently
  retried.

## M1: order and prerequisites

**Maintainer prerequisites.** Each one blocks the issues listed.

| Prerequisite | Blocks |
|---|---|
| **Done (2026-10-24):** the CI trust model's settings (#39, [0013](decisions/0013-ci-trust-model.md)) | CI in #1; #2, #13, #14; #30's CI step |
| **Done (2026-12-27):** a dedicated Tailscale test organization, and an OAuth client with only the `tailnets` scope, stored in the `branch-run` environment (used by run 51804915565) and in `nightly`; the scheduled nightly Tailscale workflow passed on 2026-12-26 and 2026-12-27 | #3, #6, #13's nightly tier |
| **Done (2026-12-25):** the cleanup OAuth client (`all` and `tailnets:read`) and original-tailnet protection values are in `nightly`, and the `tailnets`-scope client is in `branch-run` and `nightly`; the full Tailscale engine integration suite passed in branch-run 51834494559 and real cleanup deletion passed in cleanup run 51834479298 (#110 closed). A `branch-run` approval is still needed for each manual run | #6's real-API proof, #10's real Tailscale round-trip proof, #13's nightly tier |
| **Done (2026-12-27):** `bulkhead-labs/homebrew-tap-tailsuite` with ruleset; public `ghcr.io/bulkhead-labs/tailsuite` package; private org-owned GitHub App `tailsuite-release` installed only on the tap (Contents write; App ID in `release.yml`; private key as `TAILSUITE_RELEASE_APP_PRIVATE_KEY` in `release`; rotate at least every 90 days and immediately if exposed — keys do not expire; [0047](decisions/0047-github-app-tap-token.md)); `GHCR_TOKEN` (classic PAT `write:packages` owned by the tag pusher) in `release`; the branch `packages: write` refusal test passed; the agent's temporary tap write revoked; and the first tag `v0.1.0` released (release, verify and published jobs passed). The agent has no write on the GHCR package (maintainer confirmed 2026-12-27) | #2 (release) |

**Order:**

1. **Settle the design questions that shape everything:**
   - #15, the tailnet model, together with #18 (the project layout, and
     explicit listeners in `lab.yaml` for M1): settled in
     [0014](decisions/0014-tailnet-model-and-project-layout.md);
   - #16, the test format: settled in
     [0015](decisions/0015-test-file-labels-profiles.md);
   - #17, the engine interface and capability matrix: settled in
     [0016](decisions/0016-engine-interface-capabilities.md);
   - #19, the UI stack: settled in [0017](decisions/0017-local-ui.md).
2. **Run the #3 spike**: done (2026-10-25). The Tailscale engine is a go
   ([research 0006](research/0006-throwaway-tailnets-spike.md)), and
   0016's two checks for it are settled in
   [0021](decisions/0021-empty-grants-and-the-marker-on-tailscale.md).
   Its findings for #6 are listed in research 0006. Leaked throwaway
   tailnets are deleted by a scheduled cleanup job, with a second OAuth
   client (`all` scope) held only in the `nightly` environment
   (maintainer, 2026-10-26, on #6).
3. **Build:**
   - #1, the Go module, the flake and CI for lint and unit tests: done
     ([0018](decisions/0018-go-toolchain-flake-ci.md));
   - #4, the Docker sandbox: done
     ([0019](decisions/0019-docker-sandbox.md));
   - #58, the tailnet model and loading a project: done
     ([0022](decisions/0022-reading-a-project.md));
   - #5, headscale: done ([0025](decisions/0025-headscale-engine.md)).
     Pinned addresses on headscale are #67, on M4; headscale 0.29.6 is
     #68: done (pinned 2026-12-20, under the two-week rule);
   - #7, the node agent: done
     ([0020](decisions/0020-node-agent.md));
   - #52, the node agent inside the binary: done
     ([0027](decisions/0027-embedded-agent.md));
   - #8, the test runner: done ([0026](decisions/0026-test-runner.md));
   - #12, the CLI: done ([0030](decisions/0030-the-cli.md)); `up`
     serves the UI from #11;
   - #81, how `up` starts and stops (`--detach`, `--clean`, `down --all`,
     defaults in `lab.yaml`): done
     ([0033](decisions/0033-up-start-and-stop-options.md));
   - #11, the UI: done ([0031](decisions/0031-the-local-ui-built.md));
     `up` serves it while it holds the lab;
   - #9, the OpenTofu module: done
     ([0032](decisions/0032-the-opentofu-module.md)); its run directory
     is applied by the Tailscale engine (#6, 0043);
   - #89, the UI says what each result and each path means, from the
     maintainer's first try of it: done (2026-12-21, #95);
   - #93, the local UI leads with the verdict: intents first, one row per
     device pair matching a chip on the map, shape for intent and color
     for the verdict, a self-laid-out map with no zoom or drag, and no
     Cytoscape; amends 0017, 0031 and 0035 in 0036 ([0036](decisions/0036-intents-first-verdict-and-map.md)):
     done (2026-12-21, #95). The matrix run is built (#138,
     [0048](decisions/0048-matrix-run.md)), and so is the headline (#33,
     [0050](decisions/0050-the-headline.md)), and the matrix on the page
     (#142, [0054](decisions/0054-the-matrix-on-the-page.md));
   - #92, the CLI says there's no project in this folder: done
     (2026-12-21, #94);
   - #49, the sandbox follows the current Docker context: done
     (2026-12-21, #96);
   - #54, the sandbox keeps internal lab networks off the host on Docker
     28+: done (2026-12-21,
     [0042](decisions/0042-sandbox-isolated-gateway.md)); isolated
     gateway mode where the engine supports it, and a warning where a lab
     starts on older engines;
   - #90, running the tests from the page: done (2026-12-21);
     [0038](decisions/0038-page-runs.md) amends 0017, 0030, 0031 and
     0036: the page runs the suite, a profile or one test on the lab
     `up` holds, one run at a time;
   - #99, the page's view after a terminal `tailsuite test` on an edited
     policy: done (2026-12-21);
     [0039](decisions/0039-view-refresh-on-results.md) amends 0038: a new
     results file rebuilds the view from the project before its results
     are sent;
   - #14, DCO sign-off enforced on pull requests: done (2026-12-21,
     [0040](decisions/0040-dco-check-in-ci.md));
   - #30, unit tests for the status page's plan parsing and disagreement
     checks: done (2026-12-21,
     [0041](decisions/0041-status-page-plan-tests.md));
   - #10, the round trip: done (2026-12-21,
     [0044](decisions/0044-tofu-export-and-roundtrip.md)).
     `tailsuite export tofu` writes the shipped module and
     `tailnet.auto.tfvars` from the declared model; structural tests prove
     the read-back, a headscale integration test rebuilds a fresh project
     and compares structured results with `runner.Compare`. The
     user-journey step is defined in 0044 and wired in #117
     ([0046](decisions/0046-journey-suite-and-ci-triggers.md)), and is the
     proof on real Tailscale: its `export_tofu_roundtrip` step passed in
     runs 51834494559 (2026-12-25, #110) and 52526699626 (the nightly of
     2026-12-29). The `tailscale`-tagged round-trip test compiles again
     since #150, and has never run with credentials.
4. **#6**, the Tailscale engine: done (2026-12-21,
   [0043](decisions/0043-tailscale-engine-and-cleanup.md)). One
   API-only tailnet per run named `tailsuite-<runID>`, users lowered to
   one tag each with every rewrite recorded, the 0021 validate gate,
   pinned IPv4, `CheckKernelTUN` on every node, OpenTofu apply from
   tailsuite's run directory, and a bounded 60 s readiness wait; the
   hard cases are #21, on M3. The scheduled cleanup job
   (`.github/workflows/cleanup.yml`, 6 h default minimum age configurable
   by `TS_CLEANUP_MIN_AGE`, strict prefix, original tailnet protected
   explicitly by required ID/name) deletes leaked tailnets with the
   second all-scope OAuth client held only in `nightly`; age is not a
   lab-lifetime bound, since `up` can run indefinitely (0043). Structural
   tests run per PR; the `tailscale`-tagged integration tests skip without
   the test organization's credentials and run in #13's nightly/branch-run
   tier ([0046](decisions/0046-journey-suite-and-ci-triggers.md)). The
   full engine integration suite passed in branch-run 51834494559 and real
   cleanup deletion in cleanup run 51834479298 (2026-12-25), completing
   #110; manual `branch-run` runs still need the maintainer's approval.
5. **#2, release pipeline:** merged in #115 (GoReleaser snapshot and
   release build, release helper, install script, Homebrew formula,
   container image, keyless signatures/attestations and the verify job;
   [0045](decisions/0045-release-pipeline.md)); **#119** merged in #120
   points the scripts/verify job at `bulkhead-labs/homebrew-tap-tailsuite`
   and mints the tap token from the GitHub App ([0047](decisions/0047-github-app-tap-token.md)).
   The tap, public package (anonymous inspect verified), App install/key and
   `GHCR_TOKEN` (confirmed by the maintainer 2026-12-25), the branch
   `packages: write` refusal test and the agent's temporary tap write
   revocation (`push: false` confirmed) are in place; **v0.1.0** was released
   on 2026-12-26 and its release, verify and published jobs passed; the
   agent has no write on the GHCR package (maintainer confirmed 2026-12-27).
6. **#13**, the user-journey suite and CI triggers: merged in #117
   (2026-12-22, [0046](decisions/0046-journey-suite-and-ci-triggers.md)).
   The GoReleaser snapshot archive is verified (checksums, snapshot
   version, both embedded agents) and the headscale journey passes; the
   ready-PR `journey.yml` (integration, user journey, UI smoke) passed on
   #117, the snapshot `published` job in `release.yml` and the
   `tailscale.yml` nightly/`branch-run` jobs (sanitized fixture recording
   and `TestBareGrantsCompiledFilter`) are wired and lint in CI. The
   `branch-run` 51832008572 passed the Tailscale journey (7/7 implemented
   PASS; 5 pending SKIPPED), matched the committed sanitized fixture and
   passed `TestBareGrantsCompiledFilter` (#121, #122, #124 and #126
   closed). The full engine integration suite and real cleanup deletion
   passed on 2026-12-25 (#110 closed); the scheduled nightly runs on
   2026-12-26 and 2026-12-27 passed; the release
   `published` matrix passed on v0.1.0 (2026-12-26);
   import/deploy steps stay explicit unproven SKIPPED stubs tied to
   #36/#34, and the blast-radius diff is a required step since #140.
7. **#31**, the status page's DOMPurify bump to 3.4.17: done.

Issues say "Depends on #n" where an order matters.

## Open design questions

Each is a [`type:design` issue](https://github.com/bulkhead-labs/tailsuite/issues?q=is%3Aopen+label%3Atype%3Adesign),
on the milestone where it must be settled, or on none (shown as later) when
nothing before M7 depends on it. When one is settled, its answer becomes a
decision record, and the issue closes with a link to it.

## Not building

- **A policy linter or rule evaluator on its own.** Static views exist only
  to show something while the lab starts, and are labelled unverified.
- **Probing real devices.** The lab is the only place traffic is sent.
- **A hosted service, for now.** It would hold many tailnets' maps and
  credentials. A threat model comes first (#27).
- **Writes to a real tailnet outside `deploy`.**

## Next, after M7: open source

These stay open, and get issues as their milestone is planned:

- **A graph view** of the matrix; **explain a path** ("why can A reach
  B?", from Tailscale's `/acl/preview` and the probe evidence); **dead,
  shadowed and redundant rules**.
- **Agent-written tests** from plain English, reviewed before they're saved.
- **An MCP server**, with tools: `ingest`, `run_suite`, `explain_path`,
  `propose_change`, `write_tests`, `diff`.
- **Segments and templates**: work, home, prod, lab, compiled to tags and
  grants. Warn before suggesting tags for personal devices, because tags
  remove user identity and change key expiry and SSH.
- **A filter-conformance report**: where headscale and Tailscale compile
  the same policy differently, shown to users and reported upstream.
- **Engine migration**, proven equivalent in the lab first.
- **Config hygiene checks** through Tailsnitch, as a plugin.
- **GitLab CI.**
- **Other mesh VPNs**: NetBird, ZeroTier.

## Later

Deliberately after M7. Some may become a paid edition:

- **Learn mode**: propose the tightest policy that still carries real
  traffic, from Tailscale's network flow logs (needs the
  `logs:network:read` scope).
- **Drift detection**: the live tailnet vs the repo.
- **Hosted runs**, and more parallelism than 9 throwaway tailnets at once
  (10 per organization, the original included).
- **A fleet view inside a company**: client versions, routes, exit-node use
  and posture, aggregated locally.
- **Multi-tailnet views** for MSPs.
- **SOC 2 evidence exports.**
- **An in-UI chat** that proposes changes from intent; it never applies them.
- **A hosted mode**: a way of deploying the same binary, not a rewrite, and
  only after a threat model (#27).
