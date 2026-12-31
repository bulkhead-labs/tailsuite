# 0046: The user-journey suite, its CI triggers, and the compiled-filter check

Status: **accepted** (2026-12-22). Implements #13. Builds on
[0001](0001-truth-over-mocks.md), [0008](0008-tests-and-pr-flow.md),
[0013](0013-ci-trust-model.md), [0018](0018-go-toolchain-flake-ci.md),
[0021](0021-empty-grants-and-the-marker-on-tailscale.md),
[0043](0043-tailscale-engine-and-cleanup.md),
[0044](0044-tofu-export-and-roundtrip.md) and
[0045](0045-release-pipeline.md). Amends 0044's journey note and wires
0043's nightly compiled-filter check. Updated 2026-12-27 (#139): the
journey also runs the `wide-open` template. Updated 2026-12-27 (#140): the
blast-radius diff is a required step, so 9 are implemented and 4 pending.
Amended by [0052](0052-the-github-action.md): a fourth job, and
`scripts/journey.sh --action`. Amended by
[0055](0055-port-and-protocol-forms.md): the port and protocol forms check, and
checks that run even if the one before them failed.

## Context

- The plan promised a user-journey suite that installs the binary from the
  **built artifacts**, walks init → up → test → export/round trip → a
  scripted change → teardown, and runs on ready PRs, on demand, nightly on
  real Tailscale, and on published release channels.
- M5 import (#36) and M6 deploy (#34) are not built yet; their steps must
  be visibly unproven, never faked PASS (decision 0001).
- Real Tailscale has a nightly bare-grants compiled-filter check from
  research 0006 run 5 and decision 0021, and needs a sanitized API fixture
  that the per-PR import step can use once #36 lands.
- The repo is public: fixtures, artifacts and logs must contain no raw API
  responses, real tailnet data, tokens, auth keys or secrets.

## Decision

### Built artifact and harness

- **Pre-release "built artifact" is the GoReleaser snapshot archive**
  (`dist/tailsuite_<version>_linux_amd64.tar.gz` + `checksums.txt`),
  built in the job with the `release` tooling. `scripts/journey.sh`
  verifies `sha256sum -c checksums.txt`, unpacks the archive into
  `mktemp -d "${RUNNER_TEMP:-/var/tmp}/tailsuite-journey.XXXXXX"` (never
  `/tmp`), asserts `tailsuite version` reports
  `v0.0.0-snapshot-<sha>` and `node agent: linux/amd64, linux/arm64`,
  sets `TAILSUITE_BIN`, runs `go test -count=1 -tags journey
  ./internal/journey/`, and traps cleanup. The release tier uses
  `--installed-bin` to run the same harness from the installed release.
- **`internal/journey`** holds the framework, pending registry, report/JUnit
  writers and quarantine parser as ordinary unit-tested code; the real
  harness is `harness_test.go` behind the `journey` build tag. It drives
  only the external binary (`TAILSUITE_BIN`, never `go run` or a checkout
  build) and uses real Docker/headscale, `runner.Compare` on `--json`
  results, bounded waits, unique run IDs and teardown in `t.Cleanup` plus a
  signal handler.
- **Required implemented steps today**, asserted in order:
  1. `init --template startup <dir>` writes `policy.hujson`, `lab.yaml`,
     `tests/startup.yaml` and `tofu/`;
  2. `up --detach --no-browser --no-redirect-file` exits 0,
     `.tailsuite/lab.json` has an 8-hex run ID and a local UI link is
     printed; cleanup registers `down` for every created project and a
     `down --all` fallback if any of this journey's run labels remain;
  3. `test --json` on the up lab exits 0 with `Fail == 0`, `Pass > 0` and
     records the template's expected UNKNOWN/REFUSED (no `--strict`);
  4. the link's page answers 200 and trades its one-time link;
  5. `export tofu --dir <project> <fresh>` into a folder holding only
     `policy.hujson`, `lab.yaml` and `tests/`: both tofu files exist, no
     `.tailsuite/` exists before the fresh test, `test --json` runs a
     non-empty suite, and `runner.Compare(baseline, fresh)` is nil;
  6. a deterministic scripted change in `tests/journey/scripted-change.json`
     (add a grant opening laptop→db TCP 5432) makes `test --json` exit 1
     and the deny test `laptops can't reach the database` report FAIL;
  7. `diff --base HEAD --json` on that change, made but not committed in a
     git repository of its own, exits 0 and reports laptop→db TCP 5432 as
     the one path that opens, six unchanged, and the two REFUSED paths
     apart; `git status` is the same after, and neither lab is left on
     Docker (added 2026-12-27, #140,
     [0051](0051-the-diff.md));
  8. `init --template wide-open` and `test --json --strict` on a lab of its
     own exit 0, with both tests passed and all nine declared paths open
     (added 2026-12-27, #139);
  9. `down` exits 0, `.tailsuite/lab.json` is gone, and no containers or
     networks carry the run's Docker label.

  **Amended by [0057](0057-docs-two-prs-can-change.md):** this list is as of
  2026-12-29. `RequiredSteps` in `internal/journey/journey.go` is the current
  one, and no document copies it. Steps 3 and 8 also check each template's
  headline (0050) and baseline checks (0053).

- **Pending steps are explicit stubs**, never PASS: `import` (#36, M5),
  `tofu_plan_zero_changes` (#36/#20, M5),
  `deploy_second_headscale` (#34, M6), and `reimport` (#36/#34, M5). Each
  reports `SKIPPED`, its issue URL/number, milestone and "unproven". The
  harness probes each pending command (`tailsuite <command> --help`): the
  current CLI answers unknown command with exit 3; if a pending command
  starts existing, the journey fails until the step is promoted to
  required. Report JSON, JUnit and `summary.txt` say
  `implemented N/N PASS; pending M SKIPPED (not proven)`.
- **Fixtures:** `tests/journey/fixtures/prod/fixture.json` holds the first
  sanitized recording (`recorded: true`, `tailscale-throwaway-api`); it
  began as a synthetic seed marked `recorded: false`, which was never
  used to claim real proof. `internal/journey` has the sanitizer
  and recorder: deterministic synthetic IDs, names, domains, IPs, tags,
  groups and users; every email found anywhere (policy, settings, users,
  devices, metadata, extra values) is mapped to `userNN@example.com`, and
  the output is rejected if any email is not synthetic or any
  secret/credential pattern, sensitive key or real-org value survives;
  autogroup tokens are preserved, documented user roles are copied
  verbatim and unknown user roles are refused. Arbitrary settings strings
  are replaced with deterministic synthetic placeholders because the
  tailnet create response carries `orgId` but not the organization display
  name, so settings/org fields fail closed. Settings-value placeholders
  apply only to settings values and non-schema settings keys; policy,
  devices and user fields use identity replacements only and fail closed
  if any raw settings string of length >= 4 survives there, except the
  documented enum values `none`, `admin`, `member` and the four
  `routeSelection` values. Documented top-level Tailscale settings schema keys
  are exempt from the settings-value substring check; every other settings
  key (at any depth) is refused when it contains a settings value, and any
  key containing a real identity is refused. The recorder passes the real
  `orgId` and throwaway tailnet display name from the API, uses the
  engine's API client (`GetPolicy`, `ListDevices`, `ListUsers`,
  `GetSettings`) against its own `tailsuite-<runID>` tailnet, always
  deletes it, writes only the sanitized candidate and normalized diff to
  the report artifact, and never auto-commits or writes raw API responses.
  Comparing with an unrecorded seed fixture fails with "first recording
  needed — commit fixture-candidate.json in a PR", and otherwise fails
  naming the diff so the sanitized candidate can be opened as a PR.
- **Quarantine:** `tests/quarantine.yaml` holds `{test, issue, added}`.
  The journey and the lint-tier unit test parse it with known required
  step names and issue URLs (not PR or foreign URLs). A quarantined step
  reports `SKIPPED` with the issue and never runs or retries silently.
  Issue openness is a manual check; the offline parser validates only the
  URL shape and does not call GitHub.

### PR tiers: `.github/workflows/journey.yml`

- **Triggers:** `pull_request` types `[opened, synchronize, reopened,
  ready_for_review]` and input-free `workflow_dispatch`. Jobs run only
  when `event_name == 'workflow_dispatch' || pull_request.draft == false`;
  marking ready starts them, pushes to a ready PR rerun them, draft pushes
  skip them, and dispatch selects any branch's code with no inputs.
- **Jobs** (`ubuntu-24.04`, timeouts, `-count=1`, no retries, no
  environment, no secrets, `permissions: contents: read`, pinned
  `actions/checkout`, `cachix/install-nix-action` and
  `actions/upload-artifact` v7.0.2 by commit SHA, no caches):
  - Integration (25 min): `nix develop .#ci`; `go generate
    ./internal/agentbin && go test -count=1 -p 1 -tags integration ./...` on
    headscale/Docker/OpenTofu, including 0021's headscale bare-grants test.
    `-p 1` serializes packages because several integration tests list
    every tailsuite Docker run on the shared engine; running packages in
    parallel made the page-run assertion in `cmd/tailsuite` see another
    package's lab appear and disappear;

    **Amended by [0064](0064-integration-tests-in-six-jobs.md):** six jobs of
    15 minutes (seven since 2026-12-31), each on its own runner, run these tests
    between them. Each still has `-p 1`.

  - User journey (35 min): `nix develop .#default --command sh
    scripts/journey.sh`, uploading only `.tmp/journey` structured results
    and summary (no Docker logs) for 7 days;
  - UI smoke (15 min): `go test -count=1 -tags ui ./internal/ui/`
    (Playwright image pinned by digest).
- **Concurrency** `journey-${{ github.ref }}` cancels stale runs only for
  `pull_request`. **Skipped-check caveat:** a job skipped by `if:` reports
  success (0018); these checks are not ruleset-required until the
  maintainer resolves check spoofing, and the reviewer/pr-ready checklist
  treats a skipped twin as not run.

### Real Tailscale: `.github/workflows/tailscale.yml`

- **Triggers:** `schedule` at `47 4 * * *` (after `cleanup.yml`) and
  input-free `workflow_dispatch`; `permissions: contents: read`;
  concurrency `tailscale` non-cancelling. No `workflow_run` or
  `pull_request_target`.
- **Credential guard (2026-12-25, #126):** every job starts with a
  "Require Tailscale OAuth credentials" step that maps
  `TAILSCALE_OAUTH_CLIENT_ID/SECRET` from its environment and exits
  non-zero, naming only the missing variables (never values), when either
  is empty. It runs before checkout, the journey, the bare-grants check
  and the engine integration suite, so missing credentials fail the job
  instead of letting a test skip and report a green job (0001). A unit
  test (`TestTailscaleWorkflowRequiresCredentials`) checks the guard is on
  all three jobs ahead of their journey/test steps and runs it with
  missing, empty and synthetic credentials.
- **Nightly jobs** (`environment: nightly`, only when
  `event_name == 'schedule' && ref == 'refs/heads/main'`):
  1. **Tailscale journey + fixture recording** (60 min):
     `scripts/journey.sh --engine tailscale --record-fixtures` with only
     `TAILSCALE_OAUTH_CLIENT_ID/SECRET` from `nightly` in the step env
     (never cleanup secrets, never `vars`). It runs the same required
     steps on throwaway tailnets (engine creates/deletes
     `tailsuite-<runID>`; `tailsuite-cleanup` is the backstop); the
     sanitized candidate/diff and report upload for 7 days.
  2. **Bare-grants compiled-filter check, and port and protocol forms**
     (30 min). First the bare-grants check:
     `go test -count=1 -tags tailscale ./internal/engine/tailscale -run
     TestBareGrantsCompiledFilter -v` with the same two credentials.
     The test creates one throwaway tailnet, two pinned-image nodes with
     tagged auth keys on stdin and `--no-logs-no-support`, sets synthetic
     positive-control policy (`tag:spike-a` → `tag:spike-b` TCP 8080
     allowed, 8081 denied), asserts 8080 succeeds, 8081 is blocked and
     the netmap filter is non-empty with 8080 allowed; then sets bare
     `{"grants": []}` with no `acls` directly through the API (no
     marker), polls bounded ≤30 s until the compiled filter is empty, and
     asserts 8080 is closed. The tailnet and containers are always torn
     down; logs never print credentials or auth keys. Then, even if that
     failed, every port and protocol form with real traffic, and what
     Tailscale answers to the rules tailsuite refuses (0055):
     `go test -count=1 -tags tailscale ./internal/engine/tailscale -run
     TestPortForms -v -timeout 20m`, with the same two credentials.
- **Branch/manual job** (`environment: branch-run`, only for
  `workflow_dispatch`, no inputs, no event text in `run:`): runs the same
  journey/recorder and bare-grants check, then the full `tailscale`-tagged
  engine integration suite (`go test -count=1 -tags tailscale
  ./internal/engine/tailscale -v -timeout 20m`, #110), which includes the port
  and protocol forms (0055), with only the test organization's OAuth client.
  Each check runs even if the one before it failed, and the journey step has
  35 of the job's 75 minutes. The cleanup test in that suite skips without the
  cleanup secrets, which stay in `nightly`. The maintainer approves every run
  after reading the run's `headSha` diff against `main` (0013).

**Amended by [0058](0058-check-a-branch-run-first.md):** a branch run is asked
for with `cmd/tailsuite-branch-run`, which refuses one that isn't worth an
approval. What the bare-grants check waits for is tested on every pull request.

**Amended by [0073](0073-agents-approve-branch-runs.md):** an agent may
approve a branch run too, on that record's terms.

### Release tier: `.github/workflows/release.yml` `published` job

- A secret-free job with `needs: release`, no environment,
  `permissions: contents: read`, matrix `ubuntu-24.04`/`macos-15`,
  pinned checkout and Nix actions, no caches. `release.yml` keeps no
  `workflow_call`/`workflow_dispatch`; the `release` job is unchanged and
  remains the only publisher.
- It downloads the published `install.sh`, runs it with
  `TAILSUITE_INSTALL_DIR`, asserts `version` (tag and both Linux node
  agents), `init --template startup` and `export tofu`; on Linux it runs
  `scripts/journey.sh --installed-bin "$work/bin/tailsuite"` (headscale
  journey from the installed binary, with the script's own temp/cleanup)
  and pulls/runs the published container digest from `digests.txt`; on
  macOS, where Homebrew is present, it installs and checks
  `bulkhead-labs/tap-tailsuite/tailsuite`.
- **Exercised on v0.1.0 (2026-12-26):** the release `published` job ran
  on Linux and macOS: install from `install.sh`, headscale journey from the
  installed binary, container digest/version and the Homebrew install all
  passed.

## Why

- **Build the artifact users get, not a checkout:** the snapshot archive
  carries the embedded UI, templates, shipped tofu and both node agents,
  so the journey catches packaging/embedding mistakes the unit tests can't.
- **Late steps stay visibly unproven:** stubs name their issues and fail
  if their command appears, so nobody mistakes a green journey for import
  or deploy proof.
- **Fixtures are compared, not committed by CI:** nightly re-records from a
  real throwaway tailnet, sanitizes, and fails for a maintainer's PR; the
  repo never auto-commits or stores raw responses.
- **The compiled-filter check catches a compiler-only change** within a
  day, beside the per-run `/acl/validate` check (0021); the headscale
  twin runs on every ready PR so a pin bump is caught immediately.
- **No retries, explicit quarantine:** a flake gets an issue and a visible
  SKIPPED, never a hidden retry.

## Evidence (checked 2026-12-22)

- Full integration on headscale (`go test -count=1 -p 1 -tags
  integration ./...`, under the shared lock): all packages passed after
  serializing packages (`cmd/tailsuite` saw another package's lab when
  `-p 2` ran two integration packages at once).
- Local unit tests (no Docker or credentials):
  `go test ./...` passed, including `internal/journey` framework/stub,
  quarantine parser, fixture sanitizer/recorder (including settings-only
  emails and org names not in users/devices/policy, with only synthetic
  `@example.com` emails in output) and `internal/engine/tailscale` API
  structural tests; `golangci-lint` 2.15.0 reports 0 issues.
- Local headscale journey (no credentials): built the binary with both
  embedded node agents and ran `TestUserJourney` against it: all 7
  required steps passed (35.8 s), the template recorded 3 PASS, 2
  UNKNOWN, 2 REFUSED, the fresh export round trip matched with
  `runner.Compare`, the scripted change produced exit 1 with the deny test
  FAIL, teardown left no labelled Docker resources, and the report said
  `implemented 7/7 PASS; pending 5 SKIPPED (not proven)`.
- Tagged compile/skip: `go test -tags tailscale ./internal/engine/tailscale/`
  passes and `TestBareGrantsCompiledFilter` skips locally without
  `TAILSCALE_OAUTH_CLIENT_ID/SECRET`; the `tailscale.yml` credential guard
  fails the job before the test runs when either variable is missing (#126).
- **What was not proven at the time of this record (2026-12-22):** this
  development VM had no Tailscale test organization credentials, no
  GoReleaser/Nix tooling and no release tag; the 2026-12-25/26 updates
  below supersede the credential and release items.
  The snapshot build (GoReleaser) and actionlint/zizmor/shellcheck/nixfmt/
  lychee run in CI where the tools are installed; the real Tailscale
  journey, fixture recording, bare-grants compiled-filter check and the
  release `published` matrix awaited the maintainer's `branch-run`/nightly
  credentials, the tap/package/`release` secrets and the first tag
  (#110, #2).

**Update 2026-12-25:** the maintainer set up the tap, public package,
GitHub App and `release` credentials, and the Tailscale and cleanup
secrets. The first real `branch-run` (run 51804915565) failed on #121
(sanitizer; fix merged in #123) and #122 (the journey's readiness timeout
on a GitHub runner). A second `branch-run` (run 51814853151) wrote the
sanitized candidate fixture (committed to `tests/journey/fixtures/prod`;
#121) but the journey still hit #122 and the bare-grants step stayed
skipped. A third `branch-run` (run 51832008572) passed the journey 7/7,
matched the committed fixture and passed `TestBareGrantsCompiledFilter`;
#122 was fixed in #130. The scheduled nightly Tailscale workflow passed on
2026-12-26 and 2026-12-27 (runs 51939874627, 52101504914); the full engine
integration suite passed in
branch-run 51834494559 (`TestTailscaleEngineEndToEnd`,
`TestCreateTailnetNameCollision500`, `TestEmptyGrantsValidateRealAnswers`,
`TestBareGrantsCompiledFilter`) and real cleanup deletion in cleanup run
51834479298 (`TestCleanupDeletesCreatedTailnet` PASS, 5.52 s), completing
#110; the release `published` matrix passed on v0.1.0 (2026-12-26).

## Alternatives

- **Run the journey from `go run` or a checkout build.** Faster, but it
  would not prove the release archive embeds the UI, templates, tofu and
  agents.
- **Fake PASS for import/deploy until M5/M6.** Violates 0001; the explicit
  SKIPPED stubs and command-presence failure keep the gap visible.
- **Commit sanitized fixtures automatically.** A branch workflow can't
  push protected main and auto-commits would hide a real change; the
  candidate goes to an artifact for a reviewed PR instead.
- **Retry a flaky step.** Hides flakes and contradicts the stability
  rules; quarantine with an issue keeps it visible.
- **Skip the release-tier job and rely on `verify`.** `verify` checks the
  published assets and install script, but not the user flow from the
  installed channels on Linux and macOS; the job is secret-free and
  doesn't weaken the release rules, so it is included (exercised on
  v0.1.0, 2026-12-26).
- **Make these checks ruleset-required now.** Can't until the skipped-check
  spoofing question in 0013/0018 is settled.

## Given up

- **A snapshot build per journey run** (minutes of GoReleaser work on
  each ready PR, cached only by the runner's own Nix cache).
- **A green journey with late steps explicitly unproven** until #36/#34
  land; the summary always names pending count as not proven.
- **Nightly and nightly-like runs can leak a tailnet until cleanup** (6 h
  default minimum age), since credentials never touch disk (0043).
- **Real Tailscale on a branch needs the maintainer's click** each run
  (`branch-run`); a recording diff needs its sanitized candidate committed
  in a PR before nightly goes green.

  **Amended by [0073](0073-agents-approve-branch-runs.md):** it still needs
  an approval each run, which may be an agent's.
- **No ruleset-required checks yet**; skipped jobs report success.
- **Release tier passed on v0.1.0 (2026-12-26)**; the real import/deploy
  proof waits #36/#34; #110's engine and cleanup proofs passed on
  2026-12-25.
- **Quarantine issue openness is a manual check**, not an offline HTTP
  check.

## Amends

- **[0044](0044-tofu-export-and-roundtrip.md):** the user-journey export
  round-trip step is wired by this record; its checkbox can be ticked when
  #13 merges.
- **[0043](0043-tailscale-engine-and-cleanup.md):** adds the nightly
  compiled-filter check and fixture recorder using the throwaway tailnet
  API client; cleanup remains the leak backstop.
- **[0013](0013-ci-trust-model.md):** adds the PR `journey` workflow and
  the nightly/`branch-run` `tailscale` workflow, and the secret-free
  `published` job in `release.yml`; the release job and environment rules
  are unchanged.
- **[0018](0018-go-toolchain-flake-ci.md):** `.#default` also has syft
  and cosign so `scripts/journey.sh` can build and check the snapshot
  inside the shell the workflow names.
