# tailsuite

**Prove what your tailnet allows.** tailsuite rebuilds your tailnet in a
local lab, on real Tailscale clients, sends real traffic between them, and
shows what can actually reach what. Then it helps you lock it down, proves
the lockdown works on every pull request, and deploys it through OpenTofu.

> **Status: early, and built in the open.**
> [v0.2.1](https://github.com/bulkhead-labs/tailsuite/releases/tag/v0.2.1) is released (2026-12-29).
> [What works today](#what-works-today) says what's in it, what's on `main`, and
> what isn't built yet. Follow along on the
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

tailsuite test --profile pr         # (in another terminal) real HTTP, TCP, UDP, pings and SSH logins today; allow and deny, both proven

tailsuite diff --base origin/main   # which paths to declared ports, and which SSH logins, your change opens or closes, proven on two labs

tailsuite export tofu [dest]        # write tofu/ from the declared model (the shipped module, tags and enabled routes)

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
  run before a lab starts, and tailsuite says how to write it. So does an `ssh`
  rule with a form in [0065's table of refusals](docs/decisions/0065-ssh-rules-change-only-logins.md#rules-that-refuse-the-run),
  such as `"action": "deny"`. Protocols other than TCP, UDP and pings have
  no probe yet, so a test over one is UNKNOWN.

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

## What works today

Each item says where it works: in a release, on `main` (built from source), or
not built yet. What isn't proven is said too.

- **The lab, the tests and the local UI.**
  In v0.1.0: `init`, `up`, `test` and `down`, on headscale, and on throwaway
  Tailscale tailnets (`--engine tailscale`, or a profile that names it) with a
  test organization's OAuth client in `TAILSCALE_OAUTH_CLIENT_ID/SECRET`.
  On real Tailscale, the checks only open the page: none starts a run from it.

- **Export to OpenTofu.**
  In v0.1.0: `export tofu`. On headscale and on real Tailscale, a lab made from the
  exported files gives the same results as the project's own. Applying them to a
  tailnet that's in use isn't proven.
  On `main`, it also writes the routes that are turned on
  ([0066](docs/decisions/0066-tofus-list-says-which-routes-are-on.md)). With any
  route in `tofu/`, the OAuth client that applies it needs the `devices:routes`
  scope too. No run has turned a route on in a real tailnet yet.

- **UDP and pings.**
  In v0.2.1: `test` sends them ([0049](docs/decisions/0049-udp-and-icmp-probes.md)).
  On real Tailscale, only the engine's own tests have sent them so far, not
  `tailsuite test`.

- **Every pair of devices.**
  In v0.2.1: `test` checks each pair on every declared port
  ([0048](docs/decisions/0048-matrix-run.md)). On real Tailscale it has run only
  over TCP, on the two templates' devices.

- **The headline.**
  In v0.2.1: `test` starts with how many of those paths are open
  ([0050](docs/decisions/0050-the-headline.md)). On real Tailscale, only the two
  templates' headlines are checked, and they have no UDP paths.
  On `main`, a line of its own counts the SSH logins, apart from the paths, when there
  are any to try.

- **The matrix on the page.**
  In v0.2.1: a table, with each cell's evidence and rules
  ([0054](docs/decisions/0054-the-matrix-on-the-page.md)). The browser tests use
  made-up results. The record has one look at it with a headscale lab, and none
  with real Tailscale.

- **Baseline checks.**
  In v0.2.1: `test` checks admin ports, wildcard sources and Funnel on its own
  ([0053](docs/decisions/0053-the-baseline-pack.md)). On real Tailscale
  they're checked only on the two templates, as in the
  [nightly of 2026-12-29](https://github.com/bulkhead-labs/tailsuite/actions/runs/52526699626).
  A policy that allows Funnel, and a rule for UDP, have been tried only on
  headscale.

- **Ports and protocols.**
  In v0.2.1: every form Tailscale documents, proven on headscale and on real
  Tailscale with TCP, UDP and pings
  ([0055](docs/decisions/0055-port-and-protocol-forms.md)). No traffic is sent over
  any other protocol, so a test over one is UNKNOWN.

- **Names in rules.**
  In v0.2.1: read from a closed list, and REFUSED when they can't be told
  ([0056](docs/decisions/0056-names-in-rules.md)). The refusals ran in a headscale
  lab. For Tailscale, only unit tests cover them, with no tailnet.

- **The diff.**
  In v0.2.1: `diff` says which declared paths a change opens or closes
  ([0051](docs/decisions/0051-the-diff.md)). On real Tailscale it has compared
  one change so far, over TCP.
  On `main`, it also says which SSH logins a change opens or closes, and which lose or
  gain a check, apart from the paths.

- **The `wide-open` template.**
  In v0.2.1: `init --template wide-open`.

- **A template with SSH, an office network and an exit node.**
  Not built yet ([#175](https://github.com/bulkhead-labs/tailsuite/issues/175), [M3](https://github.com/bulkhead-labs/tailsuite/milestone/3)).

- **The GitHub Action.**
  In v0.2.1: a workflow file to copy, which puts the tests and the diff on each
  pull request's job page ([0052](docs/decisions/0052-the-github-action.md)). The
  released file has run on GitHub on
  [one synthetic pull request](https://github.com/bulkhead-labs/tailsuite/pull/203),
  and named the path it opens. It hasn't been run from a fork yet
  ([#184](https://github.com/bulkhead-labs/tailsuite/issues/184)).

- **`autogroup:member` and `autogroup:self`.**
  On `main`, on headscale: grants, ACLs and `ssh` rules that use them are proven with
  real traffic and real logins. A person reaches their own devices and not another's,
  and a tagged device is nobody's
  ([0072](docs/decisions/0072-members-and-their-own-devices.md)).
  With the `ssh` rule that Tailscale gives a new tailnet, it's proven that a login to
  one's own device is asked for a check, and that nobody gets in to somebody else's.
  Still REFUSED: an `ssh` rule into `autogroup:member`, and both autogroups on the
  Tailscale engine, whose throwaway tailnets have no human users. A source of
  `autogroup:self` that isn't a user, a group, a role or `autogroup:member` refuses the
  whole run: Tailscale's docs allow no other. An ACL may also have `*` there, which its API
  saves. An autogroup in a place where headscale takes none, such as `autogroup:self` as a
  source, refuses the run too.

- **SSH logins.**
  On `main`, on both engines: `ssh: true` on a device in `lab.yaml` gives it Tailscale's
  own SSH server, and `test` logs in to it. A login is let in, refused by the network
  rules or refused by the `ssh` rules, and the result says which
  ([0067](docs/decisions/0067-ssh-logins.md)). On headscale it can also be asked for a
  check, which `expect: check` tests. Nobody signs in again in the lab, so that shows that
  the server asks, and not what comes after
  ([0075](docs/decisions/0075-ssh-checks.md)). The policy's `sshTests` run the same
  way. When nobody may reach a server at all, that it was running is only its own
  Tailscale client's word.
  A run that isn't narrowed to some tests also tries every login: from each device to
  every other one with `ssh: true`, as `root`, as an ordinary account, and as
  each account that a rule or a test names. It lists which got in, which were asked for a
  check, which were refused and where, and which it couldn't prove. They're tried last,
  and never change the exit code
  ([0074](docs/decisions/0074-every-ssh-login.md)). The page shows none of their
  results yet, only the warnings about their accounts
  ([#174](https://github.com/bulkhead-labs/tailsuite/issues/174)).
  `diff` tries every login on both versions, as the same accounts, and says which now
  get in, which no longer do, and which lose or gain a check. One that either lab couldn't prove is never counted
  as unchanged. That has run on headscale only.
  Still REFUSED: a login that a rule the lab can't show could be about, such as one with
  a `localpart:` login, or on the Tailscale engine one with a check
  ([which logins](docs/decisions/0067-ssh-logins.md#which-logins-are-refused)).
  On real Tailscale, only the engine's own tests have tried logins so far, not
  `tailsuite test`
  ([2026-12-31](docs/decisions/0067-ssh-logins.md#on-real-tailscale)).
  An `ssh` rule that doesn't refuse the run changes no other result
  ([0065](docs/decisions/0065-ssh-rules-change-only-logins.md)).

- **Subnet routers.**
  On `main`, on headscale: `lab.yaml` describes the network behind one, with its real
  IPv4 range and the machines on it, and `test` proves which devices reach a machine
  there and which don't
  ([0069](docs/decisions/0069-what-proves-a-path-behind-a-router.md)). A route that
  `tofu/` doesn't turn on is never read as a deny. A mistyped route approver in the
  policy is a warning, on both engines. So is a route that an approver may turn on in
  production and `tofu/` doesn't list.
  The lab's devices accept routes. A real Linux device does only after
  `tailscale set --accept-routes`.
  Docker has to be able to make `macvlan` networks. Docker Desktop and rootless Docker
  weren't tried ([#244](https://github.com/bulkhead-labs/tailsuite/issues/244)), and
  Podman can't hold such a network. Without it the run stops and says so. One lab at a
  time can have a range, and your computer may be on that network itself.
  Still REFUSED: every such path on the Tailscale engine
  ([#234](https://github.com/bulkhead-labs/tailsuite/issues/234)), IPv6 routes, and a
  machine that two devices route to. The matrix, the baseline checks and the diff don't
  cover these machines yet
  ([#173](https://github.com/bulkhead-labs/tailsuite/issues/173)).

- **Exit nodes.**
  Not built yet ([#172](https://github.com/bulkhead-labs/tailsuite/issues/172), [M3](https://github.com/bulkhead-labs/tailsuite/milestone/3)).

- **The filter comparison.**
  Not built yet ([#176](https://github.com/bulkhead-labs/tailsuite/issues/176), [M3](https://github.com/bulkhead-labs/tailsuite/milestone/3)).
  It's for finding where headscale and Tailscale read the same policy
  differently.

- **Import a tailnet.**
  Not built yet ([M5](https://github.com/bulkhead-labs/tailsuite/milestone/5)).

- **Deploy.**
  Not built yet ([M6](https://github.com/bulkhead-labs/tailsuite/milestone/6)).

## Install

Release `v0.2.1` (2026-12-29) ships linux and darwin
amd64/arm64 binaries, an install script, a Homebrew formula and a
multi-arch container image. The release artifacts are signed keyless with
cosign and pinned to the release workflow's exact identity; the formula is
pushed to the tap. Nothing here looks up "latest".

Don't use v0.2.0 (2026-12-29): it has no files, and an immutable release can't
be given any.

- **Homebrew:**
  `brew install bulkhead-labs/tap-tailsuite/tailsuite` (the formula installs the
  archive; it does not verify cosign by itself).
- **Install script:** download `install.sh` from the
  [release page](https://github.com/bulkhead-labs/tailsuite/releases/tag/v0.2.1)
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

Each release from v0.2.1 on comes with `tailsuite-pr.yml`, a workflow file.
Download it from the
[release page](https://github.com/bulkhead-labs/tailsuite/releases/tag/v0.2.1),
copy it into `.github/workflows/`, and set `project` to the folder with
`policy.hujson` and `lab.yaml`. Then each pull request gets a job page with your
tests' results, the headline, tailsuite's own checks of admin ports, wildcard
sources and Funnel, and the paths the change opens or closes. On `main`, not in
v0.2.1, the page also has the SSH logins that it opens or closes. It needs
`contents: read` and no secrets, and the lab runs on headscale. It's made to
work on pull requests from forks too, but **it hasn't been run from a fork
yet**, and GitHub can hold a new contributor's run until a maintainer approves
it.

- **A failed test fails the job.** If the comparison couldn't run, the job fails
  too.
- **A path or a login that opens doesn't fail the job**, unless a test of yours says it
  shouldn't. One of tailsuite's own checks can fail it for a path, when the default
  profile in `lab.yaml` says `findings: fail`. Without that line, nothing those checks
  find fails the job. None of them looks at SSH logins
  ([#146](https://github.com/bulkhead-labs/tailsuite/issues/146)).
- **The comparison covers only the devices in `lab.yaml` and their ports**: those
  under `listen:`, over TCP and UDP, and on `main` also port 22 of a device with
  `ssh: true`. It doesn't say who can ping what, or who reaches a machine behind a
  subnet router. In v0.2.1 it doesn't say who may log in over SSH. On `main` it does,
  for the devices with `ssh: true`, as `root`, as an ordinary account and as the
  accounts that the policy or your tests name.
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
  with Docker. CI runs the same tests in six jobs
  ([0064](docs/decisions/0064-integration-tests-in-six-jobs.md)). To run one
  job's part: `nix develop .#ci --command bash scripts/integration.sh runner-1`.
  The parts are in [the script](scripts/integration.sh).
- **User journey (headscale, no credentials):**
  `nix develop .#default --command sh scripts/journey.sh` builds and
  verifies the GoReleaser snapshot archive, then uses the extracted binary as
  a user would. The steps are `RequiredSteps` in
  [`internal/journey/journey.go`](internal/journey/journey.go). Its
  `PendingSteps`, import and deploy among them, report `SKIPPED` and "not
  proven" until their issues land.
- **GitHub Action (headscale, no credentials):**
  `nix develop .#default --command sh scripts/journey.sh --action` runs the
  Action's own steps on synthetic pull requests, with the snapshot binary in
  place of the release it would install.
- **Real Tailscale (nightly / branch-run):**
  [`tailscale.yml`](.github/workflows/tailscale.yml) names the checks and their
  commands: the user journey, which also records the API fixture
  (`scripts/journey.sh --engine tailscale --record-fixtures`), and tests of the
  engine. They need the test organization's
  `TAILSCALE_OAUTH_CLIENT_ID/SECRET`. On a branch they run in `branch-run`, with
  [an approval](docs/process.md#approving-a-branch-run) each run, which adds the
  full `tailscale`-tagged engine suite (`go test -count=1 -tags tailscale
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
