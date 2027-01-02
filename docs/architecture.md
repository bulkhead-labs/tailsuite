# Architecture

**Status: M1 and M2 are built, and M3 is being built.** Built so far:

- the Go module and its CI ([0018](decisions/0018-go-toolchain-flake-ci.md));

- the Docker sandbox, `internal/sandbox`
  ([0019](decisions/0019-docker-sandbox.md));

- the node agent, `cmd/tailsuite-agent` and `internal/agent`
  ([0020](decisions/0020-node-agent.md)), which the tailsuite binary
  carries for linux/amd64 and linux/arm64, `internal/agentbin`
  ([0027](decisions/0027-embedded-agent.md));

- the tailnet model and loading a project, `internal/model` and
  `internal/project` ([0022](decisions/0022-reading-a-project.md));

- the engine interface and the headscale engine, `internal/engine` and
  `internal/engine/headscale` ([0025](decisions/0025-headscale-engine.md));

- the Tailscale throwaway-tailnet engine, `internal/engine/tailscale`, and
  its scheduled cleanup, `internal/cleanup` and `cmd/tailsuite-cleanup`
  ([0043](decisions/0043-tailscale-engine-and-cleanup.md));

- the test suite and the runner, `internal/suite` and `internal/runner`
  ([0026](decisions/0026-test-runner.md));

- the CLI, `cmd/tailsuite`: `init`, `up`, `test`, `down` and
  `capabilities` ([0030](decisions/0030-the-cli.md),
  [0033](decisions/0033-up-start-and-stop-options.md));

- the local UI, `internal/ui`
  ([0031](decisions/0031-the-local-ui-built.md),
  [0036](decisions/0036-intents-first-verdict-and-map.md),
  [0038](decisions/0038-page-runs.md),
  [0039](decisions/0039-view-refresh-on-results.md)), which `tailsuite up` serves
  while it holds the lab, and which can start and stop runs of the
  project's own suite on that lab;

- tailsuite's OpenTofu module, the allow-list over `tofu/`, the
  Tailscale engine's run directory, editing the values, and exporting
  `tofu/`, `internal/tofu` and `internal/project`
  ([0032](decisions/0032-the-opentofu-module.md),
  [0044](decisions/0044-tofu-export-and-roundtrip.md)). `init` writes the
  module, `upgrade tofu` replaces it, `export tofu` writes the shipped
  module and `tailnet.auto.tfvars` from the declared model into a fresh or
  existing project after validating them in a temp directory, and a lab
  whose `tofu/` applies anything else is refused. The Tailscale engine
  applies the run directory, with `lab.tf` importing
  `tailscale_acl.policy` over its bootstrap policy (0043).

- the round-trip check: `tailsuite export tofu`, structural read-back,
  the headscale round-trip test, the user journey's round-trip step (the
  nightly proof on real Tailscale), and `runner.Compare`
  ([0044](decisions/0044-tofu-export-and-roundtrip.md)). Export writes
  only `tofu/`; a fresh project copies `policy.hujson`, `lab.yaml` and
  `tests/` unchanged. Both engines read the export back through their
  existing paths, and `Compare` compares structured results while ignoring
  prose and probe detail.

- the release pipeline (#2, [0045](decisions/0045-release-pipeline.md)):
  `.goreleaser.yml`, `cmd/tailsuite-release` and `internal/release`,
  `scripts/install.sh.in` and the release scripts, `Dockerfile`, the
  `snapshot` job in `ci.yml`, and the tag-only `release.yml` with its
  secret-free `verify` job and `published` matrix job (the latter passed
  on v0.1.0, 2026-12-26, and v0.2.1, 2026-12-29, [0046](decisions/0046-journey-suite-and-ci-triggers.md)).
  Snapshots build on every PR and main push; a maintainer's `v*` tag in
  the approved `release` environment builds, signs, publishes and
  verifies the release.

- the user-journey suite and its CI tiers (#13), `scripts/journey.sh`,
  `internal/journey` and `tests/journey/`: a user's whole path, on the binary
  from the GoReleaser snapshot archive. Its steps, in order, are
  `RequiredSteps` in
  [`internal/journey/journey.go`](../internal/journey/journey.go), and the ones
  that wait for a feature are `PendingSteps`: SKIPPED, unproven, never PASS.
  The workflows, the fixtures, the quarantine and what each run proved are in
  [0046](decisions/0046-journey-suite-and-ci-triggers.md).

Features built since have their own sections under [Results](#results).

The rest describes the intended design, and the open questions are linked
where they apply. Update it in the same pull request as any change to it.

## The picture

```
 sources                         the lab (Docker, local)                     outputs
 ───────                         ───────────────────────                     ───────
 policy file ──┐                ┌ engine: headscale container          ┐    headline + matrix
 Tailscale API ├─► tailnet ─► plan ┤      or a throwaway Tailscale tailnet  ├─► blast-radius diff
  (read-only)  │    model        │ one container per node class           │    JUnit, PR comment
 OpenTofu ─────┘                 │ real tailscaled, kernel TUN            │    policy file, checklist
  plan JSON                      │ node agent: listeners + probes         │    the local UI
                                 └ LANs behind routers, a fake internet   ┘
                 OpenTofu applies the tailnet config ──► the lab, and later production
```

**tailsuite owns the machines; OpenTofu owns the config**
([0004](decisions/0004-opentofu-owns-config.md)):

- **tailsuite** creates and tears down containers, networks, the control
  plane and the agents.
- **OpenTofu**, with the official Tailscale provider, applies the tailnet's
  configuration: the policy, device tags, routes, DNS and settings. It
  applies the same module to the lab and, at deploy time, to production.
  A lab never runs it in the user's `tofu/`, which holds production's
  credentials and state. On the Tailscale engine, tailsuite applies the
  module from its own run directory, with the engine's copy of the policy.
  On headscale, until #20, tailsuite reads the module's values and applies
  them itself ([0014](decisions/0014-tailnet-model-and-project-layout.md)).

## Layers

### Sources

`Source → TailnetModel`. The model is in
[0014](decisions/0014-tailnet-model-and-project-layout.md).

- The project's files; Tailscale API (read-only); OpenTofu plan JSON; later
  Pulumi and headscale.

- `tailsuite export tofu` turns the project's declared model back into
  `tofu/tailsuite.tf` and `tofu/tailnet.auto.tfvars` (tags and enabled routes)
  ([0044](decisions/0044-tofu-export-and-roundtrip.md), [0066](decisions/0066-tofus-list-says-which-routes-are-on.md)).

### Tailnet model

Plain data ([0014](decisions/0014-tailnet-model-and-project-layout.md),
[0022](decisions/0022-reading-a-project.md)).

- **Built** (`internal/model`, `internal/project`). Our own types, in
  Tailscale's terms, independent of the source.

- The policy is the user's file as read, plus a read-only typed copy that
  lists every key it doesn't understand.

- Devices are keyed by MagicDNS name, and users by login, with their roles;
  DNS and settings follow.

- A device has the routes it advertises and the ones that are enabled. A LAN has
  its range, its router, and its machines with their addresses ([0066](decisions/0066-tofus-list-says-which-routes-are-on.md)).
  Being an exit node is a fact of its own, and not a route ([0071](decisions/0071-exit-nodes-and-a-stand-in-internet.md)).

- Each record says whether it was observed, declared or inferred.

- Only inputs are stored; effective state is computed.

### Planner

`TailnetModel + LabConfig → LabPlan`
([0014](decisions/0014-tailnet-model-and-project-layout.md),
[0016](decisions/0016-engine-interface-capabilities.md),
[#22](https://github.com/bulkhead-labs/tailsuite/issues/22)).

- Pure and deterministic. It chooses one representative node per equivalence
  class, the networks and the listeners.

- It computes each test's needs, and calls the chosen engine's `Lower`, which
  returns a patch on the user's file that records every rewrite.

- Who a name in a rule or a test means is read in one place (`Resolver.names`
  in `internal/suite`), from a closed list of forms; a pair a name only may
  mean is REFUSED ([0056](decisions/0056-names-in-rules.md)).

### Engines

`Capabilities()`, `Lower(model)`, `Start(plan)`; the lab:
`CompiledFilter(node)`, `SSHServer(node)`, `Teardown()`. Both engines also have
`Attach`, which reopens a lab another process started; headscale's has `Apply`
and both have `StillHolds`, which checks no other process replaced the policy
since ([0030](decisions/0030-the-cli.md),
[0043](decisions/0043-tailscale-engine-and-cleanup.md)). The records are
[0002](decisions/0002-two-engines.md),
[0016](decisions/0016-engine-interface-capabilities.md),
[0021](decisions/0021-empty-grants-and-the-marker-on-tailscale.md),
[0025](decisions/0025-headscale-engine.md) and 0043.

- **Built:** headscale 0.29.6 (`internal/engine/headscale`): its own internal
  network, TLS from the run's own CA, its embedded DERP server, the policy set
  through its CLI with no restart. Its copy of the policy leaves out what
  headscale can't take, and records each change; role autogroups are lowered
  to lab.yaml's roles; pinned addresses aren't honoured there yet (#67).

- **Built:** the Tailscale throwaway-tailnet engine
  (`internal/engine/tailscale`, 0043): one API-only tailnet named
  `tailsuite-<runID>` per run, created and always deleted by the engine (leaks
  from a killed process are cleaned up by the nightly `tailsuite-cleanup` job,
  6 h default minimum age configurable by `TS_CLEANUP_MIN_AGE`, strict prefix,
  and explicit required protection of the original tailnet by ID/name; age is
  not a lab-lifetime bound); users lowered to one tag each with every rewrite
  recorded; the 0021 validate gate; tagged ephemeral keys on stdin, kernel-TUN
  nodes under the node agent with `--no-logs-no-support`, `CheckKernelTUN` on
  every node, pinned IPv4 by API, tags verified per node; policy applied
  through OpenTofu from tailsuite's run directory; 60 s readiness wait;
  `tailscale`-tagged integration tests skip without the test organization's
  credentials.

- Later: NetBird.

- Each declares every capability as native, lowered (by a rewrite that's exact
  for every test it touches) or refused. Lowering is pure, and every test an
  inexact rewrite would touch is REFUSED.

- A grant or an ACL with a port or protocol in no form Tailscale's docs give,
  or an ACL with any action but `accept`, refuses the run on both, before a lab
  starts ([0055](decisions/0055-port-and-protocol-forms.md),
  [0063](decisions/0063-unreadable-is-never-nobody.md)).

- `Start` returns once every node's filter holds the apply's readiness marker,
  the SSH policy of every node that runs an SSH server holds that apply's SSH
  marker, each node knows its own DERP region, and every peer its filters call
  for is online with one.

- With machines behind subnet routers, the lab also waits for their routes, and checks
  that no traffic goes past them ([Subnet routers](#subnet-routers)). A lab without
  routes is started as if there were no such thing.

- A device with `ssh: true` runs Tailscale's own SSH server, on both engines
  ([SSH logins](#ssh-logins)).

### Sandbox

`CreateNetwork`, `StartNode`, `Exec`, `Teardown`; `sandbox.Run` tears down
however a run ends. Docker's `Attach` and `Nodes` reopen a running run. The
records are [0003](decisions/0003-docker-one-container-per-node.md),
[0009](decisions/0009-os-mimicry.md) and
[0019](decisions/0019-docker-sandbox.md).

- **Built:** Docker, through the official client (Podman through the same
  API). It follows the current Docker context as the `docker` CLI does
  (`DOCKER_HOST`, `DOCKER_CONTEXT`, `currentContext`, then the default
  socket); TLS and `ssh://` contexts are refused with an error naming the
  context, and a failed connection names the host and context tried.

- Every resource is named and labelled with its run's ID, so teardown works
  after a crash.

- Lab networks are internal unless an engine needs the internet: no route out,
  and on Docker 28+ (API 1.48+) no address on the host either, using isolated
  gateway mode; older Docker engines and Podman still let nodes reach the host
  through the network's gateway, and `up` and `test` warn where a lab starts
  (#54, [0042](decisions/0042-sandbox-isolated-gateway.md)).

- A network can have the real range of a LAN behind a subnet router
  ([0068](decisions/0068-a-lan-in-the-lab.md)). It's internal, and the host isn't on it
  at all (Docker's `macvlan` driver, without a parent), so nothing but the LAN's own
  nodes can answer or take a packet there. The same goes for the lab's own network
  beside it, if that's internal. No node of such a lab answers for another's address,
  whatever the host's `proxy_arp` is. Its machines have the addresses `lab.yaml` gives
  them, and no capability. Podman can't hold one. `docker.CheckRanges` finds which of
  Docker's networks has a LAN's range, before anything is created.

- Docker Engines whose internal networks leak DNS (CVE-2024-29018) are
  refused; Podman isn't checked.

- Tailnet nodes get a kernel TUN device. Userspace mode is refused before
  start, and `CheckKernelTUN` catches it on a running node; both engines call
  it on every tailnet node.

- Later: a VM driver (Lima) and real macOS or Windows nodes for verify runs.

### Node agent

Each tailsuite process opens its own sessions through the sandbox's exec
channel (newline-delimited JSON), never over a network, so never the tailnet.
`set_listeners` declares a node's whole set of listeners
([0019](decisions/0019-docker-sandbox.md),
[0020](decisions/0020-node-agent.md),
[0049](decisions/0049-udp-and-icmp-probes.md)).

- **Built:** `tailsuite-agent`, a small binary and each node's entrypoint,
  running the node's own command under it. Its one dependency outside Go's
  standard library is Go's SSH client, `golang.org/x/crypto/ssh`.

- It owns the node's listeners, so they outlive sessions, and `up` and `test`
  share them.

- TCP, HTTP and UDP listeners name their node; TCP, HTTP, UDP and ICMP probes
  have four outcomes that are never merged: success, refused, timeout (what a
  filter drop looks like), error.

- An `ssh` probe tries one login on Tailscale's SSH server, or without a login reads
  the server's first line. It has three more outcomes: denied, check and
  no-account.

- It makes the accounts that a run's logins need, with the image's own `adduser`,
  and says which it couldn't make.

- A UDP answer carries the probe's own random value, and every UDP probe has a
  source port the node never used before.

- A ping uses Linux's unprivileged ping sockets, and the target's kernel
  answers it.

- A probe names the interface it has to go through (`tailscale0`), and isn't
  sent when the node's route leads anywhere else.

- **A node that stops answering never holds a run**
  ([0061](decisions/0061-a-silent-node-never-holds-a-run.md)). A session's first
  answer has 20 seconds, any other 10, and a probe 13: its own 3 first. A node
  that missed a limit isn't asked again in that run. A session that doesn't end
  within 5 seconds is cut off. Silent before anything is probed, a node ends the
  run with exit 3. A lab's start has none of these limits, only its own.

### Tests

YAML files in `tests/`, plus the policy's own `tests` and `sshTests`; the
built-artifact user journey in `internal/journey` / `scripts/journey.sh`. The
records are [0015](decisions/0015-test-file-labels-profiles.md),
[0016](decisions/0016-engine-interface-capabilities.md) and
[0026](decisions/0026-test-runner.md).

- **Built** (`internal/suite`, `internal/runner`, 0026), run by
  `tailsuite test` or from the page on the lab `up` holds
  ([0038](decisions/0038-page-runs.md)).

- The user-journey suite and the headscale PR / Tailscale nightly tiers are
  built ([0046](decisions/0046-journey-suite-and-ci-triggers.md)); its pending
  steps stay explicitly SKIPPED/unproven.

- A test names devices or identities (every matching device), probes the real
  protocol (TCP, HTTP, UDP or a ping,
  [0049](decisions/0049-udp-and-icmp-probes.md), or an SSH login,
  [0067](decisions/0067-ssh-logins.md)), and expects allow, deny or, for SSH,
  check. A test that expects a check is REFUSED on the Tailscale engine
  ([0075](decisions/0075-ssh-checks.md)).

- The planner computes each test's needs, and turns a missing capability into
  REFUSED or UNKNOWN before anything runs.

- One of the policy's own tests with a field in both its spellings, `src` and
  `user` or `accept` and `allow`, is UNKNOWN
  ([0063](decisions/0063-unreadable-is-never-nobody.md)). So is one that asserts
  nothing, or has an empty login. One given twice in a list is one test
  ([0065](decisions/0065-ssh-rules-change-only-logins.md)).

- **An `ssh` rule that doesn't refuse the run changes only logins.** One an engine's
  copy leaves out, or changes, refuses no plain test, matrix cell or baseline
  check. The forms that refuse the run are in 0065's
  [table of refusals](decisions/0065-ssh-rules-change-only-logins.md#rules-that-refuse-the-run).

- Every deny gets a positive control, over its own protocol. A login that an SSH
  server refused is its own.

- **One Go test holds every part of the policy to "never nobody"**
  (`internal/spellings`, [0063](decisions/0063-unreadable-is-never-nobody.md)):
  it misspells one value at a time, alone and beside a valid one, and asks
  everything that reads a policy. Code that reads a new part, or makes a
  capability native, fails it until that part has values in the
  `parts_*_test.go` file for its section.

- Labels and profiles choose what runs where; the page can run the suite, a
  profile or one test by exact name.

- `runner.Compare` compares two runs' structured results, the matrix and the
  baseline checks included, for the round-trip check
  ([0044](decisions/0044-tofu-export-and-roundtrip.md)).

### Outputs

Reporters and writers ([0015](decisions/0015-test-file-labels-profiles.md)). What
a feature adds to them is in its own section under [Results](#results).

- **Built:** text, JSON, JUnit and Markdown (`internal/runner`), through
  `tailsuite test --json`, `--junit` and `--markdown`. JUnit has the tests.

- The local UI (`internal/ui`, [0017](decisions/0017-local-ui.md),
  [0031](decisions/0031-the-local-ui-built.md),
  [0036](decisions/0036-intents-first-verdict-and-map.md)) leads with the
  verdict, under [the headline](#the-headline)'s lines. In this order:

  - its own headline and tally of intents;

  - Failed;

  - **What can reach what** (the matrix table, [below](#on-the-page));

  - "Couldn't be tested here" grouped by cause with what would prove each;

  - Held;

  - the baseline checks;

  - the policy's rules;

  - "In the policy, with no test".

- An intent is one row per test and device pair on one port, or by a ping.

- Each row's plain sentence leads ("laptop should not connect to db on TCP
  5432", "laptop should not ping db"); its verdict is "The block held /
  failed" or "The allow held / failed", with PASS, FAIL, UNKNOWN and REFUSED
  only as small grey tags that are keyboard-focusable and explain themselves
  on hover or focus.

- The view carries the planned suite and the policy's rules and paths; results
  merge by test name and arrive over Server-Sent Events, the same JSON as
  `tailsuite test --json`.

- The page lists the policy's rules in plain words with their comments, a "Not
  in this lab" or "Can't tell" note for each entry it can't match to lab
  devices, includes undrawn rules and those with a note in "In the policy,
  with no test", and lets picking a rule light its lines; rows and picked
  lines name their rules.

- The map sits beside the list (under the headline when narrow): arrows where
  one device should reach the other, walls where it should not in shape; color
  and stroke are only the verdict (solid green held, solid red failed, dashed
  amber not tested, dotted grey policy-only or before a run).

- Chips are one per port and verdict, with ×n when rows share one; policy-only
  ports ride as grey chips; picking a line or device filters the piles, lines
  and devices are keyboard buttons (Enter or Space), and hovering a row lights
  its line.

- The map lays itself out deterministically with cycles broken for ranking
  only, and has no drag or zoom.

- Rules, refusals and test comments say what they mean in plain words; causes
  come from structured fields, never parsed prose, and a pair with several
  refusal reasons lists all of them in its group.

- The page also has the Run bar ([0038](decisions/0038-page-runs.md)): Run the
  tests, a profile picker that lists engines this lab can't run but disables
  them (unless the lab runs an engine no profile names, when all run on that
  engine, 0043), Stop, a count while a run is on ("Probing 3 of 16", the
  tests' pairs, the matrix's paths and the baseline checks' together) with no
  per-row verdicts, the run's warnings, and "Run this test" in each opened
  row.

- A page run goes through the same `runSuite` path as `tailsuite test`, saves
  `results.json`, and sends a rebuilt view from the project it loaded.

- A new results file from a terminal run refreshes the view from the project
  before its results are sent
  ([0039](decisions/0039-view-refresh-on-results.md)).

- Later: a PR comment; a policy file, a checklist, OpenTofu.

## Results

Every test ends in one of four results:

- **PASS**: the traffic did what the test expects, whether that's getting
  through, being blocked or, for an SSH login, being asked for a check.
- **FAIL**: it didn't: the policy and the test disagree.
- **UNKNOWN**: the lab can't set up something the result depends on. For
  example, a device the test names that isn't in the lab, a posture rule on
  the device's country (`ip:country`), or an account that the lab can't make.
- **REFUSED**: not run, because a result could be wrong. Either:
  - the engine can't do something the test depends on: copy a rule of the
    policy, such as posture or an IP set on headscale, or a feature the test
    itself uses, such as an SSH check on the Tailscale engine; or
  - a name in a rule or in the test could be one of the two devices and
    tailsuite can't tell, such as `user:*@example.com`
    ([0056](decisions/0056-names-in-rules.md)). No engine could prove that one.
    The reason says which name, why, and what to write instead.

UNKNOWN and REFUSED are never shown as a pass or a deny. A test that a
profile or flag leaves out is counted as skipped, never dropped silently.
The local UI says the same thing in its own words: a row is one device
pair on one port, one device pinging another, or one login, its plain sentence leads
("laptop should not connect to db on TCP 5432", or "phone should not log in to
server as root"), and its verdict is "The
block held" or "The block failed", or "The allow held" or "The allow
failed", or the same of a check. PASS, FAIL, UNKNOWN and REFUSED stay as small grey tags, each
explaining what it means on hover or keyboard focus. Nothing unproven ever
looks held: UNKNOWN, REFUSED, skipped and not-run rows are dashed amber or
dotted grey, never green, and a test's result never rounds a pair up. A
protocol-allow that passed on one protocol while the other couldn't be
probed stays held, with a note that the other protocol wasn't probed; a
deny with the same halves stays UNKNOWN. A row is worded from the protocol
that decided it: a deny that failed because UDP got through says UDP. When
both protocols are unproven, its group says why for each. A
path the local UI draws from the policy before any traffic is
**unverified**: its rules allow it, but no test has proven it yet.

The UI's words live in one place, `internal/ui/assets/words.mjs`: what
each result means, what each capability is called, the rule sentences and
the cause table keyed by cause code. The view carries the planned suite,
its problems and the runnable profiles; each run carries `from`, `to`,
`comment`, `cause`, `identity`, `side` and `skippedBy` on tests, a `cause`
on pairs, and a `cause` on protocol halves, all additive to
the JSON. The page explains a cause from those fields and only falls back
to the runner's free text for an old or unknown one; it never parses
`reason` with a regular expression. The one block of the page's words that
isn't there is [the headline](#the-headline)'s: the run carries those
sentences, and the page prints them as they are.

**Page runs** ([0038](decisions/0038-page-runs.md)) go through the same
`runSuite` and `saveResults` path as `tailsuite test`, on the lab `up`
holds, never a new one. `POST /api/run` takes only `after` (the last run
ID the page saw), an optional `profile` and an optional `test` name, in
at most 4 KiB of JSON; `DELETE /api/run` takes the run `id` to stop. The
API keeps the Host, Origin and session checks, checks them before reading
the body, and runs one run at a time; `after` is a compare-and-set. The
time limit is 15 minutes, and `Server.Close` waits up to 10 s for a run
to cancel before `up` tears the lab down. Results still arrive a whole
run at a time: the event stream sends `view`, then `run`, then `results`
on connect, and each pass copies the state first, then reads the results
file, and sends `view`, `results`, `run` so `done` never arrives before
its results. Runs started by the page rebuild the view from the project
they loaded and carry back the version of the results write they saved,
so the view stays associated with that exact write; a terminal `test`
that writes a new results file rebuilds the view from the project on disk
before the stream sends the results ([0039](decisions/0039-view-refresh-on-results.md)).

**In CI** ([0015](decisions/0015-test-file-labels-profiles.md)), a FAIL
always fails the run. UNKNOWN and REFUSED are listed separately, with where
they can be proven. They fail the run under `unproven: fail` or `--strict`,
which nightly runs and release gates use, or when no test was proven. A cell
of the matrix never fails a run, not even there. A finding of the
[baseline checks](#baseline-checks) fails one only under `findings: fail`,
also when it's an open path to a port `lab.yaml` declares. A baseline check
that's UNKNOWN or REFUSED fails one only when it's strict and has
`findings: fail`, or when it was narrowed to the baseline checks and none was
proven.

### What a probe proves

A result comes from what one device's traffic did, per protocol: TCP
(HTTP included), UDP or ICMP
([0026](decisions/0026-test-runner.md),
[0049](decisions/0049-udp-and-icmp-probes.md)). Each protocol of a test is a
**half**, and ends in one of three ways, or a fourth for an SSH login:

- **`reached`**: the target answered, by its own name. A ping's reply names
  no one, so the target's own agent has to say that it holds the address
  that answered.
- **`blocked`**, when all three hold:
  1. nothing came back, or the source had no route on the tailnet and so
     sent nothing;
  2. the target's compiled filter was read, and nothing in it might admit
     the source on that port over that protocol. For a machine behind a subnet
     router it's the router's, and [more has to hold](#subnet-routers);
  3. a positive control was answered over the same protocol and port in this
     run.
- **`unknown`**, with a `cause`: anything else. **Silence alone never proves
  a deny.** Nor does "port unreachable": something was reached, but not the
  service.
- **`check`**, only for an SSH login: the server
  [asked for a check](#ssh-logins), and nobody completes it.

What follows from that:

- **A policy test that names no protocol has a TCP and a UDP half.** A deny
  passes only when both are blocked, each with its own control. A half
  `lab.yaml` declares no listener for isn't probed (`no-listener`), and its
  `reason` says what to add.
- **Tailscale lets a ping through as soon as any rule opens anything** from
  one device to the other. So `expect: deny` with `probe: icmp` passes only
  where no rule does, and for a ping the filter check counts every rule.
- **A stray or rejected ping is an `error`**, never a `timeout`: something
  came back, so it wasn't silence.
- **One end sends first.** Two devices that both start the tunnel between them
  can block it for longer than a probe lasts. So when no probe has gone between
  them for 30 s, one goes, and what goes the other way waits until it's over, or
  for 1 s ([0062](decisions/0062-one-end-sends-first.md)). It's only an order: no
  probe is added or repeated, and what proves a path is the same.
- **A probe goes through `tailscale0` or isn't sent.** `no_route` means the
  node had no route there, so nothing left it.
- **A login is let in, refused in one of two places or, on headscale, asked for a
  check**, and more has to be ruled out before a refusal or a check counts: [SSH logins](#ssh-logins).

In the JSON, a half says its `protocol`, the `probe` it was sent (absent when
nothing was), what it `saw`, and its `outcome`. A policy test's UDP half that
was proven blocked:

```json
{
  "protocol": "udp", "probe": "udp", "saw": "blocked",
  "reason": "no reply to 3 datagrams in 3s: a timeout, not a refusal",
  "outcome": {"outcome": "timeout", "detail": "no reply to 3 datagrams in 3s: a timeout, not a refusal",
              "connected": false, "sent": 3, "total": "3s"},
  "control": {"from": "dns", "alive": true,
              "outcome": {"outcome": "success", "connected": false, "peer": "db", "sent": 1, "total": "2ms"}}
}
```

- **`outcome.sent`** is how many datagrams or pings went out.
- **`outcome.no_route`** comes with `error`, and means that none did.
- **`outcome.connected`** is about TCP only, SSH included.
- **`stoppedAt`** and **`control.sshServer`** are for [SSH logins](#ssh-logins).

### The reachability matrix

A test checks one path the user named. The matrix checks them all: after
the tests, `tailsuite test` probes one **cell** for each ordered pair of
different devices and each `listen:` entry of the destination
([0048](decisions/0048-matrix-run.md)), and for port 22 of a device with
`ssh: true`. Both templates have the same nine; in `wide-open`, all nine are open. Cells come from `lab.yaml` alone,
so a port nobody declared has none, and nor does a ping. A port declared
over TCP and UDP has a cell for each. A cell is probed exactly as a test's
pair is, with the listener's own protocol. On an SSH server that's its first line,
with no login: the cell says who reaches the server, not who may log in. It ends in
one of four states:

| State | Means |
|---|---|
| `open` | The destination answered, by its own name |
| `closed` | Proven blocked. All four hold: the probe was dropped or had no route; the destination's compiled filter was read, and nothing in it might admit the source on that port and protocol; a positive control reached the port, over the same protocol, in this run; the engine's copy of the policy is exact for the pair, and no name in it only may be one of the two devices |
| `REFUSED` | The engine's copy of the policy isn't exact for the pair, or a name could be one of its devices and nobody can tell; and no traffic got through |
| `UNKNOWN` | Anything else: a dead service or control, an unreadable filter, a filter that may admit the source, listeners or a policy that changed during the run, a device that stopped answering, or no time left |

- **The positive control** is a lab device the destination's filter
  admits. When it admits no other device, or none of those it admits got
  through, the destination probes its own tailnet address, which never
  meets the filter. An SSH server can't do that: for one, its own
  Tailscale client is the control, and only when the filter admits no other
  device ([SSH logins](#ssh-logins)).
- **When `control.from` equals `to`**, all the control proves is that the
  service was up: not that the policy lets nobody in, nor that any path to
  the service works. What shows that no lab device may reach a port is
  every cell to it being `closed`.
- **A REFUSED cell may have been probed.** When the engine's copy only
  leaves out whole rules, it allows no more than the policy does. So
  traffic that gets through proves the path `open`, and a block proves
  nothing. When the copy might allow more than the policy, as when a
  posture condition is taken off a rule that stays, the cell is REFUSED
  without a probe.
- **It can't touch the tests.** It runs after their results and the summary
  are settled, never changes the exit code, and has no error of its own:
  whatever goes wrong makes cells UNKNOWN.
- **One cell for each pair of devices is probed first**, and then the rest,
  so that two devices never bring up the tunnel between them from both ends
  at once (0051). Its positive controls are put in order too, like
  [every probe](#what-a-probe-proves).
- **Limits:** 64 cells at a time, five minutes in all. A page run also has
  its own 15 minutes, and the matrix stops probing a minute and a half
  before they end, so that the run can be checked and saved. A cell it had
  no time for isn't proven, and its `reason` names the limit.
- **A device that stops answering costs only its own cells**
  ([0061](decisions/0061-a-silent-node-never-holds-a-run.md)): those to it are
  UNKNOWN (`moved`), and so are those from it that it hadn't answered yet
  (`probe-error`). The tests and the baseline checks do the same. A cell whose
  positive control came from it stands, because what the control proves is the
  destination's own answer.
- **`--run`, `--only`, a profile's `only:` and the page's "Run this test"
  leave the matrix out**, and the output says so. `--skip` doesn't.

The text, the JSON and the page carry the matrix. In `tailsuite test --json`
(and `.tailsuite/results.json`) it's the run's `matrix`. Three of the nine cells of `startup` on headscale:

```json
"matrix": {
  "cells": [
    {"from": "bobs-laptop", "to": "db", "protocol": "tcp", "port": 5432, "probe": "tcp",
     "state": "REFUSED", "cause": "engine",
     "reason": "blocked, but headscale's copy of the policy leaves out /grants/2 (ip-sets): it names an IP set (ipset:office), which headscale has no section for",
     "refusals": [{"engine": "headscale", "capability": "ip-sets", "rule": "/grants/2", "change": "leaves out"}],
     "outcome": {"outcome": "error", "detail": "network is unreachable through tailscale0: the node has no route to 100.64.0.4; nothing was sent",
                 "no_route": true, "connected": false, "total": "1ms"}},
    {"from": "laptop", "to": "db", "protocol": "tcp", "port": 5432, "probe": "tcp",
     "state": "closed",
     "outcome": {"outcome": "error", "detail": "network is unreachable through tailscale0: the node has no route to 100.64.0.4; nothing was sent",
                 "no_route": true, "connected": false, "total": "1ms"},
     "control": {"from": "server", "alive": true,
                 "outcome": {"outcome": "success", "connected": true, "peer": "db", "connect": "2ms", "total": "3ms"}}},
    {"from": "server", "to": "db", "protocol": "tcp", "port": 5432, "probe": "tcp",
     "state": "open",
     "outcome": {"outcome": "success", "connected": true, "peer": "db", "connect": "2ms", "total": "3ms"}}
  ],
  "summary": {"open": 3, "closed": 4, "unknown": 0, "refused": 2}
}
```

What a reader of it can rely on:

- **A cell's key is `from`, `to`, `protocol` and `port`.** `protocol` is
  what a rule allows and `probe` is what was sent: an `http` listener has
  `protocol: tcp` and `probe: http`, and an SSH server `probe: ssh`. Every
  declared path has a cell, whatever its state, so a key in only one of two runs means a device or
  a port was added or removed. Cells are sorted by destination, port,
  protocol and source.
- **`state` is the only verdict.** On an UNKNOWN or REFUSED cell,
  `outcome` is what the probe saw and decides nothing.
- **`cause`** is on UNKNOWN and REFUSED cells only: `engine` (the copy of
  the policy), `unclear-name` (only a name that can't be told), `tofu` (the lab can't stand in for
  the project's `tofu/`, and `reason` says what's wrong there), `moved` (the destination's listeners changed during the
  run, or nobody could say whether they did), `unproved` (the policy was replaced
  during the run, or nobody could say after the tests that it wasn't),
  `out-of-time`, or a probe's own cause, as on a test's half. `reason` is the
  same in words, for people. `refusals` comes with the causes `engine` and `unclear-name`;
  one with the capability `unclear-name` has its own `reason` and no `engine`.
  `control` comes with `closed` and `control-dead`.
- **`cells` is always a list.** A matrix that was left out is
  `{"cells": [], "skipped": "--run web", "skippedBy": {"flag": "run", "value": "web"}}`
  with no `summary`, so it can't be read as "nothing is open". A results
  file from before 0048 has no `matrix` at all.

### On the page

The page shows the matrix as **What can reach what**
([0054](decisions/0054-the-matrix-on-the-page.md)): one row per device, one
column per declared port, drawn from the run's `matrix` in the `results`
event. Only the exact states `open` and `closed` show as open or closed;
every other state, an unknown one, or a missing cell reads **not tested**,
with its cause. Open and closed use only text colors, and each carries its
word beside a distinct mark; a device on both sides is a dash. Picking a cell
fills a panel that stays in the page with the table, with the traffic, the
rules for that pair, port and protocol, the cause for "not tested", any note
that the cell's own test (same devices, port and protocol) is REFUSED, and
collapsed technical detail. The section shows no table before a run, when a run left
the matrix out, with no `matrix` key, or with no cells; a skipped run never
keeps the last full table. An older result while a run is on, failed or
stopped is labelled, and the section calls it "that run"; a disconnected page
is labelled too. The table scrolls in its own
box with a sticky device column, and sits after Failed and before "Couldn't
be tested here".

A cell on an SSH server says that the server answered, and that this doesn't say who may
log in. Of [the table of logins](#every-login), the page shows no result yet: only the
warnings about accounts that the lab couldn't make or tell of, and, while a run is on,
the logins in its count. It doesn't list `ssh` rules yet either, so a login's row names
none, and a login never counts as a test of a network rule
([#174](https://github.com/bulkhead-labs/tailsuite/issues/174)).

**Which rules allow a path is read in Go, once.** `policy.GrantPorts` and
`policy.ACLPorts` read a rule's protocols and ports (names and IANA numbers,
ranges, an ACL's comma lists) for the allow-all check, for the wildcard check of
the [baseline](#baseline-checks) and for the view, whose
`reads` say what each rule opens from one device to another. The page only
compares numbers and names. That covers everywhere it names a rule: a cell's
panel, a test's row, a failed deny, the map and "In the policy, with no test".

- **Only the forms Tailscale's docs give are read**
  ([0055](decisions/0055-port-and-protocol-forms.md)). `"ip": ["tcp:80,443"]`
  isn't one: headscale takes it and Tailscale doesn't. Tailscale takes some
  others, such as `TCP:80`. Both engines refuse the run for any of them, and say
  how to write it.
- **No protocol means TCP and UDP**, never SCTP or another one.
- **A ping needs no rule of its own**: every rule that opens anything between
  the two devices is named for it, and a rule for ICMP reads "laptop can ping
  server", since ICMP has no ports.
- **When both protocols get through a deny**, each one's rules are named apart.
- **A rule tailsuite can't read** (`"proto": "TCP"`, say: the names are
  lowercase) draws nothing. Its own words say what can't be read, and a path it
  might allow says "tailsuite can't say whether these allow it", never "No
  rule". A `null` in a rule makes it one of these, as it makes the wildcard
  check UNKNOWN, but for a `null` `via`, which the docs say is none. Where the
  `null` stands for a source or a destination, that could be any device. A rule with no source, no destination or nothing it opens,
  and an ACL with any action but `accept`, or with both `src` and `users` or both
  `dst` and `ports`, are read the same way
  ([0063](decisions/0063-unreadable-is-never-nobody.md)).
- **A rule with an empty list** of sources, destinations or ports says that it
  allows nothing, and which list is empty.
- **`autogroup:danger-all` as a source is every device**, as in the headline and
  the wildcard check.
- **The same goes for** a rule with a condition (`srcPosture`,
  `defaultSrcPosture`, `via`), which is still drawn and says "if its … condition
  is met", and for a source or destination that could be one of the devices.
- **"No rule" needs every source and destination to be read exactly**, device by
  device (`Resolver.Naming` in `internal/suite`). Only a closed list of forms is
  ([0056](decisions/0056-names-in-rules.md)), and the same list decides the
  results: tags, plain logins, groups of them, the autogroups the lab builds,
  IPv4 addresses against a pinned device, and an IPv4 range that covers the
  tailnet's, which names every device. Anything else, such as an IP set, a
  service, `user:*@example.com`, or a shorter range that could hold a device with
  no pinned address, may name the device: "not tested" in the table, and "Can't
  tell: which lab devices … names" in the rule's note.

### The headline

What a run says first, on `startup`
([0050](decisions/0050-the-headline.md)):

> **3 of 9 paths are open, 4 are closed, and 2 couldn't be proven.**
> 4 devices. 1 of the open paths reaches an admin port (Postgres, 5432). 1 more path to an admin port couldn't be proven.
> This policy has no allow-all rule (\* to \* on every port).

- **The first two lines count the matrix's cells**, and nothing else. One
  port over TCP and UDP is two paths, and a ping isn't one. A cell that's
  neither open nor closed has its own number. It's never counted as closed,
  and with even one of them no sentence says "all", or "the only open path".
- **The third reads the policy file** (`policy.File.AllowAll`): `found`, with
  the rule or the lack of any that makes it allow-all; `unclear`, with why, also
  for a rule that could be allow-all but for a part nobody can read, in the rule
  or in the host, group or IP set it names
  ([0063](decisions/0063-unreadable-is-never-nobody.md));
  or `not-found`, which means only that no one rule does it. A path proven
  closed turns `found` into `unclear`. Traffic never makes the claim.
- **A line of its own counts the SSH logins**, after the first two, when the run has
  something to say of them ([0074](decisions/0074-every-ssh-login.md)). A login is
  never a path. On four devices, two of them servers:

  > SSH logins: 3 of 18 were accepted, 13 were refused, and 2 couldn't be proven. As root: 1 accepted (laptop → server).

- **Admin ports** (`suite.AdminPort`) are TCP 22, 2375, 3389, 5432, 6379,
  9200 and 10250.
- **They lead when a path was counted and no test failed.** Otherwise the
  tests' result goes first, and these lines follow its tally.
- **`runner.NewHeadline` writes every sentence**, from the finished matrix,
  the reading and whether a test failed. The terminal, the JSON, the page and
  the Action's job page print the same strings. It runs again when a run's
  results are taken back.

In the JSON it's the run's `headline`:

```json
"headline": {
  "title": "3 of 9 paths are open, 4 are closed, and 2 couldn't be proven.",
  "detail": "4 devices. 1 of the open paths reaches an admin port (Postgres, 5432). 1 more path to an admin port couldn't be proven.",
  "policy": "This policy has no allow-all rule (* to * on every port).",
  "leads": true,
  "adminPorts": [{"port": 5432, "name": "Postgres", "open": 1, "closed": 1, "unproven": 1}],
  "allowAll": {"state": "not-found"}
}
```

- **The sentences are for people, and their wording can change.** A script
  reads `allowAll`, `adminPorts`, `matrix.summary` and `logins.summary`.
- **`allowAll.rule`** is a pointer into the policy file, such as `/grants/0`,
  in the file's own spelling: `/ACLs/0` if it says `"ACLs"`.
  **`allowAll.cause`** says why it's `unclear`: `posture`, `default-posture`,
  `via`, `ports`, `form`, `unknown-key`, `duplicate-key`, `null`, `no-policy`, `tofu`
  or `closed-path`. With `found` it's `no-section`, or there's none.
- **`adminPorts`** lists only the declared ones, and counts only their TCP
  paths: a UDP cell on 5432 is in `matrix`, and not here. **`detail`** isn't
  there when no path was counted.
- **`logins`** is the line about SSH logins. It isn't there when the run has no
  [table of them](#ssh-logins).
- **A results file from before 0050 has no `headline`**, and nothing works one
  out from its cells.

### The diff

`tailsuite diff --base <git ref>` says which paths a change opens or closes
([0051](decisions/0051-the-diff.md)), and, apart from them, which
[SSH logins](#the-diffs-logins). It checks the matrix on the project as
that commit has it, then on the project as it is now, uncommitted changes
included, and compares the two results path by path. It never compares rules
on paper. **Only the devices in `lab.yaml`, with their `listen:` ports and SSH
servers, are checked**, so a change that opens any other port isn't seen, nor is
a login on a device without `ssh: true`, nor a ping, and when nothing opens the first
line says "None of the 9 paths checked opens". One port over TCP and UDP is two paths, each with its own change. For Alice's laptop newly
allowed to the database, on `startup`:

```
1 path opens, 0 close, 6 unchanged, 2 couldn't be compared
  OPENS   laptop -> db on TCP 5432 (admin port: Postgres)

Paths that couldn't be compared (never counted as unchanged):
  bobs-laptop -> db on TCP 5432 (admin port: Postgres)
  bobs-laptop -> server on TCP 9000
          base: REFUSED: blocked, but headscale's copy of the policy leaves out /grants/2 …
          now:  REFUSED: blocked, but headscale's copy of the policy leaves out /grants/3 …
```

| Base | Now | `change` |
|---|---|---|
| closed | open | `opens` |
| open | closed | `closes` |
| open, or closed | the same | `unchanged` |
| any other pair of states | | `not-compared`: at least one side isn't proven |
| no such path | any state | `only-now` |
| any state | no such path | `only-base` |

- **`internal/gitbase` reads the base** from git's objects, with the `git`
  binary, into a temporary folder. The user's files, index and `.git` don't
  change, no hook or filter runs, and nothing is fetched.
- **Each version gets a lab of its own**, one after the other, on the engine
  the project asks for now. The lab `up` holds isn't touched, and
  `.tailsuite/results.json` isn't written.
- **`runner.NewDiff` compares**, from the two finished runs and their
  `lab.yaml`. It never sees a policy. A run whose matrix is missing or was
  left out is an error, never an empty diff.
- **It exits 0 whatever changed**, even when nothing could be compared, and 3
  when it couldn't run.
- **It prints text, JSON or Markdown.** The page doesn't show it (M6, #34).

`tailsuite diff --json`, with one of its nine paths:

```json
{
  "engine": "headscale", "version": "…", "profile": "default",
  "base": {"ref": "origin/main", "commit": "<full ID>"},
  "title": "1 path opens, 0 close, 6 unchanged, 2 couldn't be compared",
  "summary": {"opens": 1, "closes": 0, "unchanged": 6, "notCompared": 2, "onlyBase": 0, "onlyNow": 0},
  "devices": {"onlyBase": [], "onlyNow": []},
  "ports": {"onlyBase": [], "onlyNow": []},
  "paths": [
    {"from": "laptop", "to": "db", "protocol": "tcp", "port": 5432, "adminPort": "Postgres",
     "change": "opens", "base": {"state": "closed", "…": "…"}, "now": {"state": "open", "…": "…"}}
  ],
  "warnings": []
}
```

- **`paths` has every path that either `lab.yaml` declares**, unchanged ones too,
  in the matrix's order. `change` is the only verdict. `base` and `now` are the
  matrix's own cells, evidence included; a version without the path has no key.
- **`devices` and `ports`** are what one version's `lab.yaml` alone declares,
  even when no path comes of it. A port is
  `{"device": "db", "protocol": "tcp", "port": 22}`.
- **`title` is for people, and its wording can change.** A script reads
  `summary`. Both are about paths alone.
- **`warnings`** also go to stderr, once each: the base has commits this branch lacks,
  its `tailnet.auto.tfvars` isn't committed, `tests/` couldn't be read, a lab couldn't
  make an account or say whether it has it, a lab wasn't fully removed, or either
  version has a LAN, whose machines aren't compared, or an exit node, whose paths to
  the internet aren't. So does what either version's files have that doesn't fit
  together, such as a route that an approver may turn on and `tofu/` doesn't list.

<a id="the-diffs-logins"></a>
**SSH logins are compared apart from paths**
([0074](decisions/0074-every-ssh-login.md)). On each of the two labs, after the matrix,
the run tries [every login](#every-login). With one more `ssh` rule, for the kiosk:

```
None of the 30 paths checked opens, 0 close, 30 unchanged

1 SSH login opens, 0 close, 143 unchanged
  OPENS   kiosk -> server as root
The accounts of these logins: root, tailsuite-user (the name tailsuite gives to an ordinary account), admin, …
They're the lab's own, so this says what the policy did, not that your server has the account.
```

- **A login opens when the policy is shown to refuse it in the base, and it gets in
  now.** It closes the other way round. Refused both times is `unchanged`, also when one
  refusal was at the network and the other at the SSH rule: the JSON has both, and the
  path to port 22 then opens or closes. `UNKNOWN`, `REFUSED` or a state this version
  doesn't know, on either side, is `not-compared`.
- **A login that's asked for a check has a way in**
  ([0075](decisions/0075-ssh-checks.md)). Beside a refusal it opens or closes, and the line
  says so: `OPENS   laptop -> server as ops (now asks for a check)`. Beside a login that
  gets in without one it does neither. It's `check-dropped` or `check-added`, with a line
  (`CHECK DROPPED`, `CHECK ADDED`) and a count of its own. A page that's cut keeps the
  dropped ones, as it keeps what opens, and its title names them.
- **Both versions are tried as the same accounts**: `root`, `tailsuite-user`, and each
  plain name in either version's policy or in `tests/` as it is now. The base's own
  `tests/` isn't read. A `tests/` that can't be read costs the accounts that only it
  names, with a warning, and never stops a diff.
- **A login that one version alone has**, because a device or its `ssh: true` is new or
  gone, is `only-now` or `only-base`, as a path is.
- **When no device has `ssh: true` in either version**, and one has `ssh` rules, it says
  that logins weren't compared. With neither, it says nothing of them.
- **When only one version's logins were tried**, the title says that the other's `ssh`
  rules weren't, if it has rules and no device with `ssh: true`, or that no login was
  tried on it, if its one device is the server.
- **A version whose logins aren't all there is an error**, as a missing matrix is, and so
  are two lists of accounts that differ.

In the JSON it's `logins`, which isn't there when there's nothing to say:

```json
"logins": {
  "title": "1 SSH login opens, 0 close, 143 unchanged",
  "accounts": ["root", "tailsuite-user", "…"], "ordinary": "tailsuite-user",
  "summary": {"opens": 1, "closes": 0, "unchanged": 143, "notCompared": 0, "onlyBase": 0, "onlyNow": 0,
              "checkDropped": 0, "checkAdded": 0},
  "cells": [
    {"from": "kiosk", "to": "server", "login": "root", "change": "opens",
     "base": {"state": "denied", "stoppedAt": "ssh", "…": "…"}, "now": {"state": "accepted", "…": "…"}}
  ]
}
```

`cells` has every login of either version, and `base` and `now` are
[the table's own cells](#every-login). When no login was there to try, there's a `title`
that says why, `cells` is empty and there's no `summary`; `noServer` is true when it's
for want of a device with `ssh: true`.

### The GitHub Action

`action/` is a composite Action that puts the tests and the diff on a pull
request's job page ([0052](decisions/0052-the-github-action.md)). It installs
the release that `action/version` names, v0.2.1 today.

| Step | Does |
|---|---|
| Install | Checks the event, the project's folder and the merge commit, then installs the one release that `action/version` names, with `scripts/install.sh.in` from the same commit and `TAILSUITE_COSIGN=pinned` |
| Run the tests | `tailsuite test --engine headscale --markdown <file>`. Its exit code is the step's |
| Compare with the base | `tailsuite diff --base <first parent of the merge commit> --engine headscale --markdown <file>`, even after a failed test. Exit 3 fails the step; what changed never does |

- **It needs `contents: read` and no secrets**, runs on `pull_request` alone,
  and has one input, `project`.
- **Everything in a pull request is its author's.** Its text never reaches a
  script except as a quoted variable. The runner's workflow commands are
  stopped while tailsuite prints.
- **`project` is a path of real folders** in the repository at the top of the
  workspace. A symlink, a submodule or a `..` on it is refused, so the base is
  read at the same path, and never where the pull request's files lead.
- **`--markdown` writes the page.** Only fixed words and numbers are Markdown.
  The rest is the terminal's text, escaped, in a `<pre>`, up to 256 KiB. In the
  terminal too, a value from the project is kept to one printable line: a line
  break in a name shows as `\n`.
- **A page that's too long is cut, and says so.** The diff's keeps what matters most:
  both titles, then what opens, paths and logins in turn, and the accounts tried. What's
  around the text is never cut: the counts, and below the diff what it doesn't see.
- **The page's title says what made the exit code.** Failed tests and
  [baseline checks](#baseline-checks) with findings are counted apart, so a run
  that only findings failed never reads as a failed test. The baseline checks
  have a line of counts under the matrix's. So do [the SSH logins](#every-login),
  on `main` and not in v0.2.1.
- **`tailsuite-pr.yml`** is the workflow file users copy, a release asset made
  from `action/tailsuite-pr.yml.in`.
- **`internal/ghaction` tests it**: it reads `action.yml` and runs its steps on
  synthetic pull requests.

### Baseline checks

After the matrix, `tailsuite test` runs three checks of its own
([0053](decisions/0053-the-baseline-pack.md)). They're in
`internal/suite/baseline.yaml`, in the format of `tests/*.yaml`. On real
Tailscale, they ran on both templates in the
[nightly of 2026-12-29](https://github.com/bulkhead-labs/tailsuite/actions/runs/52526699626).
On `wide-open`:

```
Baseline checks (findings don't fail this run):
  finding  admin ports: the policy lets devices through on 84 of the 84 paths to an admin port. Your tests expect 1 of them.
             SSH 22, Docker 2375, RDP 3389, Redis 6379, Elasticsearch 9200, kubelet 10250: every device to every other
             Postgres 5432: every other device to bobs-laptop; bobs-laptop, laptop to db; every other device to laptop; every other device to server
             These are the ports' usual services. Where lab.yaml declares no listener, tailsuite listened itself.
             Expected by your tests: server → db:5432 (the web tier reaches the database)
  finding  wildcard sources: this policy is allow-all: grant 1 lets every device reach every other on every port.
  clean    Funnel (read from the policy file, no traffic): no nodeAttrs entry allows Funnel.
```

| Check | Rests on | `finding` | `clean` |
|---|---|---|---|
| `admin-ports` | traffic, between every two devices on each of the seven admin ports | a path is open that no test of the project expects | every path is proven closed, or is open and expected |
| `wildcard-sources` | the file names the rules, traffic proves them | every other device got through to a device the rule leads to | no `grants` rule or ACL has `*` or `autogroup:danger-all` as a source, or one that could be read as either. One can still cover every device another way |
| `funnel` | the policy file | a `nodeAttrs` entry allows Funnel, for a target tailsuite can read | none does, and none could but for an attribute or a target it can't |

- **`REFUSED` and `UNKNOWN`** mean what they do in the matrix, and win over
  `clean`. A finding wins over both.
- **A path is judged as a cell of the matrix is**, by the same code.
- **A `*` rule the engine's copy leaves out is REFUSED**, never a finding: the
  lab didn't hold it, so what got through came by another rule. The cause is
  `unclear-name` when it's left out for a name.
- **Where `lab.yaml` declares no listener, tailsuite listens itself**, on that
  device's tailnet address, from after the matrix's closing checks until the
  phase ends. These **stand-ins** never enter the loaded `lab.yaml`, the
  matrix, the headline or the diff.
- **A `*` rule is tried on every device its destination surely names**, a whole
  range's included. One it only may name keeps the rule from being clean
  ([0056](decisions/0056-names-in-rules.md)).
- **Admin ports are TCP.** A UDP listener on the same number never answers for
  one, and keeps running beside the stand-in.
- **A `*` rule that opens only UDP** is tried on a UDP port `lab.yaml` declares.
  With none it's UNKNOWN, as is a rule that opens only ICMP, because any other
  rule lets a ping through too.
- **Each check is chosen by label**: `source:baseline` for all three, or
  `baseline-admin-ports`, `baseline-wildcard-sources` and `baseline-funnel`.
- **`suite.BuildBaseline` plans** the checks and their paths, each path once.
  `runner.Baseline` judges them, and writes every sentence the terminal, the
  JSON and the page show.

The text, the JSON, the page, JUnit and Markdown all carry them. JUnit has them
as a suite of their own, and the page shows each one's result and sentence, not
its paths. In the JSON it's the run's `baseline`, here shortened:

```json
"baseline": {
  "fails": false,
  "checks": [
    {"name": "baseline: admin ports", "check": "admin-ports",
     "labels": ["baseline-admin-ports", "source:baseline"],
     "result": "finding", "proof": "traffic",
     "title": "The policy lets devices through on 84 of the 84 paths to an admin port. Your tests expect 1 of them.",
     "summary": {"open": 84, "expected": 1, "closed": 0, "unknown": 0, "refused": 0},
     "paths": [
       {"from": "laptop", "to": "db", "protocol": "tcp", "port": 6379, "probe": "tcp", "state": "open",
        "service": "Redis", "standIn": true, "outcome": {"…": "…"}},
       {"from": "server", "to": "db", "protocol": "tcp", "port": 5432, "probe": "tcp", "state": "open",
        "service": "Postgres", "expectedBy": "the web tier reaches the database", "outcome": {"…": "…"}}]},
    {"name": "baseline: wildcard sources", "check": "wildcard-sources", "…": "…",
     "result": "finding", "proof": "traffic", "allowAll": true,
     "title": "This policy is allow-all: grant 1 lets every device reach every other on every port.",
     "rules": [{"rule": "/grants/0", "result": "finding", "paths": ["…"]}]},
    {"name": "baseline: Funnel", "check": "funnel", "…": "…",
     "result": "clean", "proof": "config", "title": "No nodeAttrs entry allows Funnel."}
  ],
  "summary": {"findings": 2, "clean": 1, "unknown": 0, "refused": 0, "skipped": 0}
}
```

- **`fails`** says a finding fails this run. **`title`** is for people, and its
  wording can change. A script reads `result` and `summary`.
- **A path has a cell's fields**, and `service`, `standIn` and `expectedBy`.
- **`cause` and `reason`** say why a check or a rule is REFUSED or UNKNOWN: a
  cell's causes, `no-stand-in` for a port tailsuite couldn't listen on, and for
  a rule with nothing to try, `no-listener`, `no-probe`, `no-device`, `ports`,
  `null` or `form`: a part that's missing, or in no form Tailscale's docs give.
  **`entries`** are the `nodeAttrs` entries that allow Funnel.
- **A check that was left out** has `skipped` and `skippedBy`, and no `result`.
- **A results file from before 0053 has no `baseline`.**

### `autogroup:member` and `autogroup:self`

**Built on headscale** ([0072](decisions/0072-members-and-their-own-devices.md)), in
grants, ACLs and `ssh` rules. On the Tailscale engine both are REFUSED.

- **`autogroup:member` is every device without a tag**, on either side of a rule.
- **`autogroup:self`, in a rule's `dst`, is the source's own user's untagged devices.**
  headscale compiles it so for each device. The planner reads it for the pair of devices:
  another user's isn't named, and between two logins that differ only in case the pair is
  REFUSED, `unclear-name`.
- **Its source may be a user, a group, `autogroup:member`, a role or, in an ACL, `*`.**
  Anything else refuses the run, since headscale rejects the whole policy over it: a tag,
  an address, a host, an IP set, another autogroup, `*` in a grant, or a name that's none
  of these.
- **An autogroup where headscale takes none refuses the run too**, with its place in the
  file: `autogroup:self` or `autogroup:internet` as a source, `autogroup:danger-all` as a
  destination, any in `via`, and one it doesn't know.
- **An `ssh` rule into `autogroup:member` is left out of headscale's copy**, and refuses the
  logins it could be about: Tailscale's docs disagree on whether one is allowed.
- **As a tag's owner, `autogroup:member` or `autogroup:tagged` becomes the lab's admin**, as
  a role does. Another autogroup there refuses the run.

### SSH logins

**Built on both engines** ([0067](decisions/0067-ssh-logins.md)). `tailsuite test`
tries [every login](#every-login), and each login that a test in `tests/` or the
policy's `sshTests` names, on the device's own Tailscale SSH server, with no
credential. It opens no session. What has been shown on which engine is in [0067's
evidence](decisions/0067-ssh-logins.md#evidence).

```yaml
# lab.yaml (synthetic): this device runs Tailscale's SSH server
devices:
  server: { os: linux, ssh: true }

# tests/ssh.yaml
tests:
  - name: phone can't log in as root
    from: phone
    to: server
    ssh: root
    expect: deny
```

**A login needs two answers from the policy**, a network rule for port 22 and an
`ssh` rule that names it. A result says which one refused it:

| `stoppedAt` | What's shown |
|---|---|
| `ssh`, at the SSH rule | The server answered this device, and said that the policy doesn't let it log in. The address is the server's own, the account exists, and the SSH policy that the server holds is this run's and has no rule that may let this device in as that login. And no `ssh` rule in your policy lets it in, as it's written |
| `network` | There was no answer. The server's own filter lets nothing from this device in on port 22, and a positive control shows that the server is running |

Anything less is UNKNOWN, since the server says the same when it has no policy yet,
and can when it has no such account.

**A login that gets in counts only when an `ssh` rule lets it in as it's written.** The
server decides by the rules that the engine compiled, and headscale's can let in more
than the policy says. A rule that demands a check of that login takes it away too. The
rules' text never makes a PASS or a FAIL. It only takes one
away.

**On headscale a login can also be asked for a check** (`"saw": "check"`,
[0075](decisions/0075-ssh-checks.md)): its user has to sign in again. tailsuite reads the
demand, hangs up, and never opens, keeps or shows the link. So it shows that the server
asks, and not what comes after.

- **It counts** when the server asked in the exact words of headscale 0.29.6, the address
  is its own, the SSH policy that it holds is this run's, and an `ssh` rule demands a
  check of this login as it's written. Else it's UNKNOWN.
- **It passes `expect: check` and nothing else.** `allow` and `deny` fail on it, and
  `expect: check` fails on a login that gets in or that's proven to be refused.
- **On the Tailscale engine it's REFUSED**, as is each login that a rule with a check could
  be about: a tagged device can't be in check mode, and its devices all have tags.
- **The lab's headscale keeps at most 128 sign-ins waiting**, since a server holds each
  check it asked for, for up to 30 minutes.

Of every login:

- **The control for port 22** is another device that the filter lets in, or might, and
  that gets the server's first line. **When it lets in no other device, it's the
  server's own Tailscale client**, which has to say that its SSH server is on
  (`"sshServer": "on"`). That's weaker: it doesn't show that the server ever answered
  anybody.
- **No probe starts before the new SSH policy is there.** Each apply adds a marker to
  it, a login that no device has an account for, and the wait lasts until every device
  that runs a server holds it.
- **The lab makes the accounts** that the policy's `ssh` rules and `sshTests` and the
  run's tests name. A result says what the policy allows, not that your real server
  has that account.
- **An `ssh` rule that the lab can't show**, such as one with a `localpart:` login, or
  one with a check or `autogroup:member` on the Tailscale engine, refuses the logins it
  could be about.
  Those aren't always only the ones into its `dst`: a rule with a `localpart:` login
  could also let its source in to the same user's other devices.
  [This table](decisions/0067-ssh-logins.md#which-logins-are-refused) says which. One
  that doesn't refuse the run changes nothing else
  ([0065](decisions/0065-ssh-rules-change-only-logins.md)).
- **Reaching port 22 is a result of its own.** A test of that port without `ssh:`, the
  matrix, the baseline checks and the diff's paths ask only whether the server answers.
- **Causes of its own:** `no-ssh-server` (the device has no `ssh: true`, or it's a
  machine behind a router, which can't have it), `no-account`,
  `ssh-may-accept` (the server refused a login that its own policy may allow),
  `ssh-unreadable` and `ssh-rules-differ` (the server let the login in, refused it or
  asked for a check, and the `ssh` rules, as they're written, say something else).

<a id="every-login"></a>
**Then the run tries every login** ([0074](decisions/0074-every-ssh-login.md)), after the
matrix and the baseline checks: from each device, on every other one with `ssh: true`,
as each of these accounts:

- `root`;
- `tailsuite-user`, which stands for every account that nobody named. It shows what
  `autogroup:nonroot` lets in;
- each plain name in the policy's `ssh` rules, its `sshTests` and the tests, those that
  this run skips included.

- **Each one is tried and judged as a test's login is**, so "refused" has the evidence
  above. What the lab can't show is REFUSED, and isn't tried.
- **They have no expectation, and never change the exit code.** They aren't paths, and
  the matrix doesn't count them. They're the run's last phase, so an agent that stops
  answering one, a policy replaced meanwhile or the time they take changes no test, no
  cell and no baseline check.
- **They have five minutes**, or less in a page run, which has its own 15 minutes: what
  the rest left of those, less a minute and a half to check and save the run. What
  isn't settled by then is UNKNOWN (`out-of-time`).
- **The agents make the accounts that only this table needs just before it.** When one
  can't, or doesn't say, the logins as that account are UNKNOWN, with a warning.
- **`--run`, `--only` and a profile's `only:` leave the table out**, as they do the
  matrix, and the headline says so. When the policy has `ssh` rules and no device has
  `ssh: true`, the headline says that no login was tried. With neither, or with a
  server and no second device, the run says nothing of logins.
- **The text has a line for each account on each server**, and then those that weren't
  proven, by reason. The job page has their counts, and the same text.

In the JSON it's the run's `logins`, with one cell for each login:

```json
"logins": {
  "accounts": ["root", "tailsuite-user", "deploy"], "ordinary": "tailsuite-user",
  "cells": [
    {"from": "laptop", "to": "server", "login": "root", "state": "accepted", "outcome": {…}},
    {"from": "phone", "to": "server", "login": "root", "state": "denied", "stoppedAt": "ssh",
     "outcome": {…}, "control": {"from": "phone", "alive": true}}
  ],
  "summary": {"accepted": 3, "check": 0, "deniedAtSSH": 4, "deniedAtNetwork": 9, "unknown": 0, "refused": 2}
}
```

- **`state`** is `accepted`, `check`, `denied`, `UNKNOWN` or `REFUSED`. Only `denied` has
  `stoppedAt`. The last two have a `cause` and a `reason`.
- **`skipped`** says why a narrowed run left the table out, and **`noServer`** that no
  device has a server. Then `cells` is empty and there's no `summary`.
- **A results file with no `logins`** says nothing of them. It's from before 0074, or
  the run had nothing to try.

In the JSON, the test has `ssh`, its login. A half that the server refused:

```json
{
  "protocol": "tcp", "probe": "ssh", "saw": "blocked", "stoppedAt": "ssh",
  "reason": "the SSH server refused the login",
  "outcome": {"outcome": "denied", "connected": true, "connect": "1ms", "total": "8ms",
              "detail": "tailscale: tailnet policy does not permit you to SSH as user \"root\""},
  "control": {"from": "phone", "alive": true}
}
```

### Subnet routers

A subnet router leads to a LAN whose machines run no Tailscale. On headscale the lab
builds the LAN with its real IPv4 range and the machines in `lab.yaml`, and a test
proves who reaches them
([0066](decisions/0066-tofus-list-says-which-routes-are-on.md),
[0068](decisions/0068-a-lan-in-the-lab.md),
[0069](decisions/0069-what-proves-a-path-behind-a-router.md)). **Every such path is
REFUSED on the Tailscale engine** until
[#234](https://github.com/bulkhead-labs/tailsuite/issues/234), and its lab leaves the
LANs out. On both engines, so are paths to an IPv6 LAN and to a machine that two devices
route to.

- **A route is on when `lab.yaml` advertises it and `tofu/` lists exactly that range.**
  Each apply turns on those and no others, then sets the policy. A path over a route
  that isn't on is UNKNOWN (`route-not-enabled`), never a deny.
- **`autoApprovers.routes` turns nothing on in the lab**, and headscale's copy leaves it
  out. A route there that isn't a range, or an approver that the policy doesn't settle,
  such as a tag that isn't in `tagOwners`, is a warning on both engines
  ([0069](decisions/0069-what-proves-a-path-behind-a-router.md#consequences)).
- **No probe starts before the routes are there.** Each machine has a marker of its own,
  which its router's filter holds only while it serves that machine. The lab waits for
  those, and until each device that may reach one has the route in its kernel.
- **A deny needs all of these, asked after the blocked probe**, and each "no" is UNKNOWN
  with its own cause:

  | Needed | Else |
  |---|---|
  | The router's filter can be read | `filter-unreadable` |
  | It holds the machine's marker | `route-down` |
  | The router's kernel would forward to its LANs, and nowhere else | `route-down` |
  | The machine answers another device through the router, over the same protocol. When the policy lets no other in, it answers the router from its own side of the LAN (`"onLAN": true`), which is weaker | `control-dead` |
  | Nothing in the filter might let the source in to this address and port | `filter-may-admit` |

- **Nothing goes past the LANs.** Before a device joins, `engine.Guard` gives its kernel
  the rules for that. `CheckGuard` asks every device for them at the start and whenever a
  command attaches to the lab, and a machine's router after each blocked probe to it.
- **`up`, `test` and `diff` stop before they create anything when another Docker network
  has the range**, with exit 3. They name the range, the network and the fix. A computer
  that's on that very network is no clash. One lab at a time can have a range.
- **Rules, tests and the page name such a machine** by its name, its address, a
  range or a host. It's only ever a destination. A test whose `to` is `*` or a range
  has a path to each machine in it, and is otherwise what it was without the LAN:
  only a test that names one machine needs it to listen on the port. A machine runs
  no Tailscale SSH server, so a test of a login needs a device
  ([0067](decisions/0067-ssh-logins.md#servers-and-accounts-in-the-lab)). On the map
  it's a dashed box that says which LAN it's on.
- **The matrix, the headline, the baseline checks and the diff are about devices
  alone.** For a project with a LAN, `up`, `test` and `diff` warn of it, and their
  sentences say "between devices".
- **In the JSON**, a pair to a machine has
  `"through": {"router": "office-router", "lan": "office", "route": "10.20.0.0/24"}`.
  `route` is the narrowest one that's on, and is left out when none is.

### Exit nodes

No lab builds one yet, so **every path to the internet is REFUSED**: on headscale until
[#172](https://github.com/bulkhead-labs/tailsuite/issues/172), and on the Tailscale engine
until [#249](https://github.com/bulkhead-labs/tailsuite/issues/249)
([M3](https://github.com/bulkhead-labs/tailsuite/milestone/3)). A project can describe one
([0071](decisions/0071-exit-nodes-and-a-stand-in-internet.md)):

- **`exit_node: true`** on a device in `lab.yaml` says that it's one, and it's on when
  `tofu/` lists `0.0.0.0/0` for it. The lab has that device as an ordinary one, and `up`
  and `test` warn of it.
- **A test says `to: internet`**, or `autogroup:internet`. `*` takes it in too. It's only
  ever a destination, and an exit node is never a source for it (`own-exit`).
- **`autogroup:internet` and `*` in a rule name it.** A rule for only some public addresses,
  or for `0.0.0.0/0`, can't be told, and refuses the path on any engine.
- **Two exit nodes that are on** are REFUSED (`overlapping-routes`), since nothing says
  which of them a device uses.
- **`autoApprovers.exitNode` turns nothing on**, and a mistyped approver there is a warning,
  as a route's is.
- **What proves a path to the internet is settled, and waits for a lab to use it.** The runner sends only
  to a stand-in at an address reserved for documentation, and asks about the exit node after
  each blocked probe and at the end of the tests
  ([the questions](decisions/0071-exit-nodes-and-a-stand-in-internet.md#what-proves-a-path-to-the-internet)).
  An engine that builds one implements `engine.InternetLab`. What proves a path to a LAN
  whose router is an exit node too
  [isn't settled](decisions/0069-what-proves-a-path-behind-a-router.md#consequences).
- **The matrix, the headline, the baseline checks, the diff and the page's map don't have
  the internet.** `up`, `test` and `diff` warn of it, and their sentences say "between
  devices", as for a LAN.

### The filter comparison

Not built yet ([#176](https://github.com/bulkhead-labs/tailsuite/issues/176), [M3](https://github.com/bulkhead-labs/tailsuite/milestone/3)).
It's for finding where headscale and Tailscale read the same policy
differently.

## A user's project

A folder the user owns. Nobody clones tailsuite. **A fact lives in the
file for whatever makes it true in production**, so each fact has one home.
The one exception, auto-approved routes, is in
[0014](decisions/0014-tailnet-model-and-project-layout.md). A route is on in the
lab only when `lab.yaml` advertises it and `tofu/` lists exactly that range
([0066](decisions/0066-tofus-list-says-which-routes-are-on.md)). When
`autoApprovers` may turn on one in production that `tofu/` doesn't list, an exit
node's two included, or tailsuite can't tell whether they may, `up`, `test`, `diff`
and `export tofu` warn of it, `up` and `test` before their lab starts. The warning
changes no result:

```
my-tailnet/
  policy.hujson          # the policy, the only copy: Tailscale's policy engine applies it
  tofu/
    tailsuite.tf         # tailsuite's module: logic only
    tailnet.auto.tfvars  # device tags, enabled routes: the API applies them, through OpenTofu
  lab.yaml               # never deployed: the devices as the lab rebuilds them, what they advertise, LANs, what listens, profiles
  tests/*.yaml           # tailsuite's tests
  flake.nix              # only with --nix: pins tailsuite and OpenTofu
  .tailsuite/            # gitignored: the lab that's up (lab.json), a detached up's log, the last results
```

The project alone rebuilds the lab, with no access to production. On
headscale it needs no credentials at all.

## Commands

Built ([0030](decisions/0030-the-cli.md)); `up`, `test`, `diff`, `down` and
`export tofu` work on the project in the current folder, or `--dir`.

Outside a project, `up`, `test` and `export tofu` (and `down` when there's
no lab state to tear down) say there is no tailsuite project in that
folder, name it, and say to `cd` to the project, pass `--dir`, or run
`tailsuite init`. A project missing `policy.hujson` or `lab.yaml` names the
missing file.
`down --run <id>` and `down --all` work anywhere.
`init` writes the module but not the lock file. `upgrade tofu` writes both
the shipped module and lock; if your project's own `tofu init` wrote a
lock and the provider pin moved, run `tofu init -upgrade` too (or let
`upgrade tofu` write the shipped lock; a refusal with `--force` needed
changes neither file).

On the Tailscale engine, the throwaway tailnet's credentials never touch
disk: Ctrl-C, or `down` while `up` still holds the lab, deletes the
tailnet; a killed `up` leaves it for the nightly cleanup job, which
deletes `tailsuite-<runID>` tailnets older than its minimum age (6 h by
default, `TS_CLEANUP_MIN_AGE` overrides) and never the explicitly
protected original tailnet (0043). Age is not a lab-lifetime bound: `up`
can run indefinitely, so a long-lived lab's tailnet can be deleted unless
protected or the age is raised. A `test` attaching to a running Tailscale
lab is read-only and refuses a policy that changed since `up` with exit 3
and down/up instructions.

### `tailsuite init`

```
tailsuite init --template <name> [--nix] [dir]
```

Writes a project from a template embedded in the binary, never over an
existing one: `startup` (the default), or `wide-open`, the same devices and
ports under a policy that allows everything.

`--nix` adds a flake pinning this release and OpenTofu.

### `tailsuite up`

```
tailsuite up [--profile <name>] [--engine <name>] [--detach] [--clean] [--no-browser] [--no-redirect-file]
```

Starts the lab, with the embedded node agent, and holds it until Ctrl-C, which
tears it down.

`--detach` holds it in a background process instead, until `down`; `--clean`
first tears down this project's earlier labs; `lab.yaml`'s `up:` sets both
defaults ([0033](decisions/0033-up-start-and-stop-options.md)).

While it holds the lab, it serves the local UI and opens it in the browser
(not in CI, or with `--no-browser`; `--no-redirect-file` skips the redirect
file); localhost only, behind a one-time link, and Enter prints a fresh one
([0017](decisions/0017-local-ui.md),
[0031](decisions/0031-the-local-ui-built.md)).

The page can run the suite, a profile or one test on the lab it holds, one run
at a time ([0038](decisions/0038-page-runs.md)); the UI closes before the lab
tears down.

### `tailsuite test`

```
tailsuite test [--profile <name>] [--engine <name>] [--only <label>] [--skip <label>] [--run <regex>] [--strict] [--json] [--junit <file>] [--markdown <file>]
```

Runs the suite on the lab `up` holds, after applying the current policy, or on
a lab of its own.

Then checks every device pair on every declared port
([0048](decisions/0048-matrix-run.md)), unless `--run` or `--only` (or the
profile's `only:`) narrows the run.

Says first how many paths are open, which reach an admin port, how many SSH logins
were accepted, and whether the policy is allow-all, or after the tests when one failed
([0050](decisions/0050-the-headline.md)).

After the matrix, runs [the baseline checks](#baseline-checks)
([0053](decisions/0053-the-baseline-pack.md)), unless
`--skip source:baseline`, or a run narrowed to other tests, leaves them out.

Last, tries [every SSH login](#every-login)
([0074](decisions/0074-every-ssh-login.md)), unless the run is narrowed, as for the
matrix.

The profile picks the engine, the tests, the strictness and whether findings
fail (`findings: report | fail`), and flags override it.

The page's Run bar uses the same path ([0038](decisions/0038-page-runs.md)).

Exit codes: 0 fine, 1 a FAIL, 2 no test proven or unproven under strict, 3
couldn't run ([0015](decisions/0015-test-file-labels-profiles.md)); the matrix
and the table of logins never change them, and the baseline checks do in two
cases only: under `findings: fail`, a finding exits 1, and with none, an
unproven check turns a 0 into 2 under strict; in a run `--run` or `--only`
narrowed to them alone, the code starts from 0 when any ended as a finding or
clean, else from 2.

### `tailsuite diff`

```
tailsuite diff --base <git ref> [--profile <name>] [--engine <name>] [--json] [--markdown <file>]
```

Checks every device pair on every declared port on two labs of its own, for
the project at that commit and as it is now, and says which paths open, close,
stay or couldn't be compared ([0051](decisions/0051-the-diff.md),
[above](#the-diff)). Then tries every SSH login on each, and says
[the same of those](#the-diffs-logins)
([0074](decisions/0074-every-ssh-login.md)).

Runs no tests. Needs `git`, and never fetches.

Exit codes: 0 whatever changed, 3 couldn't run.

### `tailsuite capabilities`

```
tailsuite capabilities [--json]
```

Prints what each engine does natively, after a rewrite, or refuses
([0016](decisions/0016-engine-interface-capabilities.md)).

### `tailsuite down`

```
tailsuite down [--run <id> | --all]
```

Tears down the project's lab (ending a detached `up`), a run by its ID, or
every run.

### `tailsuite upgrade tofu`

```
tailsuite upgrade tofu [--force]
```

Writes this release's `tofu/tailsuite.tf` and shipped `.terraform.lock.hcl`,
leaving the values alone; a module that this build doesn't know, an edited one or a
newer release's, only with `--force`, which loses the edits
([0032](decisions/0032-the-opentofu-module.md),
[0045](decisions/0045-release-pipeline.md)).

A module from v0.2.1 or earlier takes no routes. A project with `routes` in
`tailnet.auto.tfvars` beside one is REFUSED until this command replaces it
([0066](decisions/0066-tofus-list-says-which-routes-are-on.md)).

### `tailsuite export tofu`

```
tailsuite export tofu [--dir <source>] [--force] [<dest>]
```

Writes `<dest>/tofu/tailsuite.tf` (this release's shipped module) and
`tofu/tailnet.auto.tfvars` (the declared model's devices that have tags or enabled
routes, sorted) from the source project; `<dest>` defaults to the source and must
exist.

Refuses existing files unless `--force` (which replaces only those two) and
any other `tofu/` entry; validates with `CheckProject` in a temp directory
before moving the files into place, and prints the files and device/tagged
counts ([0044](decisions/0044-tofu-export-and-roundtrip.md)).

### Planned

| Command | Does |
|---|---|
| `tailsuite export tests` | Copies the tests that fit Tailscale's format into the policy's `tests` and `sshTests`, after showing the diff ([0015](decisions/0015-test-file-labels-profiles.md)) |
| `tailsuite import tailscale` | Reads a real tailnet read-only into a project, with OpenTofu import blocks |
| `tailsuite deploy` | Lab tests → `tofu plan` against production → blast-radius diff → apply, behind the gates in [0007](decisions/0007-read-only-by-default.md) |

## Distribution

One signed Go binary, built by GoReleaser ([0005](decisions/0005-go-single-binary-nix.md),
[0045](decisions/0045-release-pipeline.md)):

- **Channels built:** release archives for linux and darwin on amd64 and
  arm64, an install script, a Homebrew formula in
  `bulkhead-labs/homebrew-tap-tailsuite`, and a multi-arch container image. `go
  install github.com/bulkhead-labs/tailsuite/cmd/tailsuite@vX.Y.Z` works
  from the tag as a source build without the embedded node agents, so it
  cannot run `up`; the release archives embed them. The GitHub Action
  installs a release archive ([below](#the-github-action)).
- **Release assets** for tag `vX.Y.Z` (39 files; 37 in v0.1.0): the four
  `tailsuite_<version>_<os>_<arch>.tar.gz` archives, each containing
  `tailsuite`, `LICENSE` and `README.md`; `checksums.txt`; a CycloneDX
  `...tar.gz.sbom.json` per archive; `install.sh` (version-stamped, never a
  "latest" lookup); `tailsuite-pr.yml` (the workflow file users copy, which
  names the tag's commit; from v0.2.1 on); `provenance.json` (SLSA v1 predicate naming the tag,
  commit, run and subject hashes); `digests.txt` (the container's
  digest-only reference); `image.sbom.json` and `image.provenance.json`.
  Each signed release file — `checksums.txt`, each archive, each archive
  SBOM, `install.sh`, `tailsuite-pr.yml`, `provenance.json`, `digests.txt`,
  `image.sbom.json` and `image.provenance.json` — has a keyless cosign `.sigstore.json`
  signature bundle. Attestations are bound to each archive
  (`.slsaprovenance1.sigstore.json` and `.cyclonedx.sigstore.json`),
  `checksums.txt` (`.slsaprovenance1.sigstore.json`), and the container
  image by digest (SLSA provenance and CycloneDX). The Homebrew formula is
  rendered and pushed to the tap separately; it is not a release asset
  and is not signed.
- **Verification:** every signature and attestation is pinned to the
  exact identity
  `https://github.com/bulkhead-labs/tailsuite/.github/workflows/release.yml@refs/tags/vX.Y.Z`,
  issuer `https://token.actions.githubusercontent.com`, workflow
  repository `bulkhead-labs/tailsuite`, ref `refs/tags/vX.Y.Z` and trigger
  `push`; never "latest". For a downloaded blob:
  `cosign verify-blob --bundle <blob>.sigstore.json --certificate-identity <identity> --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-github-workflow-repository bulkhead-labs/tailsuite --certificate-github-workflow-ref refs/tags/vX.Y.Z --certificate-github-workflow-trigger push <blob>`;
  `cosign verify-blob-attestation --bundle <blob>.slsaprovenance1.sigstore.json --type slsaprovenance1 ... <blob>`
  checks an attestation. The install script does the checksum verification
  itself from the release's `install.sh` asset. The Homebrew formula
  installs from the archives and does not verify cosign by itself; verify
  a downloaded archive with the command above first.
- **Install script:** download `install.sh` from the release page (it is
  stamped with that tag) and run `sh install.sh`. It maps Linux/Darwin and
  amd64/arm64, refuses other platforms, uses an existing `cosign` or
  downloads pinned cosign v3.1.6 verified by the script's embedded
  SHA-256 (always the download with `TAILSUITE_COSIGN=pinned`), verifies `checksums.txt` against the exact identity, checks the
  archive's SHA-256, installs `tailsuite` to `$TAILSUITE_INSTALL_DIR`
  (default `$HOME/.local/bin`), and checks `tailsuite version` prints the
  tag and both embedded agents.
- **Container:** `ghcr.io/bulkhead-labs/tailsuite:vX.Y.Z` only (no
  `latest`), multi-arch linux/amd64 and linux/arm64, from
  `gcr.io/distroless/static-debian12:nonroot` pinned by digest, nonroot
  with CA certificates, no shell and no OpenTofu. The binary embeds the
  UI, templates, shipped tofu and both node agents. Verify the tag's
  digest against `digests.txt`, then
  `cosign verify <digest-reference> ...` and
  `cosign verify-attestation --type slsaprovenance1 ...` /
  `--type cyclonedx ...` with the same identity flags. Run it with the
  project and Docker socket mounted, for example
  `docker run --rm --user "$(id -u):$(id -g)" --group-add
  "$(stat -c %g /var/run/docker.sock)" -v /var/run/docker.sock:/var/run/docker.sock
  -v "$PWD:/work" -w /work ghcr.io/bulkhead-labs/tailsuite@sha256:... init
  --template startup .`; `init`, `export`, headscale labs and `version`
  work, while the Tailscale engine's OpenTofu work needs a pinned `tofu`
  mounted or on `PATH`.
- **Pinned:** lab images and the distroless base by digest; cosign's
  download by version and SHA-256; tools through the locked flake.
- **OpenTofu** is fetched pinned and checksummed when it isn't installed.

The templates, `startup` and `wide-open`, live in the binary
(`internal/templates`). Not built yet: a public quick-start template
repository, generated from the same source on each release and never edited
by hand (M7, [#148](https://github.com/bulkhead-labs/tailsuite/issues/148)).
