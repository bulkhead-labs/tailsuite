# 0044: Exporting tofu and the round-trip check

Status: **accepted** (2026-12-21). Builds
[0014](0014-tailnet-model-and-project-layout.md)'s export and round-trip
sections for #10. Amends 0014 (the export details and compare projection),
[0030](0030-the-cli.md) (`tailsuite export tofu` is built, with its flags
and output) and [0032](0032-the-opentofu-module.md) (no change to the run
directory; an exported project's module and values are checked and copied
the same way). The "Runs in the user-journey suite" checkbox is wired by
[0046](0046-journey-suite-and-ci-triggers.md) (#13); the real Tailscale
proof remains with #110 and the nightly tier. Updated 2026-12-29 (#150):
that proof has run, through the user journey and not through the tagged
test (see [Evidence](#evidence-checked-2026-12-21-updated-2026-12-29)).

## Context

- **0004 and 0014 make the round trip the acceptance test:** export a
  project's model to `tofu/`, rebuild a fresh lab from it, and the same
  suite gives the same results. On the Tailscale engine, `tofu apply`
  applies the export from tailsuite's run directory (0043); on headscale,
  tailsuite reads the values back and applies them itself (0025).
- **#9 built the module, its allow-list, its values reader/editor and the
  run directory (0032).** What remained was the export command, a fresh
  project read-back, and a comparison that proves two runs agree on what
  was proven, not on prose.
- **0001 separates structural proof from real proof.** Per-PR tests can
  prove the export bytes, read-back, planning and comparison without Docker
  or credentials; a real headscale lab proves the rebuild without secrets;
  a real Tailscale lab needs the test organization's existing OAuth client
  and OpenTofu. This record keeps those tiers explicit.
- **The repo is public and the change needs no new secret, permission,
  workflow or engine change.** Samples and tests are synthetic.

## Decision

### The command and the files it writes

- **`tailsuite export tofu [--dir <source>] [--force] [<dest>]`**
  - `--dir` defaults to `.` and is the source project: the existing
    `projectProblem`/`project.Load` path checks it is complete and reports
    every problem as exit 3, naming the folder or file, as `up` and `test`
    do.
  - `<dest>` defaults to the source folder. It must already exist and be a
    directory (no implicit project creation), and need not contain
    `policy.hujson` or `lab.yaml`, so import (M5) can reuse the writer.
  - It writes exactly `dest/tofu/tailsuite.tf`, which is this release's
    shipped module (`tofu.Current().Module`), and
    `dest/tofu/tailnet.auto.tfvars`, both 0644 in a 0755 `tofu/`. It leaves
    no `.tailsuite/`, state, lock file or backups.
  - On success it prints
    `Wrote tofu/tailsuite.tf and tofu/tailnet.auto.tfvars to <dest> (N devices, M tagged).`
    where N is the model's devices and M is those with tags, and exits 0.
    Every refusal is exit 3 with nothing written.
- **Source of values: `project.Load(source).Tailnet`, the declared project
  model.** Not live lab state: `.tailsuite/lab.json` holds only the run
  plan, and `.tailsuite/model.json` isn't written either. M5 `import` will
  feed the same writer from an API or plan model.
- **`tailnet.auto.tfvars` sets only variables this release's `tailsuite.tf`
  declares** (in M1, `devices`), as literal HCL through the same
  `hclwrite` writer (`devicesTokens`) `project.SetDevices` uses:
  - tagged devices only, sorted by device name, and each device's tags
    sorted; untagged (user) devices are omitted, as in the template.
    **Amended by [0066](0066-tofus-list-says-which-routes-are-on.md):** a device with
    enabled routes is written too, tagged or not, with its routes;
  - with no tagged devices it writes `devices = {}`;
  - the first line is
    `# Written by tailsuite export from the tailnet model. The files are yours now.`
  - it doesn't write users, roles, origins/inferred fields, policy,
    listeners, profiles or tests: 0014 puts policy in `policy.hujson`
    (never re-encoded, comments and unknown keys kept), lab-only facts in
    `lab.yaml`, tailsuite's tests in `tests/`, and M1's module has no
    variables for users, DNS or settings;
  - `project.Load` validates tags (syntax and duplicates) before export
    writes, and `ExportTFVars` checks the same again for a model from
    another source;
  - no secrets: only device names and tags from the declared model.
- **Overwrite and atomicity.**
  - Export refuses (exit 3) if `tofu/tailsuite.tf` or
    `tofu/tailnet.auto.tfvars` exists and `--force` isn't given, naming the
    existing file(s) and suggesting `--force`.
  - It always refuses if `tofu/` contains any other entry (another HCL
    file, state, lock, directory, hidden file), with `--force` or without:
    export never touches a user's other files.
  - With `--force` it replaces only those two files.
  - Both files are built in a temporary directory under `dest`, checked with
    `tofu.CheckProject` there before `tofu/` is touched, then moved into
    place: the temporary directory is renamed to `tofu/` when it is absent
    or empty, or the two files are renamed over the targets when replacing.
    A failure before the move removes the temporary directory and leaves
    `tofu/` untouched.
  - The same source model exports identical bytes every time.

### The fresh project and how both engines read it back

- **Export owns only `tofu/`.** The round-trip project copy copies the
  source's non-tofu inputs byte-for-byte: `policy.hujson`, `lab.yaml`,
  `tests/`, and `.gitignore` if present; never `tofu/` or `.tailsuite/`.
  This keeps one copy of each fact (0014) and is M1's scope; a later import
  builds the whole project from an observed tailnet.
- **headscale:** `tailsuite test --dir fresh` loads `policy.hujson`,
  `lab.yaml` and the exported `tailnet.auto.tfvars` through
  `project.Load`/`ReadTFVars`, checks `tofu.CheckProject`, rebuilds
  `PlanEveryDevice` (tags now come from the export), lowers the copied
  policy and starts the lab. This is the existing path; no engine change.
  It proves export and read-back lose no tags, devices, users or policy,
  and that headscale applies the same plan and policy.
- **Tailscale:** `tailsuite test --dir fresh --engine tailscale` reaches
  `PrepareRun(fresh, …)`: it checks `fresh/tofu/`, copies the exported
  `tailsuite.tf` and `tailnet.auto.tfvars` into
  `.tailsuite/run-<id>/tofu/`, adds `lab.tf`, uses the shipped lock, the
  scrubbed environment and the throwaway tailnet's credentials, and runs
  `tofu init -lockfile=readonly` and `apply -auto-approve`, then tag
  verification and readiness. There is no engine or run-directory change:
  exported module and values are checked and copied the same way as any
  project's. The lab is rebuilt from the export through `tofu apply`.

### What "same results" compares

`runner.Compare(a, b *Run) []string` returns human-readable differences,
or nil, order-independent over tests, pairs, warnings and structured
refusals. It compares exactly:

- **the run:** `Engine`, `Version`, `Profile`, `Strict`, `Warnings`
  (sorted), each `Summary` count (`Pass`, `Fail`, `Unknown`, `Refused`,
  `Skipped`), and `Exit`;
- **each test by `Name`:** `Result`, `Cause`, `Skipped` and `SkippedBy`
  (`Flag`, `Value`);
- **each pair keyed by `(From, To, Probe)`:** `Result`, `Cause`, and
  `Refusals` as structured fields (`Engine`, `Capability`, `Rule`,
  `Change`), order-independent;
- **the matrix** ([0048](0048-matrix-run.md)): whether there is one, why it
  was skipped, and each cell's `State`, `Cause` and `Refusals`;
- **the headline** ([0050](0050-the-headline.md)): all of it, its sentences
  included.

It ignores prose `Reason`, probe `Outcome` and `Control`, half-level
detail (`Saw`, `Cause`, `Protocol`, `Issue`), display fields (source,
location, labels, expect, port, identity, side, comment, protocols),
timings, run IDs and marker ports: those explain a verdict or vary between
two valid labs, not what was proven. Comparing structured `Cause` and
`Refusals` still catches an UNKNOWN or REFUSED for a different reason,
which comparing only the summary would miss.

### Tests and proof tiers (0001)

- **Per-PR unit and structural tests (no Docker or credentials):**
  - `internal/tofu/export_test.go`: exported files and modes, clean
    `CheckProject`, `ReadTFVars` returning sorted tags, deterministic
    bytes, untagged devices omitted and `devices = {}`, invalid tags and
    duplicate names refused, missing or non-directory destination,
    existing targets refused and `--force` replacing only the two files,
    any other `tofu/` entry always refused, validation before touching
    `tofu/`, no temp or `.tailsuite/` left, source untouched when `dest`
    differs.
  - Structural read-back in the same file: source project → copy non-tofu
    inputs to a fresh folder → export → `project.Load(fresh)`; devices'
    names, users, tags, OS, version and IP, users, policy bytes,
    `PlanEveryDevice`, headscale `Lower` and the planned suite all equal;
    `CheckProject(fresh/tofu)` clean. `PrepareRun` on the exported project
    then copies the shipped module and values into a fresh run directory
    with `lab.tf` and the shipped lock file. This proves our writer,
    reader, planner, lowering and run-directory copy, not a real provider
    or control plane.
  - `internal/runner/compare_test.go`: identical and reordered runs agree;
    ignored prose and probe detail agree; every structured field and set
    (run fields, warnings, each summary count, exit, tests and pairs,
    result/cause/skippedBy, pair results/causes/refusals) reports a
    difference, with symmetric diffs and a non-vacuous base run.
  - `cmd/tailsuite/export_test.go`: CLI flags, errors, usage, exit codes,
    default and explicit destination, counts, `--force`, other entries
    refused and `-h`.
- **`-tags tofu`:** `TestTheExportedRunDirectoryValidates` runs
  `tofu.PrepareRun` on a fresh exported project and `tofu init
  -lockfile=readonly` plus `tofu validate` with the scrubbed environment.
  It needs OpenTofu on `PATH` and network for the provider.
- **Real headscale integration (`-tags integration && unix`):**
  `cmd/tailsuite/roundtrip_integration_test.go` builds the startup
  template, runs `tailsuite test --dir source --json` (baseline, its own
  lab, torn down), copies non-tofu inputs to a fresh folder, runs
  `tailsuite export tofu --dir source fresh`, runs `tailsuite test --dir
  fresh --json`, asserts `runner.Compare` is nil with a non-empty suite,
  and repeats the structural equality checks. It uses real Docker
  headscale, unique names and teardown, and no credentials.
- **Real Tailscale integration (`-tags tailscale && unix`):**
  `cmd/tailsuite/roundtrip_tailscale_test.go` runs the same sequence with
  `--engine tailscale`, using the existing `TAILSCALE_OAUTH_CLIENT_ID` and
  `TAILSCALE_OAUTH_CLIENT_SECRET`, `tofu` on `PATH` and the embedded node
  agent. It skips when credentials, OpenTofu or the agent are absent, and
  each run creates and tears down its own throwaway tailnet sequentially.
  No new secret or scope. This is the real credential acceptance proof;
  the credentialed run remains #110/nightly (#13). *Updated 2026-12-29
  (#150): no workflow runs this test. The journey step below is the real
  Tailscale proof; CI vets this file so it keeps compiling.*
- **#13 user-journey step (defined here, wired later; no workflow or
  secret changes in this PR):** after the existing `test` baseline on the
  initialized project, copy `policy.hujson`, `lab.yaml` and `tests/` to a
  fresh temporary folder; run `tailsuite export tofu --dir <project>
  <fresh>`; run `tailsuite test --dir <fresh> [--engine tailscale]
  --json`; compare the two JSON runs with `runner.Compare` (through a
  small journey Go helper or the integration tests against the built
  artifact). Headscale runs in the PR journey; Tailscale runs nightly with
  the existing credentials. #13 owns the workflow, its triggers and
  prerequisites (#2/#1). Until then the "Runs in the user-journey suite"
  checkbox stays unticked with the handoff note.

## Why

- **One writer, one style:** export and `project.SetDevices` share the
  literal `hclwrite` tokens, so tags written by export and edits read back
  identically and keep only values the module declares.
- **An allow-list before moving files:** a temporary directory validated
  with `CheckProject` means a bad module or values never half-replaces a
  project's `tofu/`, and refusing any other entry keeps the lab and
  production in step (0032).
- **Copying non-tofu inputs unchanged in the round trip** keeps the policy
  as the user's bytes (0014) and avoids inventing a second representation
  before M5 import exists.
- **No engine changes:** headscale already applies the values it reads and
  Tailscale already applies the project's checked module and values from
  its own run directory (0043). The round trip proves those paths rather
  than adding parallel ones.
- **Structured comparison:** two valid labs can differ in prose, positive
  control source, half detail or marker port while proving the same result;
  structured `Cause` and `Refusals` keep a different UNKNOWN/REFUSED reason
  visible.

## Evidence (checked 2026-12-21, updated 2026-12-29)

- Local unit and structural checks:
  `gofmt -l .` clean, `go build ./...`, `go vet ./...` and
  `go test ./...` pass, including `internal/tofu`, `internal/project`,
  `internal/runner` and `cmd/tailsuite`.
- Real headscale round trip:
  `go test -tags integration ./cmd/tailsuite/ -run
  TestExportTofuHeadscaleRoundTrip -v` passed in 21.11 s on local Docker
  26.1.5, with no containers or networks left after teardown.
- `-tags tailscale` compile/skip: `go test -tags tailscale
  ./cmd/tailsuite/` passes and `TestExportTofuTailscaleRoundTrip` skips
  without the test organization's credentials (`TAILSCALE_OAUTH_CLIENT_ID`
  / `TAILSCALE_OAUTH_CLIENT_SECRET`).
- **What is not proven here:** this development VM has no OpenTofu binary
  and no Tailscale test-organization credentials. The `-tags tofu`
  validation test compiles and awaits `nix develop`/CI with OpenTofu; the
  real Tailscale provider apply and round trip remain unrun until a
  credentialed `branch-run` approval or the nightly tier (#110/#13). The
  structural tests prove our export/read-back code and request shapes, not
  Tailscale's or OpenTofu's service.
- **Updated 2026-12-29 (#150): the round trip has run on real Tailscale.**
  The journey's `export_tofu_roundtrip` step does it with the built binary.
  Its `report.json` says engine `tailscale`, PASS, "ran 7 tests in fresh
  project, runner.Compare agreed" (3 passed, 2 UNKNOWN and 2 REFUSED on both
  sides) in the `branch-run`
  [51834494559](https://github.com/bulkhead-labs/tailsuite/actions/runs/51834494559)
  (2026-12-25) and the nightly
  [52526699626](https://github.com/bulkhead-labs/tailsuite/actions/runs/52526699626)
  (2026-12-29).
- **`TestExportTofuTailscaleRoundTrip` has never run with credentials.** It
  compiled when it was written (`fa08ae0`), and stopped compiling in the next
  commit (`f9c504c`), which removed its `runCmdCtx` helper as unused: lint
  didn't set the `tailscale` tag, and nothing vetted it. #150 puts the helper
  back, and CI now vets every build tag
  ([0018](0018-go-toolchain-flake-ci.md)).

## Alternatives

- **Generating `tofu/` on every run.** Rejected in 0014: users edit
  generated files and drift; export writes once.
- **Exporting the whole fresh project (policy, lab, tests).** M1 keeps
  each fact in its own file; copying inputs byte-for-byte is explicit
  round-trip scope. M5 import can later write all of it.
- **Reading live lab state or `.tailsuite/model.json`.** The project is the
  declared source of truth; lab state is only the plan and `model.json` is
  not written.
- **Comparing whole JSON or text.** Prose, control details, probe
  outcomes, timings and marker ports vary between valid runs; comparing
  only the summary loses why an UNKNOWN or REFUSED happened.
- **Overwriting `tofu/` or replacing a directory with other files.**
  `--force` replaces only the two export-owned files and never touches a
  user's other HCL or state.
- **A new workflow or secret for the Tailscale round trip.** The existing
  test-organization client and #13's tiers cover it; #10 changes none.

## Given up

- **Export owns only `tofu/`.** The round-trip fresh project needs its
  policy, lab and tests copied separately; a self-contained
  `export` of everything waits for import (M5).
- **M1 tfvars carries tags only.** Users, roles, DNS, settings and other
  module variables wait for their milestones.
- **`--force` discards edits to the two files with no backup.**
- **Comparison ignores prose and probe/control detail.** A changed reason
  with the same structured cause or refusal fields isn't a difference.
- **Two labs double integration time.** The headscale round trip ran in
  21 s locally; the Tailscale tier adds two sequential throwaway tailnets.
- **Source is the declared project model, not the live API** until M5.
- **Real Tailscale provider apply remains unproven on this VM** until the
  credentialed run (#110/nightly); the journey checkbox waits for #13.
  *Updated 2026-12-29 (#150): both are done, in the journey (Evidence). What
  stays given up is running the tagged test with credentials: it would cost
  two more throwaway tailnets to prove what the journey proves nightly.*

## Amends

- **[0014](0014-tailnet-model-and-project-layout.md):** `tailsuite export
  tofu` is built with the source, destination, overwrite and value rules
  above; the round trip's comparison projection is fixed here.
- **[0030](0030-the-cli.md):** `tailsuite export tofu` is built, with its
  flags, default destination, exit codes and output.
- **[0032](0032-the-opentofu-module.md):** the run directory is unchanged;
  an exported project's module and values are checked by `CheckProject`
  and copied into the run directory the same way as any project's.
