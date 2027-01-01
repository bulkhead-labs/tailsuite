# 0064: Integration tests in six jobs

Status: **accepted** (2026-12-30). Settles #207. Amends
[0046](0046-journey-suite-and-ci-triggers.md): one Integration job becomes six.

## Context

The Integration job in `journey.yml` ran every package one at a time. It took 7
minutes on 2026-12-28 and 14 minutes a day later
([#207](https://github.com/bulkhead-labs/tailsuite/issues/207)), and M3 adds more
labs to it. On 2026-12-30 it took 15:39 on `e736a7a`, while the other three jobs
took 2:18 to 4:40
([52682096203](https://github.com/bulkhead-labs/tailsuite/actions/runs/52682096203)).

- **Three packages were most of it** in that run: `cmd/tailsuite` 338 s,
  `internal/runner` 300 s and `internal/engine/headscale` 157 s.
- **Go stops a package's tests after 10 minutes** unless told otherwise, and
  nothing in the workflow said so. `cmd/tailsuite` was past half of that.
- **Packages run one at a time (`-p 1`)** because some tests list every lab on
  the Docker engine (0046). Each GitHub runner has its own engine, so that
  doesn't stop packages from running on different runners.

## Decision

**Six jobs from one matrix**, side by side, each on its own runner:

| Job | Runs |
|---|---|
| `Integration (cli-1)` | The two slowest tests of `cmd/tailsuite`, by name |
| `Integration (cli-2)` | Every other test of `cmd/tailsuite` |
| `Integration (runner-1)` | The seven slowest tests of `internal/runner`, by name, and since 2026-12-31 (#255) `TestLANsWithAnExitNode` |
| `Integration (runner-2)` | Every other test of `internal/runner` |
| `Integration (headscale)` | `internal/engine/headscale` |
| `Integration (rest)` | Every other package |

**Seven jobs since 2026-12-31**, by the rule under the limits below. The tests
of `internal/engine/headscale` took 389 s in
[53028860633](https://github.com/bulkhead-labs/tailsuite/actions/runs/53028860633),
so that package has two parts now, and a push to a ready pull request starts ten
`journey` jobs:

- `Integration (headscale-1)` runs its three slowest tests, by name: 226 s in
  that run.
- `Integration (headscale-2)` runs every other test of it: 163 s. It's the
  shorter one because new tests run there.

**`TestMembers` is in `runner-1` since 2026-12-31**, by the same rule: in
[53067911900](https://github.com/bulkhead-labs/tailsuite/actions/runs/53067911900)
the tests of `runner-2` took 311 s, and those of `runner-1` 263 s. `TestMembers`
was 24 s of it. Both are near 5 minutes now, so the next slow test there needs a
third part.

**[`scripts/integration.sh`](../../scripts/integration.sh) says what each one
runs.** The workflow has only the parts' names and the time limit.

- **The two halves of a package use one pattern**, one with `-run` and one with
  `-skip`, so they're exact opposites. It's a list of whole names with no `/`,
  so a test's subtests stay together.
- **A new test runs in its package's part**, the second half if there are two,
  **and a new package in `rest`**, with no edit.
- **It fails if a package with test files ran no test, or if no package has test
  files.** `go test` calls both a success.
- **`-v` is new.** The log names each test that passed or was skipped, so it
  shows what ran.

**A test holds it there:** `scripts/integration_test.go`. It has no build tag, so
it runs on every push to a pull request, drafts included. It needs no Docker.

- **Every test that `-tags integration` builds must be in exactly one part**, and
  so must every fuzz test's seeds and every example with output. It asks the
  script what each part in the workflow runs, and reads the functions from the
  files that `go list -tags integration` gives. It names any that is in no part or
  in two.
- **Each name in a pattern must be a test that exists.**
- **`journey.yml` may not switch a part off, or hide that it failed.** The test
  holds the workflow's `on` and the job's name, `if:`, runner, actions with their
  versions, and command to what they are now. A setting it doesn't know fails it,
  such as `continue-on-error`, `exclude` or another variable. It lets
  the values of `permissions`, `concurrency`, `fail-fast` and
  `persist-credentials`, the job's time limit, and the names of the workflow and
  the steps change, since none can turn a failure green.
- **The script must pass a failure on.** The test runs it with one package that
  fails and one that passes, and wants exit 1.
- **It doesn't read** the workflow's other jobs, `flake.nix`, the variables that
  the script sets, or what the script does to the arguments after `--list` prints
  them. So it can miss a `GOFLAGS` in the script that skips tests.

**The limits:**

- **10 minutes for a package's tests**, as `-timeout 10m` in the workflow.
- **15 minutes for a job**, where it was 25, so Go's limit comes first and says
  which test hung.

**When a package's tests pass 5 minutes in a job**, move names from its second
half to its first, in the script. If both are full, add a part to the script and
to the matrix.

**What stays:** which tests must pass, when `journey` runs, `-count=1`, `-p 1`, no
retries, no secrets, no environment, no caches, `contents: read` and the pinned
actions.

## Evidence (2026-12-30)

The first run by hand on the branch,
[52687891389](https://github.com/bulkhead-labs/tailsuite/actions/runs/52687891389)
on `cc76baf`, passed in **4:45 from start to finish**:

| Job | Whole job | Its tests |
|---|---|---|
| `Integration (cli-1)` | 4:30 | 197 s |
| `Integration (cli-2)` | 3:22 | 140 s |
| `Integration (runner-1)` | 3:43 | 164 s |
| `Integration (runner-2)` | 3:35 | 141 s |
| `Integration (headscale)` | 3:43 | 160 s |
| `Integration (rest)` | 2:42 | 71 s |
| `GitHub Action` | 4:41 | |
| `User journey` | 4:16 | |
| `UI smoke` | 2:18 | |

- **Every test that ran before still runs.** `go test -list` gives 645 tests in
  28 packages on `36ad25b`. The six logs name the same 645, each once, and the
  three this change adds.
- **One was skipped, as before:** `TestUpRefusesWithoutTheAgent`, which needs a
  build without the node agent. The integration tests are built with it.
- **The logs hold no keys**, and the only email addresses in them are at
  `example.com`.
- **The check fails for each of these mistakes.**
  - **Made by hand, in a copy of this repo:** a part left out or mistyped, no parts
    at all, a wrong name or form in a pattern, a test in two parts, a package taken
    out of `rest`, and a script that loses a failure. In `journey.yml`: `exclude`,
    `continue-on-error` on the job, another `if:` for it, and no `-timeout`.
  - **Made by the check's own tests, on a made-up module:** most of those, and more
    changes to `journey.yml`, such as a filter on paths, another runner, another
    action or version, and another variable.

## Alternatives

- **One job per package.** `cmd/tailsuite` alone would still be past half of the
  10 minutes.
- **`internal/engine/headscale` in `rest`.** M3 adds labs to both.
- **Every package listed in the workflow.** Each new package would need a workflow
  change, and two pull requests would conflict on the list.
- **A first job that works out the matrix.** Another setup before any test starts,
  to save one word per new part.
- **Tests split by a hash or by recorded times.** Nobody can read what a job runs,
  and tests move between jobs.
- **`t.Parallel` in one job.** Tests that list every lab on the engine would see
  each other's.

## What we give up

- **More runners.** A push to a ready pull request starts ten `journey` jobs, not
  four (nine until 2026-12-31). If too many are busy, jobs wait.
- **Setup six more times**, five until 2026-12-31. In the run above, 57 to 73 s passed in each job before its
  first test started.
- **Longer logs**, from `-v`: 8,857 lines in the six, 4,247 of them in `rest`.
- **One name to look for.** The run is green only when all seven are.
