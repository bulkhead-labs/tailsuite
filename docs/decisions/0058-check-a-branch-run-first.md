# 0058: Check a branch-run before asking for its approval

Status: **accepted** (2026-12-29). Settles #181. Amends
[0046](0046-journey-suite-and-ci-triggers.md): how a branch run is asked for,
and where the conditions its tests wait for are kept.

## Context

A `branch-run` costs the maintainer an approval, and can wait overnight for it.
#56 asked for four and needed one:

| Run | Commit | What happened |
|---|---|---|
| [52168535106](https://github.com/bulkhead-labs/tailsuite/actions/runs/52168535106) | `109c0da` | Cancelled after 72 minutes, never started: `main` had moved |
| [52177151670](https://github.com/bulkhead-labs/tailsuite/actions/runs/52177151670) | `7152c74` | Cancelled after 49 minutes, never started: `main` had moved |
| [52187447237](https://github.com/bulkhead-labs/tailsuite/actions/runs/52187447237) | `466e555` | Waited about 15 hours, then failed: the test waited for a UDP rule with a check that reads only TCP |
| [52328151568](https://github.com/bulkhead-labs/tailsuite/actions/runs/52328151568) | `279a53b` | Passed |

Tests with the `tailscale` build tag first run after the approval, so that is
when their own mistakes show.

## Decision

**A program asks for the run:** `go run ./cmd/tailsuite-branch-run <branch>`,
in a clean checkout of the branch's pushed commit.

- **It refuses, with the reason, unless:**
  - the commit contains `main` as GitHub has it now;
  - `ci` and `journey` passed on that exact commit, with every job;
  - `go vet -tags tailscale` passes;
  - no other run of `tailscale.yml` is unfinished.
- **What it can't read, or doesn't know, is a refusal.** It compares with the
  one good value, never with a list of bad ones.
- **Any unfinished run counts, nightlies included.** They share a concurrency
  group, and GitHub keeps one pending run in a group:
  [a newer one cancels it](https://docs.github.com/en/actions/concepts/workflows-and-actions/concurrency).
- **A failed run refuses even beside a newer success.** We don't retry flakes
  silently (0046). Re-running the failed one replaces its result. Skipped and
  cancelled runs say nothing either way.
- **It cancels its own run if it can't confirm it.** GitHub takes a branch and
  not a commit, so the branch can move between the check and the request. The
  program reads the new run by the ID GitHub returned, and cancels it unless it
  is on the commit that was checked and everything about the branch, `main` and
  other runs still holds. It cancels no other run.
- **It never approves.** The maintainer still reads and approves each run
  ([0013](0013-ci-trust-model.md)). The workflow, its environment and its
  secrets are as they were.

  **Amended by [0073](0073-agents-approve-branch-runs.md):** the program
  still never approves, but an agent may, on that record's terms.
- **It's Go and not `sh`**, because its input is GitHub's JSON. CI's shell has
  neither `gh` nor `jq`, so tests of a script would have to fake the parsing.
  Its tests use a GitHub in memory, and fail on any request they don't expect.

**What a `tailscale`-tagged test waits for is in a file without the tag**,
`internal/engine/tailscale/waits_test.go`.

- **Each condition has examples** of what meets it and what doesn't, with
  synthetic addresses and filters in the shape Tailscale compiles. Every pull
  request checks them.
- **A test holds them there.** `TestTaggedTestsWaitHere` reads every Go file
  with the tag, and fails on one that pauses in a loop, uses a ticker, or
  defines a condition of its own.

## Evidence (2026-12-29)

- **The check on tagged files** reports all five polling loops that
  `bare_grants_test.go` had before this change.
- **#56's mistake** fails the examples (`TestWaitsCatchATCPOnlyCheck`).
- **A run with skipped jobs is a `success`:**
  [52433323334](https://github.com/bulkhead-labs/tailsuite/actions/runs/52433323334)
  has two. So the program reads the jobs.
- **A push to a draft leaves a skipped `journey` beside the real one:** `706aab4`
  has both.
- **GitHub's `status` filter** answered a made-up status with no runs and no
  error, so the program compares statuses itself.
- **The run's ID in the answer** is
  [documented since 2026-02-19](https://github.blog/changelog/2026-02-19-workflow-dispatch-api-now-returns-run-ids/).
  Not tried yet: nobody may ask for a run only to test this. Without an ID the
  program says that the run may exist, and exits 1.

## Given up

- **`main` can still move while a run waits for its approval.** `109c0da` and
  `7152c74` contained `main` when they were asked for, so this wouldn't have
  saved them. Holding other merges meanwhile is a matter of scheduling.
- **Nobody is stopped from asking by hand.** That needs a change to the
  workflow.
- **It doesn't notice a branch that weakened `ci.yml` or `journey.yml`.** The
  maintainer reads workflows first (0013).

  **Amended by [0073](0073-agents-approve-branch-runs.md):** so does an agent
  that approves a run.
- **The check on tagged files reads code, not intent.** Polling hidden in a
  helper, or a wrong plain assertion, is left to review.
