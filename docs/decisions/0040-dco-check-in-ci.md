# 0040: DCO sign-off checked in CI on pull requests

Status: **accepted** (2026-12-21). Enforces #14. Adds a job to the CI in
[0018](0018-go-toolchain-flake-ci.md); enforces the DCO of
[0006](0006-apache-2-dco-open-core.md) as
[0024](0024-merge-commits.md) describes it.

## Context

- Every commit is signed off under the Developer Certificate of Origin
  (`git commit -s`, [0006](0006-apache-2-dco-open-core.md)), and
  [CLAUDE.md](../../CLAUDE.md) rule 7 makes branch merge commits signed off
  too. `pr-ready` checks it by hand, and a reviewer sees it, but CI didn't
  fail a pull request whose commits lacked a `Signed-off-by` trailer.
- Issue #14's "Done when" asked for a check that fails a PR whose commits
  lack `Signed-off-by`, and said "The squash-merge commit keeps the
  sign-offs". [0024](0024-merge-commits.md) has since changed merges from
  squash to merge commits: every branch commit reaches `main` as it is,
  with its own sign-off, and only the merge commit GitHub makes is exempt.
  There is no squash path to add.

## Decision

- **`ci.yml`'s `DCO sign-off` job checks every commit in a pull request's
  range**, `pull_request.base.sha..pull_request.head.sha`, on every push to
  a PR. It requires a `Signed-off-by: Name <email>` trailer in each
  commit's trailer block; the key is matched case-insensitively. It
  requires presence only, not that the sign-off matches the author or
  committer address; the identity check stays in `pr-ready`
  ([0024](0024-merge-commits.md)).
- **Branch merge commits are checked like any other commit.** GitHub's
  synthetic merge commit is not in `base..head`; only it is exempt.
- **No `if:` skips the job.** On `push` to `main` and `workflow_dispatch`
  there is no PR range, so the job says so and succeeds; a skipped twin
  can never report a successful required check (the lesson in
  [0018](0018-go-toolchain-flake-ci.md)).
- **Inline bash in the workflow, no new action.** The job checks out the PR
  with the same pinned `actions/checkout` as the other jobs,
  `fetch-depth: 0` and `persist-credentials: false`, and runs only `git`
  reads; it executes no code from the pull request. Base and head SHAs and
  the event name arrive through environment variables, never interpolated
  into `run:`. The job has `contents: read`, no secrets and no environment.
- **A failure names each offending commit's full SHA and subject** on
  stderr, says how many commits failed, and exits 1. It never prints
  commit bodies. If the base or head commit is missing from the checkout,
  it fails rather than passing an unproven check.
- **Fix:** `git commit --amend -s`, or rebase the branch with sign-off, and
  push. The error points at `CONTRIBUTING.md`.

## Why

- **The rule was already written; CI now enforces it** before a reviewer
  has to check every commit by hand.
- **PR range, not the merge ref:** checking `base..head` matches the
  commits the PR brings, works for fork PRs and stacked PRs, and leaves
  out GitHub's exempt merge commit.
- **No third-party DCO app or action:** it needs no secrets, no new
  pinned dependency, and no GitHub App, and the rules stay in the repo's
  reviewed workflow.
- **Reconciling #14's squash wording:** with [0024](0024-merge-commits.md),
  PRs merge with merge commits and squash is off. Every branch commit
  keeps its sign-off on `main`, so the sign-off guarantee holds without a
  squash path.

## Evidence (checked 2026-12-21)

- **Synthetic local git repositories**, running the workflow's extracted
  script with `EVENT_NAME`, `BASE_SHA` and `HEAD_SHA`, 22 cases passed:
  - a signed commit passes; an unsigned commit fails, naming its SHA and
    subject;
  - several commits with one unsigned commit fails and names only that
    one;
  - a branch merge commit signed with `git merge --signoff` passes, and an
    unsigned one fails;
  - a sign-off in an earlier paragraph or mixed with prose in the last
    paragraph fails; a sign-off among other trailers passes; lowercase
    `signed-off-by:` passes;
  - malformed trailers fail: missing name, missing email, no angle
    brackets, missing `@`;
  - a fork-like range ignores unsigned base history and a synthetic
    merge commit outside `base..head`, and catches an unsigned head commit;
  - a non-PR event succeeds without checking; an empty base/head or
    missing commit fails; an empty range passes.
- **Workflow parse:** `ci.yml` parsed as YAML with the expected jobs,
  `contents: read` and the pinned checkout SHA.

## Alternatives

- **The DCO GitHub App or a third-party DCO action.** One more external
  dependency and pin; not needed for a `git rev-list` loop.
- **Check on `push` to `main` too.** The merge commit GitHub makes is not
  signed off and is exempt, and every other commit was checked on its PR.
- **Gate the job with `if: github.event_name == 'pull_request'`.** A
  skipped job reports success; running it on other events and saying there
  is no range keeps the check visible and honest.
- **Check the author's address matches the sign-off.** A sign-off can
  legitimately carry a different address; the identity rule lives in
  `pr-ready` ([0024](0024-merge-commits.md)).

## Given up

- **A malformed or quoted commit message can fail** even if a human
  considers it signed off: the trailer has to be in the final paragraph
  as `Signed-off-by: Name <email>`.
- **Contributors must rewrite unsigned commits** (`git commit --amend -s`
  or a signed-off rebase) before the check turns green.
- **The check doesn't verify the sign-off matches the author.** It only
  checks presence and shape, as #14 asked.
