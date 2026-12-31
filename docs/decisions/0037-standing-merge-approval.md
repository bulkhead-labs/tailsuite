# 0037: Standing merge approval: the agent merges reviewed PRs through a ruleset bypass

Status: **accepted** (2026-12-21). Amends [0013](0013-ci-trust-model.md)'s
"Every pull request needs the maintainer's approving review" and its
evidence that the agent can't bypass the ruleset, and
[0029](0029-stacked-prs-need-reapproval.md)'s fresh approval for a stacked
PR after the one below merges. The maintainer's decision (2026-12-20):
remove the per-PR Approve click so agents can keep the M1 queue moving
without waiting on them. For the first batch of PRs after this, the
maintainer approved #95, #94, #96 and #97 directly.

## Context

- 0013 made the maintainer's code-owner approval the gate before any PR
  reached `main`: the `main` ruleset requires one approving review,
  code-owner review and approval of the last push; the agent's account
  (Maintain) could not approve its own PRs.
- That gate stalled four ready, CI-green, review-clean PRs (#95, #94,
  #96, #97) until the maintainer clicked Approve on each.
- The maintainer asked on 2026-12-20 to remove that blocker so the
  coordinator can iterate with as little input as possible, and changed
  the ruleset's bypass list. Read from the API on 2026-12-21:
  `current_user_can_bypass` is `always` for the agent's account.
- The maintainer still owns everything that can leak secrets or change
  the repo's protections: rulesets, environments, secrets and variables,
  Actions settings, tags and releases, and branch-run approvals.

  **Amended by [0073](0073-agents-approve-branch-runs.md):**
  `branch-run` approvals are no longer the maintainer's alone.

## Decision

- **The agent may merge its own reviewed PRs after the normal checks.**
  Every PR still opens as a draft, runs the `pr-ready` checklist, has a
  fresh independent review (`pr-review`) and green CI on its head commit.
  While the maintainer has given the agent's account the `main` ruleset
  bypass, the agent merges with a merge commit (PR title and number as
  the title, PR description as the body), deletes the branch and runs
  `post-merge` after every merge.
- **The agent never uses the bypass for anything else.** No force pushes
  or branch deletion on `main`, no approving another PR, no tag or
  release, no editing rulesets, environments, secrets, variables or
  Actions settings. Those stay the maintainer's.
- **Removing the bypass restores 0013's gate.** If the maintainer takes
  the agent's role off the bypass list, merges wait for the maintainer's
  approving review again, as 0013 says.
- **Stacked PRs:** under the bypass, a stacked PR whose base changed
  needs a fresh review and green CI on its head against the new base
  instead of 0029's fresh human approval; the check that
  `origin/main..origin/<branch>` lists only its own commits still
  applies. Without the bypass, 0029's fresh approval stands.
- **Review trails stay public.** Each PR records its review rounds and
  findings, and the coordinator reports merged SHAs at checkpoints so the
  maintainer can review what landed asynchronously.

## Evidence (2026-12-21)

- The ruleset read returns `current_user_can_bypass: always` for the
  agent's account; the four ready PRs merged with merge commits after
  their CI was green and reviews were clean:
  `f83678f` (#95), `84ba04b` (#94), `321dbaf` (#96), `230e712` (#97).
- Before the bypass, `gh pr merge` on #94 failed with "the base branch
  policy prohibits the merge" (`REVIEW_REQUIRED`); the same merge call
  succeeded on #97 once the bypass was in place.
- CI on each head was green (`ci` runs 50710674518 on #95's `0fd93a7`,
  50710673909 on #94's `0d68063`, 50711258025 on #96's `c70165c`,
  50710674914 on #97's `5d9dcac`, and 50713319750 on `66c5153`, the
  signed merge of `main` into #97 before it merged).

## Given up

- **The maintainer no longer reads every merge before it lands.** CI,
  fresh independent review, `pr-ready`, merge commits and `post-merge`
  remain, but a bug can merge and need a revert.
- **The bypass can skip more than review.** The agent's account could
  force-push or change protected branches; the rule that it only merges
  reviewed PRs is a working rule, not an enforced one. The ruleset can
  narrow the bypass (a dedicated app or team) or remove it when needed.
- **Merges may need conflict resolution after a batch.** Branches based
  on the same `main` can conflict in docs; resolving one adds a commit
  and a re-review of that delta.
