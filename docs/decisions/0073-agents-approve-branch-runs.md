# 0073: An agent may approve a branch-run that passed review and CI

Status: **accepted** (2026-12-31). Settles #251. Amends
[0013](0013-ci-trust-model.md), [0037](0037-standing-merge-approval.md),
[0046](0046-journey-suite-and-ci-triggers.md) and
[0058](0058-check-a-branch-run-first.md): the maintainer is no longer the only
one who approves a `branch-run`. Amends [0028](0028-review-tiers.md): a commit
to be run also earns a review round when the approval still needs one.

## Context

- Tests on real Tailscale run on a branch only in `branch-run`, and each run
  waited for the maintainer. 0058 has one that waited about 15 hours.
- 0037 lets the agent's account merge a pull request that passed review and CI,
  but it couldn't approve the run that such a pull request may need first.

## Decision

The maintainer's, on 2026-12-31. An agent may approve a `branch-run` of
`tailscale.yml` only when all of these hold for **the run's own commit**
(`headSha`, not the branch's tip):

- an independent review of that exact commit found nothing blocking;
- `ci` and `journey` passed on it;
- the agent has read its diff against `main`, workflows first.

Nothing else changes. Agents still never approve `release`, a fork's workflow run
or a pull request, and never change environments, secrets, rulesets or Actions
settings. The maintainer can still approve or reject any run.

Some cases that these terms don't name stay the maintainer's: a fork's commits on
a branch here, a commit whose run they rejected or that contains such a commit,
and a pull request when they rejected a run from its branch, or their review asks
for changes on it. A rejected run or such a review of one below it counts too.

These are written rules. GitHub doesn't enforce them.

[The process](../process.md#approving-a-branch-run) says how each one is checked,
and is the place to change that.

## Evidence (2026-12-31)

- **The maintainer's words,** asked in a decision thread whether to allow it on
  these terms: "do it. I also updated you as approver on that environment"
  ([#251](https://github.com/bulkhead-labs/tailsuite/issues/251)).
- **Who may approve,** from `GET /repos/bulkhead-labs/tailsuite/environments`:
  `branch-run` has `abdulrabbani00` and `agent-ar-00`, and `release` has
  `abdulrabbani00` only. "Prevent self-review" is off on both. The answer doesn't
  say when the reviewers changed.
- **The agent's account couldn't have added itself:** it has Maintain and not
  Admin (`GET /repos/bulkhead-labs/tailsuite`).
- **How to approve:** GitHub documents
  [`POST …/actions/runs/{run_id}/pending_deployments`](https://docs.github.com/en/rest/actions/workflow-runs#review-pending-deployments-for-a-workflow-run)
  with `environment_ids`, `state` and `comment`, for required reviewers. A
  fine-grained token needs
  ["Deployments: write"](https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens#repository-permissions-for-deployments).
- **Not known: whether the agent's token has it.** 0013's list of its permissions
  doesn't. GitHub answers `current_user_can_approve: true` for a waiting run, but
  what that says about the token isn't documented. The first run that meets the
  terms will show it.
- **A run that's started again waits for a new approval:** the second attempt of
  release run
  [51842885530](https://github.com/bulkhead-labs/tailsuite/actions/runs/51842885530)
  was created at 19:00:58 on 2026-12-26, and its `release` job started at
  19:20:32.

## Given up

- **The maintainer is no longer a required step before a branch's code gets the
  test organization's OAuth client.** `branch-run` serves any branch. An agent
  steered by something it read could push a branch that leaks the client and
  approve the run itself. Replacing the client in the test organization ends that
  access.
- **One account asks for the run, posts the review and approves.** GitHub can't
  tell those apart, and only the written rules keep them so.
- **More review rounds.** A fix or a merge of `main` after a clean round needs
  another before an agent may approve.
