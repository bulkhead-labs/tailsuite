# 0059: What M3 covers, and what moved out of it

Status: **accepted** (2026-12-29). Settles #168. Amends, only in what's planned
and when, [0014](0014-tailnet-model-and-project-layout.md),
[0016](0016-engine-interface-capabilities.md) and
[0043](0043-tailscale-engine-and-cleanup.md). Amends
[0057](0057-docs-two-prs-can-change.md): how a table is amended.

## Context

The maintainer approved
[a brief for M3](https://github.com/bulkhead-labs/tailsuite/issues/167#issuecomment-8141223654)
on [2026-12-28](https://github.com/bulkhead-labs/tailsuite/issues/167#issuecomment-8153223235).
It moved work into and out of the milestone. The plan, three records and the
engines' own messages still promised the old one.

## Decision

**Nothing an engine refuses changes here.** Everything below that isn't built
stays REFUSED until the pull request that builds and proves it.

**Into M3, from M4:** `autogroup:member` and `autogroup:self`, on headscale only
(#169). Tailscale's default SSH rule lets members log in to their own devices,
with a check, and it's written with these two. Without them, SSH results would
be REFUSED for everyone who kept that rule. On the Tailscale engine they stay
refused, because its throwaway tailnets have no human users.

**Out of M3:**

| What | Now | Why |
|---|---|---|
| SSH session recording | Not planned, on either engine | Tailscale has deprecated it, and headscale never had it |
| Random policies compared across the engines (#42) | M4 | A fixed set of policies (#176) gives scorecard #1 its count of divergences. Generating and shrinking random ones is a bigger job, and more useful once users and posture are there |
| The hard cases of rewriting users as tags (#21) | M4 | M4 is the milestone for users |
| headscale under OpenTofu (#20) | M4 | It's decided after scorecard #1, as [0004](0004-opentofu-owns-config.md) says |
| `via` (#178) | M4 | Fewer policies use it |
| `git` in the container image (#160) | M7 | Without it `diff` says why it can't run, and the released binary runs it wherever `git` is installed |

**Node attributes other than Funnel have no milestone.** The Tailscale engine's
table said M3, but no M3 issue builds them.

**Exit nodes on the Tailscale engine depend on a test** (#172). Its nodes can
reach the real internet, so a test must first show that the exit node forwards
only to the lab's stand-in internet. If it can't, they stay refused there.

**Amended by [0071](0071-exit-nodes-and-a-stand-in-internet.md):** that test and
Tailscale's half are [#249](https://github.com/bulkhead-labs/tailsuite/issues/249). #172 is
headscale's.

**A table in a record is amended in its cells**, marked `**amended by NNNN**` in
the row. [0057](0057-docs-two-prs-can-change.md)'s note after the passage can't
go between two rows, and notes after the table would all land in one place and
conflict.

## Evidence (checked 2026-12-29)

- **Session recording:** [Tailscale's page](https://tailscale.com/docs/features/tailscale-ssh/tailscale-ssh-session-recording)
  calls it deprecated. Tailscale "no longer offers Tailscale SSH session
  recording through `tsrecorder`", and support for existing users "is scheduled
  to end on August 2027".
- **The two autogroups:** [headscale 0.29.6's policy docs](https://github.com/juanfont/headscale/blob/v0.29.6/docs/ref/policy.md)
  describe both, with a grant and an SSH rule that use them. That's what its docs
  say. tailsuite hasn't tried them with traffic; #169 does.

## Alternatives

- **Leave the two autogroups in M4.** M3 would be one pull request smaller, and
  miss the most common SSH setup.
- **Keep recording for people who still have it.** It would be built for a
  feature that new users can't get, and that ends in 2027.
- **Keep all of #42 in M3.** The scorecard would wait for a generator it doesn't
  need.

## Given up

- **A policy that asks for recording** keeps its SSH rule's tests REFUSED, with
  no milestone that changes that.
- **`via` and the hard cases of users** stay REFUSED for a milestone longer.
- **Scorecard #1 counts divergences on policies we chose.** Random ones, which
  can find a divergence nobody thought of, come in M4.
