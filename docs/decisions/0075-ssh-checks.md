# 0075: An SSH check is proven by its demand

Status: **accepted** (2026-12-31). Built on headscale in
[#170](https://github.com/bulkhead-labs/tailsuite/issues/170). Amends
[0015](0015-test-file-labels-profiles.md), [0016](0016-engine-interface-capabilities.md),
[0026](0026-test-runner.md), [0036](0036-intents-first-verdict-and-map.md),
[0051](0051-the-diff.md), [0065](0065-ssh-rules-change-only-logins.md), [0067](0067-ssh-logins.md),
[0072](0072-members-and-their-own-devices.md) and [0074](0074-every-ssh-login.md): what a
demanded check is, and which logins run because of it.

## Context

An `ssh` rule with `"action": "check"` lets a login in once its user has signed in again.
Tailscale gives each new tailnet such a rule, for everybody's own devices. Until now every
login that one could be about was REFUSED (0067).

What a check does, on headscale 0.29.6 with Tailscale 1.102.5 (tried on 2026-12-31 on a
throwaway lab with synthetic devices, unless marked *read*, which is from the source of
those versions):

| Question | Answer |
|---|---|
| What does the device that logs in see? | `# Headscale SSH requires an additional check.`, a line with a link, and a closing line. Then nothing: a real `ssh` client waits until somebody stops it |
| Is that text like any other answer? | No. An accepted login, both refusals, a missing account and a dead route each gave something else |
| What if the control plane doesn't answer? | The server needs it for the text. The login connects, and then hears nothing |
| A rule with a check and an accept rule for one login? | The check wins. headscale sorts those rules first (*read*). Tailscale's [docs][1] say that it does too (read 2026-12-31) |
| A check as an account that isn't there? | The server looks for the account first. So a demanded check also shows that the account exists |
| Does it need an identity provider? | No. The lab has none |
| Can the lab remember an earlier check? | Only a completed one (*read*). Nothing in tailsuite completes one |
| Does `checkPeriod` matter? | Not for a first login: the default and `always` both asked |

[1]: https://tailscale.com/docs/reference/syntax/policy-file

## Decision

**What's proven is that the server asks.** The probe hangs up once it has read the demand,
and tailsuite never opens the link, keeps it or shows it.

### What a demanded check takes

All of this has to hold. Anything less is UNKNOWN, with the cause on the right:

| Needed | Else |
|---|---|
| The server's text starts with the exact first line above | `probe-error`, or `silent` when nothing came |
| The server's agent says that the address is its own | `other-peer`, or `probe-error` when it can't say |
| The SSH policy that the server holds is this run's, by its marker | `ssh-unreadable` |
| An `ssh` rule in the policy demands a check of this login, as it's written | `ssh-rules-differ` |
| When the run ends, the lab still holds this run's policy | `unproved` |

- **It's its own positive control**, as a refusal at the SSH rule is (0067): the server
  answered the very device that tried.
- **Other words about a check are no check.** The probe hangs up on them too, and doesn't
  quote them, since they may hold a link.
- **An accepted login now also needs that no rule demands a check of it**, as the rules are
  written. Else it's `ssh-rules-differ`. Otherwise an engine that lost a check would pass
  `expect: allow`.

### Judging

| `expect` | Accepted | Check demanded | Refused, and proven |
|---|---|---|---|
| `allow` | PASS | FAIL | FAIL |
| `check` | FAIL | PASS | FAIL |
| `deny` | FAIL | FAIL | PASS |

- **`deny` fails.** The server didn't refuse: whoever signs in may get in. Tailscale's docs
  describe `deny` in `sshTests` as "under any circumstances".
- **`accept` in the policy's `sshTests` fails too**, as 0015 has it. The docs say "without
  requiring an additional check". headscale's own evaluator takes a check there.

### In the table of every login

`check` is a fifth state, with a count and a group of its own. No sentence counts it as
accepted or as refused. The headline always says when it was asked of `root`.

### In the diff

Whoever is asked for a check may get in once they sign in. So:

| Base | Now | Result |
|---|---|---|
| Refused | Check | **Opens**, and the line says that it now asks for a check |
| Check | Refused | **Closes**, and the line says that it asked for one |
| Check | Accepted | **Check dropped** |
| Accepted | Check | **Check added** |
| Check | Check | Unchanged |

- **A dropped or an added check neither opens nor closes**: there's a way in on both sides.
  Each has a line and a count of its own, and is in none of the other counts.
- **A dropped check lets more in, so it's treated as what opens is.** It's in the job page's
  title, and a page that's cut keeps its line.

### Which logins still can't run

- **On the Tailscale engine, all of them**: "an SSH access rule from a tagged device cannot
  be in check mode", and its devices all have tags (0016). A test with `expect: check` is
  REFUSED there, and so is a login that a rule with a check could be about.
- **On headscale**, those that a rule could be about which 0067 refuses for another reason,
  such as a `localpart:` login, or that headscale's copy leaves out (0065).

### The lab's headscale keeps at most 128 sign-ins waiting

**A server holds each check that it asked for**, for up to 30 minutes (*read*), though the
probe has hung up. In a lab that stays up, each run would add to them. After 800 logins on
one server, 100 every 4 s:

| Logins | Held at the end | The agent's memory, before and after |
|---|---|---|
| With a check, headscale as it comes | 573 | 17 and 99 MB |
| With a check, and `register_cache_max_entries: 128` | 128, and never more | 19 and 79 MB |
| Accepted, for comparison | 0 | 17 and 64 MB |

So the lab sets that limit. All 800 were still asked. It's twice the 64 logins that the
table tries at once. Devices join with a key, and join as before.

## Rejected

- **A dropped check as "opens".** The login had a way in before, so the count of what opens
  would no longer say who gets in that couldn't.
- **Completing the check in the lab.** headscale's administrator can approve one. That
  shows what headscale does with an approval, and nothing about the user's identity
  provider, which is what the real check asks.
- **A check as a kind of accept, or of deny.** The first hides that someone has to sign in,
  and the second hides a way in (0015).
- **Any text that speaks of a check.** That did while it proved nothing. Now it makes a
  PASS, so it has to be the text that was seen.
- **Leaving the pile of held checks to the 30 minutes.** A page that runs the tests a few
  times would fill a small container.

## Given up

- **What comes after the sign-in.** No result says that the login would then get in.
- **Whether a real user is asked today.** Someone who signed in within the `checkPeriod`
  isn't asked again. The lab shows a first login.
- **Tailscale's own control plane.** No check was tried there, and none can be without
  real users (#21).

## Evidence

On headscale 0.29.6 with Tailscale 1.102.5, on synthetic policies.

- **`TestLogins`**: `expect: check` passes for a login as `ops`, and `allow` and `deny` fail
  for it. The same laptop gets in to the same server as `root` and as `admin` with no check,
  and `expect: check` fails for both, and for a login that's refused.
- **`TestEachCheckCanFail`**: with an accept rule in the lab in place of the check, and the
  plan unchanged, nothing passes or fails. Nor does it the other way round.
- **`TestACheckNeedsTheControlPlane`**: with headscale paused, the check is UNKNOWN and
  `root` still gets in.
- **`TestChecksDontPileUp`**: 300 checks on one server, 100 at a time, were all demanded, and
  at most 128 were held after them.
- **The whole table** (`TestTheLoginTable`): 11 accepted, 2 checks and 131 refused, twice on
  one lab.
- **Tailscale's default rule** (`TestTailscalesDefaultSSHRule`): each person is asked for a
  check on their own other device, as `deploy` and as `root`, and refused on somebody else's.
- **Each piece of evidence, broken on its own** on a scripted lab
  (`TestACheckNeedsItsEvidence`): UNKNOWN, whatever the test expects.
- **A diff on two labs** (`TestDiff/logins`): an account that goes from refused to a check
  opens, and one whose rule goes from a check to an accept loses its check.
- **The diff's title never rounds up** (`TestDiffLoginTitleNeverRoundsUp`): 65,792 mixes of
  logins on two sides, a check among their states, give the right six numbers.
- **The Tailscale engine refuses each check** (`TestTailscaleRefusesEveryCheck`).
