# 0065: An `ssh` rule changes only logins

Status: **accepted** (2026-12-30). Built in #220, the first of three parts of
[#59](https://github.com/bulkhead-labs/tailsuite/issues/59). Amends
[0015](0015-test-file-labels-profiles.md): empty and repeated entries in the
policy's own tests; [0016](0016-engine-interface-capabilities.md),
[0026](0026-test-runner.md) and [0048](0048-matrix-run.md): what a change to an
`ssh` rule refuses; [0025](0025-headscale-engine.md) and
[0043](0043-tailscale-engine-and-cleanup.md): what each copy does with one;
[0063](0063-unreadable-is-never-nobody.md): more forms refuse a run; and
[0036](0036-intents-first-verdict-and-map.md): a cause code, `incomplete`.

## Context

No engine tries a login yet, so each is REFUSED. The `ssh` rules in a policy
still changed other results. On 2026-12-29, beside a plain TCP 22 test:

| `ssh` rule | What it did |
|---|---|
| **Tailscale's own default**: `autogroup:member` to `autogroup:self`, with a check | The Tailscale engine refused the whole run |
| A source of `*`, an address or a host | headscale rejected the policy, so the run ended with exit 3 |
| A check, or a `localpart:` login, between the test's devices | The test was REFUSED on the Tailscale engine |
| A `recorder` on such a rule | The test was REFUSED on both engines |
| `"action": "deny"` | Whatever the engine made of it |

Entries in the policy's `sshTests` went wrong too. One with a `null` list
vanished, `"accept": [null]` became a test of port 22 with no login, and a login
given twice stopped the suite, because two tests took one name.

## Decision

### An `ssh` rule opens no network path

**A change to an `ssh` rule in an engine's copy counts only for a test with a
login.** Plain tests, the matrix, the baseline checks and the diff are planned as
if the rule weren't there. A login the rule could be about is REFUSED, and the
reason names the rule.

**This rests on Tailscale's word for real Tailscale.** Its docs say that "the
tailnet policy file must contain rules permitting both network access and SSH
access" ([policy file][1], [Tailscale SSH][2], checked 2026-12-30). On headscale
0.29.6 it was measured (2026-12-29): two devices with only an `ssh` rule between
them got no answer from each other, and neither became the other's peer. **No run
on real Tailscale has shown it.** The third part of #59 has to, before any login
is called proven there.

**A login that gets in past a left-out rule is proof only if that rule accepts.**
Tailscale reads the rules that demand a check first. So a copy without one could
let in, through an accept rule, a login that the policy holds up.

### Rules that refuse the run

**An `ssh` rule that Tailscale's API is known to reject, or its docs rule out,
refuses the whole run on both engines, before a lab starts**, as an ACL's odd
action does (0063). Nobody has such a policy, so a lab would answer for one that
doesn't exist. The refusal names the place in the file and what to write.

| Form | Why |
|---|---|
| No `action`, or any but `accept` and `check`. `Accept` is one | Its API: "action must be specified", `"deny" is not a valid action` |
| No `users`, or an empty name or `*` among them | Its API: "users must be specified", `user "*" is not valid` |
| `""` in `acceptEnv` | Its API: "acceptEnv values cannot be empty" |
| A `checkPeriod` that's no time, negative or over 168 hours | Its API: `time: invalid duration "abc"`, "is above the max (168h)" |
| `localpart:*@*` in `users`, or any other `*` in its domain. The same of `user:*@*` in `src` | Its API: `* is not associated with this Tailnet`. It was asked about `localpart:*@*`, and gives that answer for any domain that isn't the tailnet's, in `src` too. No tailnet has a domain with a `*` |
| A host's name in `dst` | Its API: `invalid dst "srv"` |
| `*`, an address, a port, or a user who isn't the only source, in `dst` | The [policy file][1] page rules each of them out. Its API's answer isn't known |
| An IP set or a Service in `dst` | The [selectors][3] page says no to both. Its API's answer isn't known |
| `""` or a bare name in `dst` | No page gives one. Its API's answer isn't known |

headscale 0.29.6 rejects each of these too, but for the domain with a `*`.

- **A `null` where one of these belongs counts as an empty value.** Its API has
  said so of `"users": null`, and not been asked about the others.
- **A `checkPeriod` was only asked about in a rule with a check.** One with
  `accept` is held to the same limits, which are the docs' too.

**One form its API rejects isn't caught: a domain that isn't the tailnet's**, in
`localpart:*@<domain>` or `user:*@<domain>`. It takes the tailnet's own domain,
and not the same one in capitals. Nothing in a project says which domains are the
tailnet's, so such a policy runs. Only its logins could be wrong, and they're
REFUSED.

**What its API does save never refuses a run**, however odd: a space around an
action, an account or a name; no `src` or `dst`; a `checkPeriod` of 30 seconds,
though the docs' shortest is a minute; `tag:foo` as an account.

**An autogroup or a group as a destination doesn't either**, because Tailscale's
docs disagree with themselves and nobody has asked its API (pages read
2026-12-30):

| Page | What it allows in `dst` |
|---|---|
| [Policy file][1], under `src` | "yourself, a group, a tag, or an autogroup" |
| [Policy file][1], under `dst` | A tag, `autogroup:self`, or the one user who is the only source |
| [Tailscale SSH][2] | "a user, tag, or autogroup" |
| [Selectors][3] | A tag, `autogroup:self` and `autogroup:tagged`. No group, and no user |

headscale takes `autogroup:self`, `autogroup:tagged` and `autogroup:member`, and
rejects a group.

### Rules an engine's copy leaves out

Both control planes reject a whole policy over one `ssh` rule they don't take.
That would end a run over a rule that could change no network result. So **a copy
holds only the `ssh` rules its engine is sure to take**. Any other is left out
whole, the patch and its changes say so, and its logins are REFUSED.

| In an `ssh` rule | headscale's copy | The Tailscale engine's copy |
|---|---|---|
| A check, or a `checkPeriod` beside one | Kept | Left out: a tagged device can't be in check mode |
| A `localpart:` login | Kept | Left out: a tagged device has no login |
| `autogroup:member`, `self` or `tagged` | Kept, unless a tag would reach a user's device | Left out |
| A group as a destination | Left out: headscale rejects it | Left out: the docs disagree, above |
| A role, such as `autogroup:owner` | A source becomes the users who hold it. A destination is left out | Left out |
| `*`, an address, a host or `autogroup:danger-all` as a source | Left out | Left out: the Tailscale SSH page's list of sources has no `*`, address or host, and the selectors page says no to `autogroup:danger-all` |
| A group or tag the policy doesn't define, or a name nobody can read | Left out | Left out. A login nobody can read becomes a tag, as in a grant (0056) |
| A `checkPeriod` without a check, or an odd one its API isn't known to reject | Left out | Left out |

A kept rule isn't a login that's supported: both engines still refuse them all.

- **An `ssh` rule from the readiness marker's address** no longer refuses the run.
  The wait reads what the network rules let through.
- **The Tailscale copy doesn't define a tag that only an `ssh` rule or a test
  names.** Its API would refuse the copy for a name it doesn't take.

**These still refuse the run, whatever section they're in:** a key tailsuite
doesn't know or one written twice (0014), a section that is itself `null`, and,
on the Tailscale engine, a group the policy defines with nobody in it or with
another group in it (0043).

### The policy's own tests

**No entry in `tests` or `sshTests` vanishes, becomes another test or stops the
suite** for being `null`, empty or given twice.

- **One that asserts nothing is one UNKNOWN test**: `null`, `{}`, no destination,
  no list, or only empty lists. Its cause is `incomplete`, and the reason says
  what's missing. A list that is `null` is one such test too, and so is an empty
  or `null` login.
- **An empty or `null` name for a device is UNKNOWN as any name no device has**,
  with the cause `unresolved`: a source, or an entry in a list of destinations.
- **The same entry twice in one list is one test.** In two lists, such as `accept`
  and `deny`, it's two, and each has its list in its name: `…, in its deny`. Every
  other test that can be read keeps its name.
- **None of them excuses an open admin port.**

## Rejected

- **Refusing the run for every form the docs don't give.** Tailscale saves many of
  them, and a policy it saves should run.
- **Passing any `ssh` rule on to Tailscale's API, to let it decide**, as the plan
  for #59 had it for `*`, an address or a host. A "no" would end the run. The
  third part of #59 can ask it, and keep what it takes.
- **Leaving every `ssh` rule out of the copies until logins work.** The next part
  needs them there, and what a copy can't hold wouldn't show until then.

## Evidence

- **What Tailscale's API answers** is from 108 policies that headscale's authors
  sent it in April and May 2026, kept with their answers in
  [ssh_results](https://github.com/juanfont/headscale/tree/v0.29.6/hscontrol/policy/v2/testdata/ssh_results)
  (read 2026-12-30). tailsuite hasn't asked it itself. `internal/engine/sshforms`
  lists 130 rules, and says which its API is known to save.
- **All 108 were put through both engines' lowerings** (2026-12-30). Each of the
  24 it rejects over a form in the `ssh` section refuses the run, but for four that
  name a domain that isn't the tailnet's. No `ssh` rule it saves does. It rejects
  four more over the policy's other sections: a group inside a group (three), and a
  tag in Cyrillic in `tagOwners`.
- **headscale 0.29.6 was asked about each of them** (2026-12-30), with nothing else
  changed in the policy. It takes its copy of every rule that doesn't refuse the
  run. As they're written, it rejects 37 of the 41 that do, and takes the four with
  a `*` for a domain. Of those its copy leaves out it takes eight, which have a
  `null` or a name nobody can read. An integration test asks about the copies, and
  about each rule left out as one headscale doesn't take, on every pull request.
- **The same rules go through both engines' lowerings** and everything planned from
  them, in unit tests: the matrix, the baseline, the policy's own tests and the
  needs of every pair are what they are without the rule.

[1]: https://tailscale.com/docs/reference/syntax/policy-file
[2]: https://tailscale.com/docs/features/tailscale-ssh
[3]: https://tailscale.com/docs/reference/targets-and-selectors

## Consequences

- A policy with Tailscale's default `ssh` rule runs on the Tailscale engine. No lab
  on real Tailscale has run one yet.
- `internal/spellings` misspells what an `ssh` rule and an `sshTests` entry say. It
  can't show what a login depends on while both engines refuse them, so making
  `ssh` native fails it until `parts_ssh_test.go` says so.
- When an engine tries logins, a check or a `localpart:` rule that stays in its
  copy has to refuse the logins it's about. Nothing does that yet.
