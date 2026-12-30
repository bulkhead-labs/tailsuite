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
them got no answer from each other, and neither became the other's peer. So it was with
the Tailscale engine's own copy of a policy, on headscale (2026-12-30). **No run on
real Tailscale has shown it**
([0067](0067-ssh-logins.md#not-yet-shown-on-real-tailscale)).

**A login that gets in past a left-out rule is proof only if that rule accepts.**
Tailscale reads the rules that demand a check first. So a copy without one could
let in, through an accept rule, a login that the policy holds up.

### Rules that refuse the run

**An `ssh` rule with a form in this table of refusals refuses the whole run on both
engines, before a lab starts**, as an ACL's odd action does (0063). Tailscale's API
is known to reject the form, or it's a destination that its docs don't allow, so a
lab could answer for a policy that no tailnet has. The last row is tailsuite's own.
The refusal names the place in the file and what to write.

**The table is the whole list of forms.** What refuses a run in any section does here
too: a key that tailsuite doesn't know or that's written twice, and a section that's
`null`. A value of the wrong type, such as `"users": "root"`, stops the run earlier,
as a policy that can't be read. Tailscale's API or docs say no to some other forms
too. Those run, and what's known of them is below the table, with the reasons.

| Form | Why |
|---|---|
| No `action`, or any but `accept` and `check`. `Accept` is one | Its API: "action must be specified", `"deny" is not a valid action` |
| No `users`, or an empty name or `*` among them | Its API: "users must be specified", `user "*" is not valid` |
| `""` in `acceptEnv` | Its API: "acceptEnv values cannot be empty" |
| A `checkPeriod` that's no time, such as `abc`, or is negative or over 168 hours | Its API: `time: invalid duration "abc"`, "is above the max (168h)" |
| `localpart:*@*` in `users`, or any other `*` in its domain. The same of `user:*@*` in `src` | Its API: `* is not associated with this Tailnet`. It was asked about `localpart:*@*`, and gives that answer for any domain that isn't the tailnet's, in `src` too. No tailnet has a domain with a `*` |
| A host's name in `dst` | Its API: `invalid dst "srv"` |
| `*`, an address, a port, or a user beside any other source, in `dst` | The [policy file][1] page rules each of them out. Its API's answer isn't known |
| An IP set or a Service in `dst` | The [selectors][3] page says no to both. Its API's answer isn't known |
| `""`, or a name of any other kind, such as a bare one, in `dst` | No page allows one. Its API's answer isn't known |
| A name in `users` that starts with `tailsuite-marker-` (**added by 0067**) | Tailscale has nothing against it. tailsuite marks each policy it applies with such a name, to tell when an SSH server holds it, and a rule with one could pass for the mark |

headscale 0.29.6 rejects each of these too, but for the domain with a `*` and
tailsuite's own names.

- **A `null` where one of these belongs counts as an empty value.** Its API has
  said so of `"users": null`, and not been asked about the others.
- **A `checkPeriod` was only asked about in a rule with a check.** One with
  `accept` is held to the same limits, which are the docs' too.

**One form its API is known to reject isn't caught: a domain that isn't the
tailnet's**, in `localpart:*@<domain>` or `user:*@<domain>`. It takes the tailnet's
own domain, and not the same one in capitals. Nothing in a project says which
domains are the tailnet's, so such a policy runs. Only its logins could be wrong,
and they're REFUSED.

**No form its API is known to save refuses the run**, however odd: a space around an
action, an account or a name; no `src` or `dst`; a `checkPeriod` of 30 seconds,
though the docs' shortest is a minute; `tag:foo` as an account.

**An autogroup or a group as a destination, with no port, doesn't either**, because
Tailscale's docs disagree with themselves. Its API was asked only about
`autogroup:self`, which it saves (pages read 2026-12-30):

| Page | What it allows in `dst` |
|---|---|
| [Policy file][1], under `src` | "yourself, a group, a tag, or an autogroup" |
| [Policy file][1], under `dst` | A tag, `autogroup:self`, or the one user who is the only source |
| [Tailscale SSH][2] | "a user, tag, or autogroup" |
| [Selectors][3] | A tag, `autogroup:self` and `autogroup:tagged`. No group, and no user |

headscale takes `autogroup:self`, `autogroup:tagged` and `autogroup:member`, and
rejects a group.

**Nor do these sources, though the docs rule each of them out** (pages read
2026-12-30). Both copies leave such a rule out, and only its logins are REFUSED:

| Source | What the docs say |
|---|---|
| `*` | [Tailscale SSH][2], under `src`: "This cannot be a bare wildcard *" |
| An address, a host, an IP set, a Service, or `autogroup:danger-all`, `internet`, `shared` or `self` | [Selectors][3], in the table for each: "SSH source (src)", "No" |
| `autogroup:nonroot` | [Selectors][3]: "not allowed in the source (`src`) or destination (`dst`) definitions" |

Most destinations in the table of refusals have only the docs' word against them
too. Why these sources don't refuse the run:

- **There's more behind some of the destinations.** The [policy file][1] page:
  "Tailscale prevents using users, IP addresses, or hostnames in the `dst` field".
  Its API bears that out for a host. No page says so of a source, and none of the 108
  policies below has one of these.
- **The docs' no isn't always its API's.** They give a minute as the shortest
  `checkPeriod`, and it saves 30 seconds.
- **A wrong guess costs less this way.** If its API does save such a rule, refusing
  would take away every result of a policy that works. If it doesn't, the results
  that aren't logins are for a policy that can't be saved until that line is fixed.

That's a choice, not proof. For `*`, an IP set or a Service, there's no more behind
a destination than behind a source.

**Nor do these five, which the docs rule out and nobody has asked its API about.**
Where an engine may not take one, its copy leaves the rule out:

- a check from a tag: such a rule "cannot be in check mode" ([Tailscale SSH][2]);
- a tag to `autogroup:self`, allowed only "if the source contains only users or
  groups" ([policy file][1]);
- a `checkPeriod` within the limits beside `accept`: it's "only for check actions"
  (both pages);
- a user in `dst` with no source at all, and `user:*@example.com` as both source and
  destination. A user is allowed there only "if the source contains only the same
  named user" ([policy file][1]).

### Rules an engine's copy leaves out

Both control planes reject a whole policy over one `ssh` rule they don't take.
That would end a run over a rule that could change no network result. So **a copy
leaves out each kind of `ssh` rule that its engine isn't known to take**, whole. The
patch and its changes say so, and its logins are REFUSED. The Tailscale engine's copy
still holds some accounts, and a few other things, that nobody is known to have asked
its API about ([0067](0067-ssh-logins.md#on-the-tailscale-engine)).

| In an `ssh` rule | headscale's copy | The Tailscale engine's copy |
|---|---|---|
| A check, or a `checkPeriod` beside one | Kept | Left out: a tagged device can't be in check mode |
| A `localpart:` login | Kept | Left out: a tagged device has no login |
| `autogroup:member` or `tagged`, or `autogroup:self` as a destination | Kept, unless a tag would reach a user's device | Left out |
| A group as a destination | Left out: headscale rejects it | Left out: the docs disagree, above |
| A role, such as `autogroup:owner` | A source becomes the users who hold it. A destination is left out | Left out |
| Any source the docs rule out, above, such as `*`, an address or `autogroup:self` | Left out | Left out |
| A group or tag the policy doesn't define, or a name nobody can read | Left out | Left out. A login nobody can read becomes a tag, as in a grant (0056) |
| A `checkPeriod` without a check, or an odd one its API isn't known to reject | Left out | Left out |

A kept rule isn't a login that's supported: both engines still refuse them all.

**Amended by [0067](0067-ssh-logins.md):** both engines try logins now. A rule with
a check, a `localpart:` login or an autogroup still refuses the logins it could be
about, kept or left out.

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

- **Refusing the run for every form the docs don't give, or rule out.** Tailscale
  saves many of them, and a policy it saves should run.
- **Passing any `ssh` rule on to Tailscale's API, to let it decide**, as the plan
  for #59 had it for `*`, an address or a host. A "no" would end the run.
  `TestSSHForms` asks it about such rules (0067), and the copy can keep what it takes.
- **Leaving every `ssh` rule out of the copies until logins work.** The next part
  needs them there, and what a copy can't hold wouldn't show until then.

## Evidence

- **What Tailscale's API answers** is from 108 policies that headscale's authors
  sent it in April and May 2026, kept with their answers in
  [ssh_results](https://github.com/juanfont/headscale/tree/v0.29.6/hscontrol/policy/v2/testdata/ssh_results)
  (read 2026-12-30). tailsuite hasn't asked it itself. `internal/engine/sshforms`
  lists 162 rules, and says which its API is known to save or to reject.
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
  `ssh` native fails it until `parts_ssh_test.go` says so. **Amended by
  [0067](0067-ssh-logins.md):** `ssh` is native on both engines, and it says so.
- When an engine tries logins, a check or a `localpart:` rule that stays in its
  copy has to refuse the logins it's about. Nothing does that yet. **Amended by
  [0067](0067-ssh-logins.md):** the planner does.
