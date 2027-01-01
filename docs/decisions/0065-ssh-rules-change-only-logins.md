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

Tailscale's docs say that "the tailnet policy file must contain rules permitting both
network access and SSH access" ([policy file][1], [Tailscale SSH][2], checked
2026-12-30). **It was measured on both engines.** On headscale 0.29.6 (2026-12-29), two
devices with only an `ssh` rule between them got no answer from each other, and neither
became the other's peer. It was the same on real Tailscale
([2026-12-31](https://github.com/bulkhead-labs/tailsuite/actions/runs/52787178037)).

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
| No `src` or no `dst`, or an empty list for either | Its API: "src must be specified", "dst must be specified" ([2026-12-31](#what-the-api-says-now)) |
| A tag in the `src` of a check | Its API: `"check" action does not support tags in src` ([2026-12-31](#what-the-api-says-now)) |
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

headscale 0.29.6 rejects most of these too. It takes a rule with no `src` or `dst`, a
check from a tag, a domain with a `*`, and tailsuite's own names.

- **A `null` where one of these belongs counts as an empty value.** Its API has
  said so of `"users": null`, and not been asked about the others.
- **A rule that names nobody in `src` or `dst` is easy to put right.** In headscale's
  recordings of one it lets nobody in, so taking it out changes nothing.
- **A `checkPeriod` was only asked about in a rule with a check.** One with
  `accept` is held to the same limits, which are the docs' too.

**One form its API is known to reject isn't caught: a domain that isn't the
tailnet's**, in `localpart:*@<domain>` or `user:*@<domain>`. It takes the tailnet's
own domain, and not the same one in capitals. Nothing in a project says which
domains are the tailnet's, so such a policy runs. Only its logins could be wrong,
and they're REFUSED.

**No other form its API is known to save refuses the run**, however odd: a space
around an action, an account or a name; a `checkPeriod` of 30 seconds, though the
docs' shortest is a minute; `tag:foo` as an account. One does all the same, and it's
[to be looked at](#headscales-newer-recordings): some users in `dst`.

**An autogroup or a group as a destination, with no port, doesn't either**, because
Tailscale's docs disagree with themselves (pages read 2026-12-30). The recordings that
this rests on have only `autogroup:self`, which its API saves:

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
  policies below has one of these. [Newer recordings](#headscales-newer-recordings) do.
- **The docs' no isn't always its API's.** They give a minute as the shortest
  `checkPeriod`, and it saves 30 seconds.
- **A wrong guess costs less this way.** If its API does save such a rule, refusing
  would take away every result of a policy that works. If it doesn't, the results
  that aren't logins are for a policy that can't be saved until that line is fixed.

That's a choice, not proof. For `*`, an IP set or a Service, there's no more behind
a destination than behind a source.

**Nor do these three, which the docs rule out.** Where an engine may not take one, its
copy leaves the rule out:

- a tag to `autogroup:self`, allowed only "if the source contains only users or
  groups" ([policy file][1]);
- a `checkPeriod` within the limits beside `accept`: it's "only for check actions"
  (both pages);
- `user:*@example.com` as both source and destination. A user is allowed there only "if
  the source contains only the same named user" ([policy file][1]).

### Rules an engine's copy leaves out

Both control planes reject a whole policy over one `ssh` rule they don't take.
That would end a run over a rule that could change no network result. So **a copy
leaves out each kind of `ssh` rule that its engine isn't known to take**, whole. The
patch and its changes say so, and its logins are REFUSED. Its API has saved for
tailsuite each kind of rule that the Tailscale engine's copy is known to hold, but for
one ([0067](0067-ssh-logins.md#on-the-tailscale-engine)).

| In an `ssh` rule | headscale's copy | The Tailscale engine's copy |
|---|---|---|
| A check, or a `checkPeriod` beside one | Kept | Left out: a tagged device can't be in check mode |
| A `localpart:` login | Kept | Left out: a tagged device has no login |
| `autogroup:member` or `tagged`, or `autogroup:self` as a destination | Kept, unless a tag would reach a user's device. **Amended by 0072:** with `autogroup:member` as a destination it's left out | Left out |
| A group as a destination | Left out: headscale rejects it | Left out: the docs disagree, above |
| A role, such as `autogroup:owner` | A source becomes the users who hold it. A destination is left out | Left out |
| Any source the docs rule out, above, such as `*`, an address or `autogroup:self` | Left out | Left out |
| A group or tag the policy doesn't define, or a name nobody can read | Left out | Left out. A login nobody can read becomes a tag, as in a grant (0056) |
| A `checkPeriod` without a check, or an odd one its API isn't known to reject | Left out | Left out |

A kept rule isn't a login that's supported: both engines still refuse them all.

**Amended by [0067](0067-ssh-logins.md):** both engines try logins now. A rule with
a check, a `localpart:` login or an autogroup still refuses the logins it could be
about, kept or left out. headscale has two exceptions
([0072](0072-members-and-their-own-devices.md)): it tries those of
`autogroup:member` as a source and of `autogroup:self` as a destination.

**Amended by [0075](0075-ssh-checks.md):** headscale has a third: it tries the logins
of a rule with a check. One that its copy leaves out still refuses them, and a rule left
out for its `checkPeriod` is refused as an `ssh` rule that the copy can't have, not for
the check. So is an `accept` rule with a `checkPeriod` on the Tailscale engine: it asks
for no check.

- **An `ssh` rule from the readiness marker's address** no longer refuses the run.
  The wait reads what the network rules let through.
- **The Tailscale copy doesn't define a tag that only an `ssh` rule or a test
  names.** Its API would refuse the copy for a name it doesn't take.

**These still refuse the run, whatever section they're in:** a key tailsuite
doesn't know or one written twice (0014), a section that is itself `null`, and,
on the Tailscale engine, a group the policy defines with nobody in it or with
another group in it (0043).

### What the API says now

**tailsuite asked Tailscale's API itself on 2026-12-31**, in a
[branch run](https://github.com/bulkhead-labs/tailsuite/actions/runs/52787178037) and
on a tailnet with no users. Until then, what this record says of it came only from
headscale's authors, who had asked it in April and May 2026.

- **It refuses a rule with no `src` or `dst`, or with an empty list for one.** Their
  recordings have all four saved, those of May and those of 2026-10-22 too. So it has
  changed since, or it depends on the tailnet. Either way it's known to reject them.
- **It refuses a check from a tag**, as it does in headscale's newer recordings, below.
- **It saved every other kind of rule in the Tailscale engine's copy** that it answered
  about: 57 copies. One kind got no answer, an action with a space before it.

**So the older recordings can be wrong about more.** This is what still rests on them
alone, and what would follow if the API has changed its mind:

| What | If the API now says the opposite |
|---|---|
| A space before an action is saved. It's the only such form whose logins are tried | **On the Tailscale engine the run ends**, with exit 3 and the API's reason. headscale takes the space, so a run there goes on |
| The forms in the table of refusals that have the API's word, but for the first two rows | **The run ends** before a lab starts, and tells a user to change a line that Tailscale takes |
| A check from a user, its `checkPeriod`, a `localpart:` login, `autogroup:member` or `tagged` as a source, and a tag with a space after it are saved | **The run goes on, and its logins stay REFUSED**: the Tailscale engine's copy has none of these rules. But headscale tries those of `autogroup:member` ([0072](0072-members-and-their-own-devices.md)), and they're right for the policy |
| A rule with no `src` or `dst` is refused in every tailnet, and not only in one with no users, as the test's was | **The run ends** before a lab starts, and tells a user to fill in a list that Tailscale lets them leave empty. `TestSSHForms` can't tell |
| A domain that isn't the tailnet's is rejected | Nothing: such a policy runs already |

**None of them can make a result say something else than the policy does.** When a run
goes on, its results are right for the policy, but Tailscale wouldn't save it until that
line is fixed. Fixing it changes no network rule. For the space it changes no login
either: without it, the rule says the same.

`TestSSHForms` asks about the others in the next branch run, but for three that name a
domain that its tailnet doesn't have.

### headscale's newer recordings

**Nothing here uses these yet** ([#260](https://github.com/bulkhead-labs/tailsuite/issues/260),
read 2026-12-31). headscale's `main` has 147
[recordings](https://github.com/juanfont/headscale/tree/fe073de1c621ce3f729145a1271c8c2d70d42fb4/hscontrol/policy/v2/testdata/ssh_results):
the 108 below, asked again on 2026-10-22 with the same verdicts, and 39 new ones of
that day and of 2026-11-04. By this record's own rule they would change what refuses a
run:

- **The API rejects 18 policies that run here.** In `src` they have `*`, an address, a
  host, `autogroup:danger-all`, `internet` or `self`, or a group or tag that's
  undefined. In `dst` they have a group, `autogroup:danger-all`, `internet` or
  `member`, an undefined tag, or `autogroup:self` with a tag as a source. One has a
  `checkPeriod` beside `accept`.
- **It saves three policies that are refused here**, each with a user in `dst`. The
  source of one is a group with only that user in it. The other two have
  `autogroup:tagged` beside the user.

**Until then, no result is wrong.** The Tailscale engine's copy has none of those 18
rules, and their logins are REFUSED on both engines. The three end a run that could have
gone on, and say why.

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

- **What Tailscale's API answers** is from two places. One is 108 policies that
  headscale's authors sent it in April and May 2026, kept with their answers in
  [ssh_results](https://github.com/juanfont/headscale/tree/v0.29.6/hscontrol/policy/v2/testdata/ssh_results)
  (read 2026-12-30). The other is tailsuite's own
  [run](https://github.com/bulkhead-labs/tailsuite/actions/runs/52787178037) of
  2026-12-31, and where the two differ, that one counts. `internal/engine/sshforms`
  lists 165 rules. It says which its API is known to save or to reject, and which of
  those tailsuite asked about itself.
- **All 108 were put through both engines' lowerings** (2026-12-31). Each of the
  24 it rejects over a form in the `ssh` section refuses the run, but for four that
  name a domain that isn't the tailnet's. Of the 80 it saves, the `ssh` rules of only
  four do: those with no `src` or `dst`, or an empty one. It rejects four more over the
  policy's other sections: a group inside a group (three), and a tag in Cyrillic in
  `tagOwners`.
- **headscale 0.29.6 was asked about each of the 165** (2026-12-30 and 31), with nothing
  else changed in the policy. It takes its copy of every rule that doesn't refuse the
  run. As they're written, it rejects 38 of the 50 that do. It takes six with no names
  in `src` or `dst`, two checks from a tag, and the four with a `*` for a domain. Of
  those its copy leaves out it takes seven: six with a name nobody can read, and
  `autogroup:member` as a destination (0072). An integration test asks about the
  copies, and about each rule left out as one headscale doesn't take, on every pull
  request.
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
