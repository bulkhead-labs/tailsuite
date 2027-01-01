# 0072: `autogroup:member` and `autogroup:self` on headscale

Status: **accepted** (2026-12-31). Built in #169. Amends
[0016](0016-engine-interface-capabilities.md): both are native on headscale;
[0056](0056-names-in-rules.md): `autogroup:self` in a rule is read for the pair;
[0065](0065-ssh-rules-change-only-logins.md): an `ssh` rule into `autogroup:member` is
left out of headscale's copy; and [0067](0067-ssh-logins.md): which logins those two
refuse.

## Context

Tailscale's default SSH rule is written with these two, and so are many network rules.
Both engines refused them. headscale has both. The questions were which forms it reads
as Tailscale does, and whether our own reading of the policy was exact enough to judge
a login by.

## Decision

**On headscale both are native**, in grants, ACLs and `ssh` rules, as this table says.
On the Tailscale engine they stay REFUSED: its throwaway tailnets have no human users
(#21).

headscale's code was read at `v0.29.6`, the pinned version, under `hscontrol/policy/v2/`.
"Saved" and "rejected" are what Tailscale's API answered in the captures that headscale
keeps there under `testdata/`, by status code. "The docs" are Tailscale's
[targets and selectors][2] and [policy file][1], both read 2026-12-31.

| Form | headscale 0.29.6 | Tailscale's API | tailsuite |
|---|---|---|---|
| `autogroup:member`, on either side of a grant or ACL | Every device without a tag | Saved | Native |
| People to `autogroup:self`, in a grant or ACL | Compiled for each device. A tagged one gets nothing. Another gets the sources that are its own user's untagged devices | Saved | Native |
| A role, such as `autogroup:admin`, to `autogroup:self` | Has no roles, and rejects the policy | Not asked. The docs allow it | Native, once the role is lowered to the users who hold it in `lab.yaml` |
| `*` to `autogroup:self`, in an **ACL** | The same, cut down to each person's own | Saved (`acl-s07`) | Native |
| `*` to `autogroup:self`, in a **grant** | Rejects the policy | Rejected (`grant-p04-3`) | **The run is refused** |
| A tag, `autogroup:tagged`, an address or a host to `autogroup:self`, alone or beside people | Rejects the policy | Rejected (`acl-s04` to `acl-s06`, `acl-sf08`, `grant-v24`) | **The run is refused** |
| Anything else to `autogroup:self`: `autogroup:danger-all`, `autogroup:shared`, an IP set, a name that's none of these | Rejects the policy | Not asked. The docs allow only "individual users, groups, or role-based autogroups" | **The run is refused** |
| `ssh`, from `autogroup:member` | Every device without a tag | Saved | Native |
| `ssh`, into `autogroup:self` | Its own user's devices that `src` names | Saved | Native |
| `ssh`, from a tag into either | Rejects the policy | Not asked. For `autogroup:self`, headscale's newer recordings have it refused, which [#260](https://github.com/bulkhead-labs/tailsuite/issues/260) settles | The rule is left out, and its logins are REFUSED (0065) |
| `ssh`, into `autogroup:member` | Lets any member in to every member's device | Not asked, and the docs disagree (0065). Headscale's newer recordings have it refused, which [#260](https://github.com/bulkhead-labs/tailsuite/issues/260) settles | The rule is left out, and its logins are REFUSED |
| `autogroup:self` as a source of a grant or ACL, whatever its `dst` | Rejects the policy | Rejected (`acl-err02`, `grant-h10`) | **The run is refused** |
| `autogroup:danger-all` as a `dst`, and an autogroup in `via` | Rejects the policy | Rejected (`grant-k7`, `grant-k8`; `grant-i4`, with `autogroup:tagged`) | **The run is refused** |
| `autogroup:internet` as a source, and an autogroup it doesn't know on either side | Rejects the policy | Not asked. The docs have no such form | **The run is refused** |
| `autogroup:members`, the older spelling, on either side | Rejects the policy | Not asked. The docs say it still works | **The run is refused**, and says to write `autogroup:member` |
| `autogroup:member` or `autogroup:tagged` as a tag's owner | Rejects the policy | Not asked. The docs allow both | The lab's admin owns the tag, as for a role: an owner can't change who reaches what |
| Another autogroup as a tag's owner | Rejects the policy | Not asked. The docs allow none | **The run is refused** |

- **Refusing the run** follows 0055 and 0065: a lab would answer for a policy nobody can
  save, or one headscale can't hold. The message names the entry, its place, and what to
  write instead. Without it headscale rejects the policy once the lab is up, and the run
  ends with no place in the file.
- **What may be there is a list, and the rest is refused.** A source of `autogroup:self`,
  and an autogroup in a grant or ACL, are held to what the docs and headscale take, so a
  form nobody thought of is refused too. A login or a group that's on the list and can't be
  read exactly is still the planner's: its pairs are REFUSED (0056).
- **The rows for grants and ACLs were asked about some sources, not all.** The API was
  asked about a tag and `*` in a grant, and about a tag, `autogroup:tagged`, an address
  and a host in an ACL. Its message is the same each time: "autogroup:self can only be
  used with users, groups, or supported autogroups".
- **A check, or a `localpart:` login, still refuses the logins it could be about**
  (#170, 0067). So with Tailscale's default SSH rule, a login to one's own device is
  REFUSED, and one to somebody else's is refused by the policy, and proven.

  **Amended by [0075](0075-ssh-checks.md):** a check no longer refuses them. With that
  rule, a login to one's own device is shown to be asked for a check.

### `autogroup:self` is read for the pair

**The planner read a rule's destination for one device**, so `autogroup:self` was every
user's untagged device. That only refused more, while the capability was refused anyway.
Native, it would have been wrong twice:

1. **A proven refusal would be UNKNOWN.** The runner compares each login with the rules
   that let it in as they're written (0067). From alice's laptop to bob's device, the
   planner would name the rule, the server would refuse, and the result would be
   `ssh-rules-differ`.
2. **Two logins that differ only in case would run.** headscale has two users for
   `alice@example.com` and `Alice@example.com`, and closes the path between them.
   Tailscale's docs don't say whether they're one person's there. That deny would be a
   PASS that Tailscale may not give.

**So in a rule's `dst`, `autogroup:self` names a device only when it's the source's own
user's**, and neither has a tag. When the two logins differ only in case, the pair is
REFUSED, `unclear-name`. The matrix of rules on the page and a test's own `to` were read
so already.

**What an engine's copy leaves out or changes is still read wide.** A change to a rule
into `autogroup:self` refuses every pair whose source its `src` allows and whose
destination is an untagged device, not only one person's. In an ACL from `*`, that takes in
a tagged source too. It refuses more than it has to, and never less.

## Evidence

2026-12-31, on headscale 0.29.6 with real Tailscale clients. The project is
`internal/suite/testdata/members`: two people with two devices each, and two tagged
devices.

- **Traffic** (`TestMembers`): each person reaches a port on their own other device, and
  not on the other person's; a tagged device reaches neither a person's device nor what
  members reach. Each deny has a device that gets in to the same port as its control. For
  the one port that nobody may reach, the control is the device's own listener.
- **Logins** (`TestMembers`): the same, on Tailscale's own SSH servers.
- **Each deny can fail.** Tests written wrong on purpose FAIL. With an allow-all policy in
  the lab and the project's plan, each traffic deny FAILs and the logins that get in are
  UNKNOWN. One is still refused then, the tagged device's into a person's: headscale takes
  no rule that would let it in.
- **What headscale compiled** (`TestMembersCompile`): the filter of every device and the
  SSH policy of every server, against a table of all pairs.
- **No old policy answers** (`TestMembersCompile`): under three policies in turn, a probe
  right after each apply gets the new one's answer.
- **The table above** (`TestMembersCompile`): `headscale policy check` rejects each form
  that refuses the run, but for a tag's owner other than `autogroup:member` and
  `autogroup:tagged`. It takes the same rule from people, and our copy of one from a role.
- **The first trap:** with the planner's old reading left in,
  `TestTheRulesOfALoginThatRunsLetItIn` fails, and on the lab the denied logins between two
  people are UNKNOWN, `ssh-rules-differ`.

## What's given up

- **Nothing here ran on real Tailscale.** That the two engines read these forms alike rests
  on the captures and the docs.
- **That a person reaches a second device of their own is from the docs alone.** In every
  capture of a grant or ACL to `autogroup:self` that was saved, each user has one untagged
  device, so none shows it. 0067 says the same of `ssh`.
- **An `ssh` rule into `autogroup:member` could be a good one.** It can run once Tailscale's
  API is shown to save it.
- **A policy with one bad source for `autogroup:self` gets no results at all**, though only
  that rule is wrong.

[1]: https://tailscale.com/docs/reference/syntax/policy-file
[2]: https://tailscale.com/docs/reference/targets-and-selectors
