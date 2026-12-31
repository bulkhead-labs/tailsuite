# 0063: Text nobody can read is never nobody, and one test holds every part to it

Status: **accepted** (2026-12-29). Built in #193. Amends
[0050](0050-the-headline.md) and [0053](0053-the-baseline-pack.md): what each
says of a rule or an attribute in no form Tailscale's docs give, or with a part
missing; [0055](0055-port-and-protocol-forms.md): an ACL's `action` can
refuse a run too; and [0036](0036-intents-first-verdict-and-map.md): a cause
code, `two-spellings`.

## Context

- **The same mistake was made four times.** Text tailsuite couldn't read counted
  as "names nobody", and a path the policy may open was reported closed, or a
  policy clean: the ports ([#141](https://github.com/bulkhead-labs/tailsuite/issues/141)),
  the page's rules ([0054](0054-the-matrix-on-the-page.md)), the names in rules
  ([#187](https://github.com/bulkhead-labs/tailsuite/issues/187)), and the four
  below. Each was found by reading the code.
- **Each fix brought its own tests**, for its own reader. Nothing made the next
  part of the policy, or the next reader, face the same question.
- **Four readers still did it on 2026-12-29:**

  | Text | What was said |
  |---|---|
  | A source of `" *"`, or a `*` rule with no `ip` | "No allow-all rule", and the wildcard check clean. headscale 0.29.6 reads `" *"` as `*` |
  | `"attr": ["Funnel"]` | The Funnel check clean |
  | An ACL whose `action` is `Accept`, `drop` or missing | On the page, no rule. In a run, whatever the engine made of it |
  | `tag:prod:+22` in the policy's own `tests` | Read as port 22 |

## Decision

### What a reader may say

**A reader says "nobody", "no rule", "closed" or "clean" only of text in a form
Tailscale's docs give.** For the rest it says that it can't tell, and what it
couldn't read. A part that's missing where a rule needs one is the same: only an
empty list is nobody.

**"Open", "allow-all" and a finding rest on the same text only.** What can't be
read is no more a yes than a no. Beside a value that can be read, it neither
hides what that one opens nor adds to it.

- **The headline and the wildcard check** have a cause for it, `form`: a rule
  that could be allow-all, or could have every device as its source, but for a
  part that's missing or in no form the docs give. The forms they do give are
  listed in `internal/model/policy/everyone.go`, by the side of a rule they're
  given for. A side with nothing but names in those forms, and no `*`, isn't
  every device, so its answer stays.
  - **A form counts whichever page of the docs gives it**, also when nobody can
    say whom it names: a group synced from an identity provider, such as
    `group:security-team@example.com`, isn't every device, and who is in it can't
    be told. [Evidence](#evidence) lists the pages.
  - **What a name stands for is read too**: a host's address, a group's members
    and an IP set's entries. A name nothing defines can't be told, nor can one
    such as `*` that `hosts` define as well. Each group and IP set is read once.
  - **An ACL is allow-all by the ports of `*` alone.** Each of its destinations
    has its own, so `*:22` beside every port of a name nobody can read is
    `unclear`.
  - **An ACL with both `src` and `users`**, or both `dst` and `ports`, is one of
    these. Both engines refuse it, since nobody says which list counts.
- **The Funnel check** says it can't tell when an attribute isn't in a form the
  docs give (lowercase, with a value after a colon), or has the word "funnel" in
  it and isn't `funnel`. A finding also takes a target in a form the docs give
  for one, which an IP set and `user:*@example.com` aren't. An entry with an empty
  list of targets is for nobody.
- **The page** lists a rule with a part missing, or with a list in both
  spellings, as one it can't read, and says which part.
- **The readiness marker**: a rule from a host for its address refuses the run
  (0025) however the name is written, since headscale trims it.
- **The policy's own `tests`**: a port is read only as the docs write one, and
  brackets only around an IPv6 address. A `null` for a test, or where its
  destinations belong, makes it UNKNOWN; it was left out without a word. So does
  a field in both its spellings, `src` and `user` or `accept` and `allow`, for
  what that field is about: nobody says which one counts. Such a test excuses no
  open admin port either.
- **A `null` for a grant's `via`** is none. It's the one `null` the docs give a
  meaning: leave `via` out, "or set it to `[]` or `null`" ([grants][4]).

### An ACL's action refuses the run

**An ACL whose `action` is missing, or is anything but `accept`, refuses the
whole run on both engines, before a lab starts**, as an unreadable port does
(0055).

- **Why refuse:** the [policy file][1] page says "the only possible action is
  accept", and nothing about what Tailscale does with another, or with none. So
  nobody can say which paths the rule opens, or whether Tailscale would save the
  policy.
- **Why the run, and not the rule's pairs:** headscale 0.29.6 rejects a policy
  with another action, so there's no lab to try the other pairs in. Leaving the
  rule out would answer for a policy nobody wrote.
- **What it costs:** a policy with such a rule can't be tested until that line
  is changed, even where an engine takes it. The refusal names the place.

**Amended by [0065](0065-ssh-rules-change-only-logins.md):** an `ssh` rule with a form
in its [table of refusals](0065-ssh-rules-change-only-logins.md#rules-that-refuse-the-run)
refuses the run too.

### One test for every part and every reader

`internal/spellings` holds every part of the policy with plain values, misspells
one value at a time, and asks everything that reads a policy what it sees now:
both engines' lowerings with the planner, the policy's own tests, each baseline
check, whether a test excuses an open admin port, the page and the headline. No
lab runs, so it's part of `go test ./...` on every pull request.

- **For a path**, an odd spelling must end as "can't tell", or as a policy that
  doesn't parse. Open is as wrong as closed.
- **For any other reader**, it must when the plain spelling shows there, and
  another valid one doesn't. Where the plain one shows nothing, the odd one may
  show no more.
- **A value in a list is tried in five places**: alone; before and after a valid
  entry for somebody else; before the plain spelling; and, where entries have
  ports of their own, after the plain spelling on another port. What the other
  entry opens must stay open or can't be told, and the odd one is judged as if
  alone where the other opens nothing. An odd port or protocol leaves every path
  "can't tell", whatever is beside it.
- **What a name stands for** is misspelled in a rule that would be allow-all if
  that were every device. The headline and the wildcard check must not be able
  to tell.
- **The odd spellings are written by hand**, with a `null` and the field left
  out. The test never asks tailsuite's own readers what's odd.
- **Controls:** each plain spelling opens its path on every engine that supports
  what it needs, and is refused on the others. A valid spelling for somebody else
  changes the answer. So a reader that always says "can't tell" fails too.
- **Three kinds of exception, each with its reason beside it:** a spelling that
  is rightly read as the plain one (`same`), a part no path depends on (`apart`),
  and a capability no form needs (`notForms`).

  **Amended by [0067](0067-ssh-logins.md):** and a fourth, a part that opens no
  path but decides logins (`loginsOnly`): an `ssh` rule's `action`, `src`, `dst`
  and `users`, and the tags that `tagOwners` defines. Its odd spellings can't
  change a path at all, nor let a login in or keep it out.

### A new part can't be left out

| Option | |
|---|---|
| Scan the source for reads of the policy's fields | No. Helpers and renames break it, and it can't tell reading from copying |
| The engines' capability tables alone | Not enough. Sources, ports and Funnel have no row that changes |
| The fields of the parsed policy alone | Not enough. It sees a new field, but not that an old one is read now |
| **Both lists, and how the readers behave** | **Chosen** |

`TestEveryPartIsRegistered` and `TestSpellings` fail when:

- a field of `policy.Policy` has no part, the names a section defines included;
- a row of an engine's capability table has no part that needs it;
- a baseline check has no reader in the test;
- a part that says nothing reads it is read: its capability is no longer refused,
  or some reader answers differently with it than without it.

**Each section of the policy has a file of parts**, so that pull requests for
SSH (#59), routes (#171) and exit nodes (#172) each change their own.

**Amended by [0066](0066-tofus-list-says-which-routes-are-on.md):** `autoApprovers.routes` is
one of the parts now, and who approves a route is one of the readers.

**Amended by [0071](0071-exit-nodes-and-a-stand-in-internet.md):** so are `autoApprovers.exitNode`
and the rules that name the internet. Until an engine has exit nodes, those are tried
against its table as if it had, since every path there is REFUSED otherwise.

## Evidence

- **Tailscale's docs**, checked 2026-12-29: the [policy file][1] page (last
  validated 2026-04-08) for actions, attributes, hosts and a group's members, the
  [selectors][2] (2026-01-05) for the autogroups, the side each name is given for
  and a node attribute's targets, the [IP sets][3] page (2025-10-29) for their
  entries, and the pages that use `svc:` and `appc:` names. A first-last range is
  given for an IP set, and not for a source or a destination. `autogroup:members`, the older name of
  `autogroup:member`, "will continue to work".
- **All 718 pages of the docs, searched for names in rules, targets, IP sets and
  ports**, 2026-12-29. These are the forms that other pages give, or that the
  pages above give in passing:

  | Form | For | Page |
  |---|---|---|
  | `group:security-team@example.com`, `group:all employees@example.com`, or a group's ID before the `@` | Either side, a target | [Okta][5] ("can include spaces, but not the `@` symbol"), [Entra ID][6], the policy file |
  | `group://partner/eng`, `tag://partner/ci`, with `partner` in `externalTailnets` | A source | [Declarative node sharing][7] |
  | `[1:2:3::4]:80` | An ACL's source | The policy file |
  | A host's name with anything but an `@` | Either side, a target | The policy file |
  | `appc:` and an app's name, which can have a space | A destination | [MagicIP mode][8], [app connectors][9] |
  | A user in an IP set | An IP set | The selectors. The IP sets page says users can't be in one. A login isn't every device either way |
  | A user as a target | A target | The policy file. The selectors page says no |
  | `"via": null` | A grant | [Grants][4] |
  | `"ip": ["*:*"]` | A grant | One example, on the [subnet routers][10] page, with no word on what it means. It still refuses the run (0055), and the refusal says so |

- **headscale 0.29.6** trims a name in a rule
  ([types.go](https://github.com/juanfont/headscale/blob/v0.29.6/hscontrol/policy/v2/types.go#L1095-L1104)),
  and takes brackets only around an IPv6 address.
- **Asking every reader about every part found more than the four**: a rule with no `src`, `dst` or `ip`
  that the page showed as no rule, an ACL's `"proto": ""` that it read as TCP and
  UDP, and a `null` that the headline read as no allow-all rule.
- **Asking about an odd value beside a valid one, and about "open" too, found
  these**: a policy called allow-all on the word of a name nobody can read; a
  host for `*`, a group with `*` in it and an IP set nobody can read, each "no
  allow-all rule" and clean; an ACL with both `src` and `users` called
  allow-all; and a Funnel finding for a target nobody can read.
- **It fails when a mistake is put back.** Each was made in the code, run and
  undone (2026-12-29):

  | Put back or changed | The test says |
  |---|---|
  | #187's exact comparison of names | An odd member of a group is "nothing" to the page, the admin ports check and the paths |
  | #141, in both lowerings | Paths are "open" on every odd spelling of `tcp:22` |
  | Each of the four readings above | "nothing", or "open", from the reader it's in |
  | The ports of `*` and of a name nobody can read, added up | The headline is "open" for an odd destination after `*:22` |
  | What a host, a group or an IP set stands for, left unread | The headline and the wildcard check are "nothing" |
  | A Funnel finding whatever the target | The Funnel check is "open" |
  | `ssh` made native on headscale | What `ssh` says is read there: give the part values |
  | A new field in `policy.Policy` | No part is registered for it |
  | A new row in headscale's table | No part needs it |

[1]: https://tailscale.com/docs/reference/syntax/policy-file
[2]: https://tailscale.com/docs/reference/targets-and-selectors
[3]: https://tailscale.com/docs/features/tailnet-policy-file/ip-sets
[4]: https://tailscale.com/docs/reference/syntax/grants
[5]: https://tailscale.com/docs/integrations/identity/okta/okta-scim
[6]: https://tailscale.com/docs/integrations/identity/entra/entra-id-scim
[7]: https://tailscale.com/docs/features/declarative-node-sharing
[8]: https://tailscale.com/docs/features/app-connectors/magicip-mode
[9]: https://tailscale.com/docs/features/app-connectors/how-to/setup
[10]: https://tailscale.com/docs/features/subnet-routers

## What the test can't catch

- A new form in a field that already has a part, if nobody adds it. For names,
  0056's closed list refuses it.
- A new command or page that reads the policy and isn't one of the test's
  readers.
- Code that reads a part marked as unread in a way its one sample doesn't show.
- A mistake that takes two odd values at once, or an odd one beside several valid
  entries ([#42](https://github.com/bulkhead-labs/tailsuite/issues/42)).
- A field given twice in two spellings, such as `src` and `users`. The unit
  tests have those.
- Two names that differ only in case, such as the hosts `lap` and `LAP`. The
  paths and the page can't tell them apart (0056). The headline and the wildcard
  check read the one that's written.
- A form the docs give that isn't on a list. The unit tests have each one found.
- A wrong reason under `same`, `apart` or `notForms`. Somebody has to read those.
- Whether an engine reads a spelling as tailsuite does. Only a lab shows that.

## Given up

- **A policy with an odd attribute, autogroup or login**, or a group nothing
  defines, gets "can't tell" from the headline or a baseline check, even when it's
  harmless. When Tailscale documents a new autogroup, the headline can't tell
  until it's on the list, for a rule that would be allow-all without it.
