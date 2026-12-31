# 0056: Names in rules: a closed list, and REFUSED for the rest

Status: **accepted** (2026-12-28). Built in #187. Amends:

- who a name names, in
  [0015](0015-test-file-labels-profiles.md),
  [0016](0016-engine-interface-capabilities.md),
  [0022](0022-reading-a-project.md),
  [0025](0025-headscale-engine.md),
  [0026](0026-test-runner.md),
  [0031](0031-the-local-ui-built.md),
  [0043](0043-tailscale-engine-and-cleanup.md),
  [0050](0050-the-headline.md),
  [0053](0053-the-baseline-pack.md) and
  [0054](0054-the-matrix-on-the-page.md);
- what REFUSED means, and that it isn't always the engine's doing, in
  [0001](0001-truth-over-mocks.md),
  [0035](0035-map-lines-rules-and-lock.md),
  [0036](0036-intents-first-verdict-and-map.md),
  [0048](0048-matrix-run.md) and
  [0049](0049-udp-and-icmp-probes.md).

Amended by [0055](0055-port-and-protocol-forms.md): a `null` in place of an
ACL's `dst`, or in it, refuses the run.

## Context

- **The planner decided by itself who a rule names, by comparing text.** What it
  didn't recognise was "no device". Four rules on a real headscale lab showed
  what that costs ([#187](https://github.com/bulkhead-labs/tailsuite/issues/187),
  2026-12-28): `user:*@example.com` as a source, a group with that member,
  `Alice@example.com` for alice, and `autogroup:admin` for an owner. The lab
  opened nothing for them, and tailsuite reported four paths **closed** that the
  policy may open. That breaks [0001](0001-truth-over-mocks.md).
- **A rule that "could match" refused nothing either.** It only added the
  capabilities it needs, which both engines have.
- **A test or a `*` rule aimed at a range covered the pinned devices only**, and
  didn't say so. A group covered only its plain logins.
- **The page already had a reader with a third answer**, "can't tell"
  (`Resolver.Naming`, [0054](0054-the-matrix-on-the-page.md)).

## Decision

**One reader says who a name names**: the page's, `Resolver.names` in
`internal/suite/names.go`. The planner, the tests, the baseline and the page all
use it. For one name and one device it says *names it*, *doesn't name it* or
*can't tell*, and why.

- **It's a closed list.** "Doesn't name it" takes a form on the list. Any other
  form, a new one of Tailscale's included, can't be told until someone adds it
  with what makes it exact.
- **"Can't tell" is REFUSED**, with a sentence that says which name, why, and
  what to write instead. The refusal's capability is `unclear-name`, which is no
  engine's.
- **No engine is blamed for it.** The result's `cause` is `unclear-name`, and
  `engine` only when the engine also can't do something. The refusal has no
  `engine`, and the page's own words and the warnings name none.
- **A rule headscale's copy leaves out because nobody can tell who holds a role**
  counts as this too: headscale could have it. There the runner's text does name
  headscale, since it says what happened to the rule: "headscale's copy of the
  policy leaves out `/grants/0` (unclear-name): it names `autogroup:admin`, and …".
  The reason it gives is still the name.

### What is read

- `*`; `autogroup:danger-all` as a source;
- a tag; a login written in full, such as `alice@example.com`, `alice@github` or
  `alice@passkey`;
- any other login that `lab.yaml` has, such as a guest's
  `alice_example.org#ext#@example.com`, when nothing in it could mean something
  else in a policy, as `*` or a port does: letters of any alphabet, digits, and
  the marks an email address may have;
- a group defined with such logins, whose own name is letters, digits, dots,
  hyphens and underscores after `group:`;
- `autogroup:member` and `autogroup:tagged`; `autogroup:self` and
  `autogroup:internet` as destinations;
- a role, for a user whose roles `lab.yaml` lists;
- an IPv4 address or prefix, or a host for one:
  - **one that covers `100.64.0.0/10` names every device**, pinned or not: every
    lab device has an address there;
  - a shorter one names the devices whose `ip:` is in it, and may name any with
    no `ip:`;
  - the one address a device has as its `ip:` names no other device.

Being read isn't being supported: `autogroup:member`, say, is still refused by
its capability.

**Amended by [0072](0072-members-and-their-own-devices.md):** on headscale
`autogroup:member` and `autogroup:self` are supported, and in a rule
`autogroup:self` is read for the pair of devices.

### What can't be told

| Name | Why |
|---|---|
| `user:*@example.com` | Every member in that domain ([policy file][1]), and `lab.yaml` doesn't say who they are |
| A login with a character the docs don't show, that isn't in `lab.yaml` | It may be one person's, and then listing it under `users:` settles it |
| A login with something else in it, such as `*@example.com` or `alice@example.com:80`, also one that `lab.yaml` has | A policy could mean a domain or a port by it |
| A group or host whose name has a space or another odd character in it | headscale trims a name's spaces, and says Tailscale does |
| A group or host beside another that differs only in case or in the spaces around it | The docs don't say whether they're two |
| Another login that isn't written in full, such as `alice@` or `localpart:*@example.com` | The docs give it no meaning in a rule. `localpart:` is "only valid as an SSH source" ([selectors][2]) |
| A login that differs from the device's only in case | The docs don't say whether Tailscale tells them apart |
| A tag that differs from the device's only in case (**amended by 0071**) | Tailscale "ignores tag name case" ([tags][4], read 2026-12-31). No lab has shown that headscale does |
| A group that isn't defined, or with a member that can't be told | |
| A group synced from an identity provider, `group:eng@example.com`, or another tailnet's, `group://partner/eng` | The docs give both forms, and nothing in the project says who is in them ([0063](0063-unreadable-is-never-nobody.md)) |
| `autogroup:admin`, for an owner who isn't also listed as admin | The docs say "with the Admin role", and nothing about the owner |
| A role, for a user whose roles aren't listed | |
| An IPv4 address or shorter range, for a device with no `ip:` | It could be the device's |
| IPv6 that meets the tailnet's range, `::/0` and `::ffff:` included | The lab's probes are IPv4, so they can't show what it opens |
| A first-last range that meets the tailnet's | The docs take one only in an IP set ([selectors][2]) |
| A prefix with a host's address in it, such as `100.64.0.10/10` | It could be the address or the range |
| A `src` or `dst` that's missing or `null`, or a `null` in one | The docs give it no meaning. An empty list is nobody. A `null` in place of an ACL's `dst`, or in it, refuses the run instead ([0055](0055-port-and-protocol-forms.md)) |
| A host with a lab device's name and another address, or a name that reads as something else | |
| Anything else | |

[1]: https://tailscale.com/docs/reference/syntax/policy-file
[2]: https://tailscale.com/docs/reference/targets-and-selectors
[4]: https://tailscale.com/docs/features/tags

### Where it applies

- **A rule** refuses each pair of devices it may name and doesn't surely name.
  Pairs it surely doesn't name are proven as before. When one of the engine's own
  changes in that rule refuses the pair already, that is the only reason given
  for that rule: it says more.
- **Pairs, not the run.** For a port form nobody can read there is nothing smaller
  than the run to refuse (#141). For a name, which pairs it could touch is known,
  and one odd name in a large policy shouldn't stop the rest (0016).
- **What the engines' copies leave out** is matched the same way, so an owner's
  pairs are refused when headscale leaves out an `autogroup:admin` rule. A
  `nodeAttrs` entry with no `target`, or a `null` one, is about every device.
- **A test's `from` and `to`**: the devices surely named are tried, and each
  other one the name may mean is a REFUSED pair, so the test can't pass. When
  none is sure the test can't load (exit 3), or is UNKNOWN when it's the
  policy's own.
- **The baseline** tries every device a `*` rule surely names. One it may name
  keeps the rule from being clean. Only a pair a test surely names counts as
  expected open.
- **On the Tailscale engine**, a login that isn't written in full is no longer
  recorded as one user's tag, exactly. In a group, one that `lab.yaml` wouldn't
  take as a login refuses the run, as other members that aren't logins do. One
  it would take doesn't: only the pairs are REFUSED.
- **Route approvers** go through the same rewrite, and only approve routes, which
  both engines refuse. #171 has to read them with this reader.

  **Amended by [0066](0066-tofus-list-says-which-routes-are-on.md):** they are now, and
  since [0069](0069-what-proves-a-path-behind-a-router.md) headscale's copy has none. So are
  machines behind subnet routers, by a closed list of their own, since they have
  no tags and no user.

  **Amended by [0071](0071-exit-nodes-and-a-stand-in-internet.md):** the internet is read by
  that list too, and an exit node's approvers as a route's are.

## Evidence

Checked 2026-12-28:

- **Tailscale's docs**: the [policy file][1] page allows `user:*@<domain>` as a
  `src` or `dst`, for direct members and the tailnet's own domains only, and says
  a group's members are full email addresses. Neither it nor the
  [selectors][2] page says how logins that differ in case compare, or whether
  `autogroup:admin` has the owner in it.
- **headscale v0.29.6** opens exactly the addresses a rule writes, not the
  device's others
  ([types.go](https://github.com/juanfont/headscale/blob/v0.29.6/hscontrol/policy/v2/types.go#L738-L750)),
  so a rule for an IPv6 range opens a path no IPv4 probe can see. It reads a name
  with an `@` as a login before it looks for `group:`
  ([types.go](https://github.com/juanfont/headscale/blob/v0.29.6/hscontrol/policy/v2/types.go#L1072-L1083)).
- **`TestANameTheLabCantReadIsNeverClosed`** runs #187's four rules on a real
  headscale lab: REFUSED, with an open and a closed path proven beside them.
  Spelled plainly, the same rules open all four.
- **`TestARuleNameTailsuiteCantReadIsRefused`** gives each form to both engines'
  real lowerings, with the same rule spelled plainly and for somebody else as
  controls. **`TestNamingIsAClosedList`** puts characters at every place in names
  that name a device, and none of them quietly becomes nobody, also when the
  policy defines the result as somebody else's group or host.
- **headscale v0.29.6 trims a name in a rule**, and its source says Tailscale
  does
  ([types.go](https://github.com/juanfont/headscale/blob/v0.29.6/hscontrol/policy/v2/types.go#L1095-L1104)).
  So `"group:eng "` in a rule may be `group:eng`.

## Refused

- **Refuse the whole run for one odd name.** It would stop policies the lab can
  mostly prove.
- **Read `user:*@example.com` from the logins in `lab.yaml`.** A login's domain
  isn't enough: the form covers direct members of the tailnet's own domains, and
  `lab.yaml` has neither fact. It could gain the domains later (#189).
- **Compare logins without case.** It would guess, and an allow could then be
  reported open on a guess.
- **Load a test that names no device for sure, with every pair REFUSED.** A
  test the user wrote and that can prove nothing is a mistake to fix now, as one
  that names no device is (0015).

## Given up

- **`user:*@example.com` in a policy makes tailsuite refuse** every pair it could
  touch, and it's the form an ordinary policy is likeliest to have.
- **On Tailscale, a rule that names an address needs `ip:` on the devices** it
  could be. headscale refuses those pairs already (#67).
- **A group's name with another character in it**, a space say, refuses the pairs
  of every rule that uses it, until it's renamed.
- **A test aimed at `100.64.0.0/10` needs a listener on every device**, as one
  aimed at `*` does.
