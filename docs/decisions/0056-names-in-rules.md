# 0056: Names in rules: a closed list, and REFUSED for the rest

Status: **accepted** (2026-12-28). Built in #187. Amends
[0015](0015-test-file-labels-profiles.md),
[0016](0016-engine-interface-capabilities.md),
[0025](0025-headscale-engine.md),
[0043](0043-tailscale-engine-and-cleanup.md),
[0053](0053-the-baseline-pack.md) and
[0054](0054-the-matrix-on-the-page.md).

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

### What is read

- `*`; `autogroup:danger-all` as a source;
- a tag; a login written in full, such as `alice@example.com`, `alice@github` or
  `alice@passkey`; a group defined with such logins;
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

### What can't be told

| Name | Why |
|---|---|
| `user:*@example.com` | Every member in that domain ([policy file][1]), and `lab.yaml` doesn't say who they are |
| Another login that isn't written in full, such as `alice@` or `localpart:*@example.com` | The docs give it no meaning in a rule. `localpart:` is "only valid as an SSH source" ([selectors][2]) |
| A login or tag that differs from the device's only in case | The docs don't say whether Tailscale tells them apart |
| A group that isn't defined, or with a member that can't be told | |
| `autogroup:admin`, for an owner who isn't also listed as admin | The docs say "with the Admin role", and nothing about the owner |
| A role, for a user whose roles aren't listed | |
| An IPv4 address or shorter range, for a device with no `ip:` | It could be the device's |
| IPv6 that meets the tailnet's range, `::/0` and `::ffff:` included | The lab's probes are IPv4, so they can't show what it opens |
| A first-last range that meets the tailnet's | The docs take one only in an IP set ([selectors][2]) |
| A prefix with a host's address in it, such as `100.64.0.10/10` | It could be the address or the range |
| A `src` or `dst` that's missing or `null`, or a `null` in one | The docs give it no meaning. An empty list is nobody |
| A host with a lab device's name and another address, or a name that reads as something else | |
| Anything else | |

[1]: https://tailscale.com/docs/reference/syntax/policy-file
[2]: https://tailscale.com/docs/reference/targets-and-selectors

### Where it applies

- **A rule** refuses each pair of devices it may name and doesn't surely name.
  Pairs it surely doesn't name are proven as before. When one of the engine's own
  changes in that rule refuses the pair already, that is the only reason given:
  it says more.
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
  recorded as one user's tag, exactly. In a group it refuses the run, as other
  members that aren't logins do.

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
  that name a device, and none of them quietly becomes nobody.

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
- **A test aimed at `100.64.0.0/10` needs a listener on every device**, as one
  aimed at `*` does.
