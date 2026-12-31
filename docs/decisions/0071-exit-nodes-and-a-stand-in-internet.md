# 0071: Exit nodes, and a stand-in for the internet

Status: **accepted** (2026-12-31). Built so far, of five parts of
[#172](https://github.com/bulkhead-labs/tailsuite/issues/172): what a project says (#253),
and what the runner makes of a probe (#256). Amends
[0015](0015-test-file-labels-profiles.md): a test's `to` can be the internet;
[0016](0016-engine-interface-capabilities.md) and [0059](0059-what-m3-covers.md):
Tailscale's half is [#249](https://github.com/bulkhead-labs/tailsuite/issues/249);
[0036](0036-intents-first-verdict-and-map.md): one cause code;
[0053](0053-the-baseline-pack.md): one more rule that isn't clean;
[0056](0056-names-in-rules.md) and [0063](0063-unreadable-is-never-nobody.md): the one
reader also reads the internet, and an exit node's approvers, and 0056's reason for a tag
in another case; and
[0066](0066-tofus-list-says-which-routes-are-on.md): how a project says that a device is
an exit node, and what `autogroup:internet` says of a machine with a public address; and
[0069](0069-what-proves-a-path-behind-a-router.md): the signs that an exit node is on,
for a path to the internet.

## Context

An exit node is a device that others send their internet traffic through. Which of them
may is the policy's to say, with `autogroup:internet`. A project couldn't describe one:
`0.0.0.0/0` among a device's `routes` in `lab.yaml` didn't load, and a test to
`autogroup:internet` didn't either.

**No lab builds an exit node yet.** This record settles what a project says, when an exit
node counts as on, and which rules name the internet. Until the later parts of #172, every
path to the internet is REFUSED on both engines, and names the issue that builds it. The
lab that `up` starts is the one it would be without the exit node: that device is there as
an ordinary one, and `up` and `test` warn of that.

## Decision

### `exit_node: true`, and `tofu/` turns it on

```yaml
# lab.yaml (synthetic)
devices:
  exit-1: { os: linux, exit_node: true }   # it offers 0.0.0.0/0 and ::/0
```

```hcl
# tofu/tailnet.auto.tfvars (synthetic)
devices = {
  exit-1 = { tags = ["tag:exit"], routes = ["0.0.0.0/0", "::/0"] }
}
```

```yaml
# tests/internet.yaml (synthetic)
- name: Alice can use the exit node
  from: alice@example.com
  to: internet
  port: 443
  expect: allow
```

- **An exit node is on when `lab.yaml` says it is one and `tofu/` lists `0.0.0.0/0` for
  it.** That's 0066's rule for routes. The module already takes the range, so it doesn't
  change. `::/0` alone doesn't turn one on, and a warning says so.
- **It's a setting of its own, not two more `routes`.** `tailscale up` has one flag for it,
  and a `0.0.0.0/0` among the routes would read as a route to every machine on a LAN. So
  the model keeps the two apart, and `routes: [0.0.0.0/0]` in `lab.yaml` still doesn't
  load: the message says to write `exit_node: true`.
- **An exit node that's off makes a path UNKNOWN** (`route-not-enabled`), as 0066 has it
  for a route, with the line to add to `tofu/`. No run shows that yet, because REFUSED
  comes first.
- **`autoApprovers.exitNode` turns nothing on in the lab.** A mistyped approver there gets
  the warning that a route's approver gets. headscale's copy still has the list. No
  device there offers what it could approve, and headscale may refuse to start over an
  approver that it can't take.

### What a test calls the internet

- **`to: internet`, and `autogroup:internet` means the same.** With no exit node in
  `lab.yaml`, a suite's test of it can't load, and the message says what to write.
- **In a project with an exit node nothing else can have that name.** A device or a LAN's
  host called `internet` doesn't load there. When the policy has a host called that, a
  test has to say `autogroup:internet`. In the policy's own tests `internet` is whatever
  the policy makes of it, as in 0066, and only `autogroup:internet` is the internet.
- **`to: "*"` has a path to it too**, as it has to each machine on a LAN. So a deny to
  everything can't pass as if the internet had been tried. Nothing else of such a test
  changes: not its other paths, its protocol or its labels. A range that covers all or
  some of the internet has a REFUSED path to it, or can't load when it names nothing else.
  A range within a LAN's is about the LAN.
- **It needs no listener in `lab.yaml`**, since what listens there will be the lab's own.
- **It's never a source.**
- **An exit node is never tested against the internet**, whether it's on or off. It can't
  use another one, and what it sends there itself never meets the tailnet. When it's the
  only source, the cause is `own-exit`.
- **A login there can't load** (`no-ssh-server`): no Tailscale SSH server is there.
- **Two exit nodes that are on are REFUSED** (`overlapping-routes`). A device uses one at a
  time, and nothing in a project says which.

### Which rules name the internet

`internal/suite/internet.go` reads a rule's `dst`, through the closed list that machines
behind a router have:

| In `dst` | Names the internet? | Why |
|---|---|---|
| `autogroup:internet`, `*` | Yes | Each opened the path on headscale (Evidence) |
| A tag, a login, a group, a role, `autogroup:self`, `member` or `tagged` | No | They name devices |
| A range that's private, shared (`100.64.0.0/10`), link-local or `::1` | No | [Tailscale's definition][1] of `autogroup:internet` leaves them out |
| Any other address or range, such as `198.51.100.0/24`, `127.0.0.0/8` or `::/0` | Can't tell | [Tailscale's docs][1] say that a rule for any address in the definition "makes exit nodes available to the source devices", and [reaches only those addresses][2]. The lab will have one address in place of the whole internet, and whether a range has that one in it says nothing about the policy |
| `0.0.0.0/0` | Can't tell | By the same page it makes exit nodes available. headscale rejects a policy with it, so its lab can't show what it opens, and nobody has tried one on Tailscale's |
| Any other form | Can't tell | As in 0056 |

**Can't tell is REFUSED** (`unclear-name`). `autogroup:internet` stays an error as a source.

**`*` is a yes by headscale's word alone.** Tailscale's docs disagree about it: the
[policy file][3] page has "any destination (no restrictions)", and the [selectors][1] page
has "all Tailscale IP addresses and all IP addresses from approved subnet routes", with no
word of exit nodes. #249 has to try it on real Tailscale before a path there rests on it.

[1]: https://tailscale.com/docs/reference/targets-and-selectors
[2]: https://tailscale.com/docs/features/exit-nodes/configure
[3]: https://tailscale.com/docs/reference/syntax/policy-file

### What proves a path to the internet

**The runner does this, and no engine gives it such a lab yet**, so nobody sees these
results before the last part of #172.

**It sends only to the lab's stand-in**, and that one's address has to be in
`198.51.100.0/24` or `203.0.113.0/24`. Those are reserved for documentation
([RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)), as is `192.0.2.0/24`, which the
readiness markers use. Before the first probe, the run stops with exit 3 when:

- the address or its network isn't in one of the two ranges, or the stand-in's own agent
  doesn't have that address;
- the lab has no stand-in, or another exit node than the test's.

**An answer proves a path is open** when it's the stand-in's own, as for a machine on a
LAN (0069). The stand-in listens on what the run's tests ask for. When one test of a port
has `probe: http`, every TCP test of that port sends an HTTP request.

**A block is the policy's only when each of these holds**, asked in this order after the
blocked probe. The first "no" decides:

| Question | If not, it's UNKNOWN as |
|---|---|
| Can the exit node's filter be read, now? | `filter-unreadable` |
| Does it hold the marker of the stand-in's own address, and does the exit node's own network map have `0.0.0.0/0`? | `route-down` |
| Is the source still told to use the exit node? | `route-down` |
| Is the exit node's guard whole? | `route-down` |
| Does the stand-in answer another device through the exit node, over the same protocol? | `control-dead` |
| Is it sure that the filter has nothing for this source, to this address and port? | `filter-may-admit` |

- **It takes both signs.** headscale lists `0.0.0.0/0` in an exit node's own map exactly
  while the route is on, and the marker ties the answer to the policy just applied.
- **Not settled: a machine on a LAN whose router is an exit node too.** Its marker stays in
  the filter when only the LAN's route is off (0069), and neither sign above says so. The
  plan is a marker the other way round, from the machine's address to the router. The part
  of #172 that builds exit nodes on headscale has to prove that one, or refuse such a device.
- **With no exit node in the project there's no stand-in.** A device or a LAN's host may be
  called `internet` there, and its paths are proven like any other's.
- **The control is never an exit node**, on or off, since one can't use another. Only when
  the filter lets no other device in is it this exit node, from its own side
  (`"onLAN": true`), which is weaker.
- **The filter, both signs and the guard are asked for again after the last test.** If
  one of them is gone, every path to the internet in that run is UNKNOWN (`route-down`),
  the open ones too.

### What isn't covered yet, and what a run says of it

The matrix, the headline, the baseline checks and the diff are about devices alone, as for a
LAN ([#173](https://github.com/bulkhead-labs/tailsuite/issues/173),
[#146](https://github.com/bulkhead-labs/tailsuite/issues/146)). So in a project with an
exit node, and only in one:

- **`up` and `test` warn** that the engine's lab has the device as an ordinary one, with the
  issue that builds it there, and that the matrix and the baseline don't have the internet.
  Without that, writing `exit_node: true` would silence the only word that the lab has none.
- **`diff` warns** that it doesn't compare the paths to the internet.
- **Their sentences say "between devices"**, as they do for a LAN.

A `*` rule that leads to the
internet alone is UNKNOWN in the wildcard check, since nothing tried it there. The
page lists a test of the internet, and its map draws no line for one.

## Rejected

- **Leaving `*` as it was, without the internet.** A test that nothing gets out would pass
  without a word of the one destination that matters most.
- **Reading `198.51.100.0/24` as "no".** A deny would then be proven for a policy that
  opens a part of the internet. Tailscale's docs say that such a rule does.
- **The marker alone as the sign.** It ties the answer to a policy, and says less about the
  route than the exit node's own map does.
- **A setting for the stand-in's address.** Nobody has a use for it, and a real address
  there would be a mistake with consequences.

## Evidence

**Measured by the planner of #172 on 2026-12-31**, before this part, in a throwaway lab
with internal networks only (headscale 0.29.6, Tailscale 1.102.5, Docker 26.1.5). No test
in this repo repeats it yet. The later parts have to:

- `autogroup:internet` and `*` reached a stand-in for the internet behind an exit node.
  A public range that didn't have its address in it didn't.
- headscale rejected `0.0.0.0/0` as a destination.
- UDP and ping worked for a device that the policy lets in. Ping failed for one that it
  doesn't.
- Approving `0.0.0.0/0` on headscale approved `::/0` too.

**Read by the planner the same day**, in the sources of those versions: a device can't both
offer an exit node and use one, and headscale's `autogroup:internet` has the ranges in it
that are reserved for documentation.

**By the runner's tests, on a scripted lab** (#256): each question above answered with no,
alone, for a deny and an allow over TCP, UDP and ping. All are UNKNOWN with their own
cause. Those tests show what the runner does with an answer, and nothing about headscale.

**Tailscale's docs**, read 2026-12-31:

- The [selectors][1] page defines `autogroup:internet` as `0.0.0.0/0` and `2000::/3`, less
  the private, CGNAT and link-local ranges. "Any address outside the ranges listed above is
  part of" it, those reserved for documentation included. It leaves out neither loopback nor
  multicast.
- The page on [configuring exit nodes][2] says that with a rule for some public addresses a
  device "can select an exit node, but it can reach only those addresses through it". That
  holds "even if the access rule is meant for a subnet route".

**By this part's tests:** every form in the table, and the odd spellings of each in
`internal/spellings`, against an engine table that has exit nodes, so that a refusal there
is the spelling's doing and not the missing engine's. **Nothing here was tried on real
Tailscale.**

## Consequences

- A project can describe its exit node today, and the rest of its suite runs as before. A
  test of the internet is REFUSED, and so is one that takes the internet in with `*`,
  unless another of its paths fails.
- `model.json` is at version 5: a device may have `exitNode`.
- A pair to the internet has `"through": {"router": "exit-1", "internet": true, "route":
  "0.0.0.0/0"}` in the JSON, and no `lan`.
