# 0071: Exit nodes, and a stand-in for the internet

Status: **accepted** (2026-12-31). Built on headscale, in five parts of
[#172](https://github.com/bulkhead-labs/tailsuite/issues/172): what a project says (#253),
the stand-in and the exit node's guard (#254), the headscale engine's part (#255), what
the runner makes of a probe (#256), and the commands and the page (#172). Amends
[0015](0015-test-file-labels-profiles.md): a test's `to` can be the internet;
[0016](0016-engine-interface-capabilities.md) and [0059](0059-what-m3-covers.md):
Tailscale's half is [#249](https://github.com/bulkhead-labs/tailsuite/issues/249);
[0036](0036-intents-first-verdict-and-map.md): one cause code;
[0053](0053-the-baseline-pack.md): one more rule that isn't clean;
[0056](0056-names-in-rules.md) and [0063](0063-unreadable-is-never-nobody.md): the one
reader also reads the internet, and an exit node's approvers, and 0056's reason for a tag
in another case; and
[0066](0066-tofus-list-says-which-routes-are-on.md): how a project says that a device is
an exit node, and what `autogroup:internet` says of a machine with a public address;
[0068](0068-a-lan-in-the-lab.md): the guard's lines for an exit node;
[0069](0069-what-proves-a-path-behind-a-router.md): the signs that an exit node is on,
for a path to the internet, and that a LAN's route is on where the router is an exit node
too; and [0025](0025-headscale-engine.md): headscale's copy of the policy has no approver
of an exit node, and no grant to `0.0.0.0/0`.

## Context

An exit node is a device that others send their internet traffic through. Which of them
may is the policy's to say, with `autogroup:internet`. A project couldn't describe one:
`0.0.0.0/0` among a device's `routes` in `lab.yaml` didn't load, and a test to
`autogroup:internet` didn't either.

**No command builds an exit node yet.** This record settles what a project says, when an
exit node counts as on, which rules name the internet, and how a lab keeps what goes
through an exit node away from the real one. Until the later parts of #172, every
path to the internet is REFUSED on both engines, and names the issue that builds it. The
lab that `up` starts is the one it would be without the exit node: that device is there as
an ordinary one, and `up` and `test` warn of that.

**Since #255 (2026-12-31):** the headscale engine can build one, when a lab's plan has a
stand-in. Only tests make such a plan, so every path to the internet is still REFUSED. What
headscale's copy of the policy leaves out has changed for every project, with an exit node
or without: see the approvers and the row on `0.0.0.0/0` below.

**Since #172's last part (2026-12-31):** `up`, `test` and `diff` build one on headscale, and
its capability `exit-nodes` is native. So a path to the internet is proven there, and
REFUSED on the Tailscale engine alone, which names #249. Below, each "yet" about a command
or an engine that uses this was true until then.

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

  **Since #172's last part (2026-12-31):** on headscale a run shows it.
- **`autoApprovers.exitNode` turns nothing on in the lab.** A mistyped approver there gets
  the warning that a route's approver gets. headscale's copy still has the list. No
  device there offers what it could approve, and headscale may refuse to start over an
  approver that it can't take.

  **Since #255 (2026-12-31):** the copy leaves the list out, as it does a route's (0069).
  headscale would turn on what `tofu/` doesn't list, and it rejects a whole policy over an
  approver such as `autogroup:member`. A project with one couldn't have a lab on headscale
  before, and now it can.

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
| `0.0.0.0/0` | Can't tell | By the same page it makes exit nodes available. headscale rejects a policy with it, so its lab can't show what it opens, and nobody has tried one on Tailscale's. **Since #255:** headscale rejects only a grant to it, or to `::/0`, and takes an ACL or a host. Its copy leaves such a grant out, and each path that the grant touches is REFUSED (`unclear-name`), in a project without an exit node too. Before, the whole run stopped |
| Any other form | Can't tell | As in 0056 |

**Can't tell is REFUSED** (`unclear-name`). `autogroup:internet` stays an error as a source.

**`*` is a yes by headscale's word alone.** Tailscale's docs disagree about it: the
[policy file][3] page has "any destination (no restrictions)", and the [selectors][1] page
has "all Tailscale IP addresses and all IP addresses from approved subnet routes", with no
word of exit nodes. #249 has to try it on real Tailscale before a path there rests on it.

[1]: https://tailscale.com/docs/reference/targets-and-selectors
[2]: https://tailscale.com/docs/features/exit-nodes/configure
[3]: https://tailscale.com/docs/reference/syntax/policy-file

### The stand-in, and the exit node's guard

**`internal/engine/exit.go` has both, and no engine uses them yet.** Nothing that goes
through an exit node may leave the lab. Two things see to that, and neither needs the
other:

1. **No network of a lab on headscale has a way out,** the stand-in's included.
2. **The exit node's kernel rejects all that it would pass on,** but for the stand-in and
   its own LANs.

**The stand-in is a machine on a network of its own,** made as a LAN is (0068): internal,
`macvlan`, with an empty `parent`. Its container runs the lab's agent alone and has no
capability. Only the exit node joins that network.

- **Its network is a free `/28`** in `198.51.100.0/24` or `203.0.113.0/24`: the first that
  overlaps no LAN and no route of the project, and no network that Docker has. So 32 labs
  fit on a computer. With none free, choosing one is an error, and nothing has been made.
- **A block anywhere else is an error** (`StandInAt`), also for a lab that's already there.
- **The stand-in has the block's third address,** such as `198.51.100.2`. The exit node has
  the last but one, and the one before that is the one that nothing has.

**The exit node's guard is a subnet router's (0068), with the stand-in's network as one more
LAN.** It has two things more:

```sh
# 198.51.100.0/28 is the stand-in's block, and eth1 whichever interface is on it.
ip addr del 198.51.100.14/28 dev eth1
ip addr add 198.51.100.14/32 dev eth1
ip route add 198.51.100.0/28 dev eth1 src 198.51.100.14 table 171
# … and the rest of 0068's. Then, for IPv6:
ip -6 route add unreachable default table 171
ip -6 rule add pref 100 iif tailscale0 lookup 171
```

- **Its address there is a `/32`.** Tailscale's client doesn't forward to a network that its
  device is on, so with a `/28` nobody would get through.
- **Nothing is passed on over IPv6.** An exit node offers `::/0` too, and the lab has no
  stand-in for that.
- **The other devices have 0068's `throw`** for the block, so what they send to the stand-in
  goes through the tunnel or nowhere.
- **It takes no new privilege.** The container is the same as a subnet router's.
- **The exit node may be the router of LANs too.** One of them may be called `internet`,
  since the guard goes by the networks' names and those differ. One may also be in a
  documentation range, beside the stand-in's block.

**Since #255 (2026-12-31):** the headscale engine uses both, and **the exit node's container
does the first two of those lines itself, before `tailscaled` starts.** `tailscaled` takes a
later change of an address for a change of network, and drops its connections. When the guard
made that change right before the exit node joined, it registered twice with one key and
failed, 3 times of 3. The guard waits, for 15 s at most, until the address is a `/32`, and
sets the rest.

**`CheckGuard` asks the exit node's kernel for all of it, and sends nothing.** Beside 0068's
questions:

- Is its address on the stand-in's network a `/32`?
- Are both rules for IPv6 there, with nothing before them?
- Where would it pass on a packet for the stand-in's block, for public addresses past it in
  each of the three documentation ranges, and for one over IPv6? Only the first may go
  anywhere. In the stand-in's two ranges those are the first and the last address that's on
  none of the exit node's own networks. If its LANs leave none in one of them, the others
  are still asked about, and the markers' `192.0.2.77` always is: no LAN can have it.

### An exit node on headscale

`internal/engine/headscale/exit.go` does this when the lab's plan has a stand-in
(`LabPlan.Internet`). The exit node is on when `tofu/` lists `0.0.0.0/0` for it.

**The order keeps the lab closed.** It's the networks, each device's guard, and the devices'
joining, with every guard checked after that. Then each apply:

1. tells every device to use no exit node;
2. turns the routes on and off, so `tofu/`'s list holds (0069), and sets the policy;
3. waits until the exit node and whoever it lets in know each other;
4. checks the exit node's guard again. If it isn't whole, the run stops with exit 3;
5. tells every other device to use the exit node, if it's on;
6. waits for the rest of the signs below, and only then is the lab ready.

**The third step is for what a device sends by itself.** On a cloud's machine, such as CI's,
something on it asks for `169.254.169.254` again and again, through the exit node, whose
guard rejects it. A device that had chosen the exit node while the policy hid it started its
tunnel like that before the exit node knew it. That's tried again only after 5 s, so an
allowed path had no answer for 3 to 4.6 s.

**Every device is told, also those that the policy keeps out,** by the exit node's stable
ID, through `tailscale debug localapi`. Then its preferences are read back.
`tailscale set --exit-node` fails while the policy hides the exit node. With an address, a
device doesn't look the exit node up again when a later policy lets it in.

**The lab is ready once:**

- the exit node's filter holds the marker of the stand-in's address, and its own network map
  has `0.0.0.0/0`;
- each device that its filter lets in to the internet has `0.0.0.0/0` from it in its network
  map, and its kernel sends the stand-in's address through the tunnel.

**An exit node's filter has every rule of the policy while it's on,** those about other
people's devices included. So the wait for peers takes from it only the rules for its own
addresses and for what's behind it.

**A rule for some public addresses makes nobody its peer,** though the stand-in may have one
of them, so nothing is waited for there, and such a path is REFUSED. The wait draws that line
where headscale 0.29.6 does: a rule is for the internet when its destinations, taken
together, have all of `0.0.0.0/0`, all of `::/0`, or all of what headscale makes of
`autogroup:internet`, which has `2000::/3` in it. So a rule that lists every public IPv4
address and no IPv6 one isn't.

**A machine on a LAN whose router is the exit node has a second marker, the other way
round**: a grant from the machine's address to the router's. headscale lists a LAN's route
in the router's own network map only where a rule concerns the router itself, and this one
does. So the lab asks for both: the machine's marker in the filter, which stays when only the
LAN's route is off, and the route in that map, which goes. No device has the machine's
address, so the grant lets nobody in.

**The same signs, each guard and each device's choice are asked for again** at the end of a
run (`StillHolds`). A command that attaches to a running lab checks that the stand-in is
there, on the block that its plan has, and each guard.

### What proves a path to the internet

**The runner does this, and no engine gives it such a lab yet**, so nobody sees these
results before the last part of #172.

**Since #255 (2026-12-31):** the headscale engine gives the runner's tests such a lab. No command does.

**Since #172's last part (2026-12-31):** the commands do.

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

  **Since #255 (2026-12-31):** settled by that marker. The engine's check that the router
  forwards asks for its sign as well, so a LAN's route that's off is `route-down`.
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

**Since #172's last part (2026-12-31):** on headscale the first warning says only that the
matrix and the baseline don't have the internet, and then what your tests can do: they alone
check the paths to it, or can't prove one while `tofu/` turns no exit node on, or find each
REFUSED with two that are on. The page's map has a box for it, and a line for each test and
rule that leads there. The box says which exit node it's behind, or how many are on, and
never that the lab has a stand-in, since not every lab does.

### What the commands do with it

**Since #172's last part (2026-12-31).** `planFor` in `cmd/tailsuite` gives the lab its
stand-in, when the engine builds exit nodes and the project has one:

- **The lab has one exit node**: the one that's on or, when none is, the first in the
  project's order. It's the one that the tests' paths go by.
- **With two that are on it has none.** Both are ordinary devices, every path to the
  internet is REFUSED, and a warning says so.
- **The stand-in's block is chosen again right before a lab starts**, beside what Docker has
  then. With none free nothing is made, and the exit code is 3.
- **`up` lists the stand-in under its exit node** once the lab is ready. When `tofu/` doesn't
  turn the exit node on, the next line says that nobody reaches it.
- **`.tailsuite/lab.json` has the exit node's name and the block**, when the lab has a
  stand-in. A later command uses that block. It stops with exit 3, before it touches the
  lab, when the project needs the stand-in behind another exit node now, or needs none, or
  needs one that the lab doesn't have. That's so for a state from before this part too, which
  has none. The engine then checks that the lab has the stand-in, on that block.
- **Its words are about the stand-in**, and not about "no exit node": a lab has none for a
  project with two that are on, too.
- **A rule that names the internet refuses nothing on headscale any more**, in a project
  without an exit node either. Nothing there leads to the internet, and the paths between
  devices are proven by their own traffic, as ever.

## Rejected

- **Leaving `*` as it was, without the internet.** A test that nothing gets out would pass
  without a word of the one destination that matters most.
- **Reading `198.51.100.0/24` as "no".** A deny would then be proven for a policy that
  opens a part of the internet. Tailscale's docs say that such a rule does.
- **`192.0.2.0/24` for the stand-in.** The readiness markers use it.
- **The exit node's address as Docker gives it,** a `/28`. An allowed device got no answer
  (the planner's measurement, below).
- **The marker alone as the sign.** It ties the answer to a policy, and says less about the
  route than the exit node's own map does.
- **Telling only the devices that the policy lets in to use the exit node.** The lab would
  decide by reading the policy, and a deny would rest on that and not on the exit node.
- **A setting for the stand-in's address.** Nobody has a use for it, and a real address
  there would be a mistake with consequences.

## Evidence

**Measured by the planner of #172 on 2026-12-31**, before this part, in a throwaway lab
with internal networks only (headscale 0.29.6, Tailscale 1.102.5, Docker 26.1.5). No test
in this repo repeats all of it yet. The later parts have to:

- `autogroup:internet` and `*` reached a stand-in for the internet behind an exit node.
  A public range that didn't have its address in it didn't.
- headscale rejected `0.0.0.0/0` as a destination.
- `tailscale set --exit-node` failed while the policy hid the exit node. Chosen by address, it
  was never found after a later policy let the device in. Chosen by its ID, it was.
- UDP and ping worked for a device that the policy lets in. Ping failed for one that it
  doesn't.
- Approving `0.0.0.0/0` on headscale approved `::/0` too.
- With the exit node's address a `/24`, an allowed device got 0 of 5 answers, and 5 of 5
  with a `/32`.

**Read by the planner the same day**, in the sources of those versions: a device can't both
offer an exit node and use one, and headscale's `autogroup:internet` has the ranges in it
that are reserved for documentation.

**By `TestExitNodeOnHeadscale`** (#255), with the same versions. `exit-1` is the router of the
LAN `annex` too, and the router of the LAN `office` uses the exit node:

- **The policy decides.** `laptop` and `office-router`, which it lets in, reached the stand-in
  by name over TCP and UDP, and with a ping. A person whose rule has both documentation
  ranges, one without a rule and a tagged server didn't. Nothing waited for them in vain,
  though the exit node's filter had other people's `autogroup:self` rules.
- **A router that uses an exit node still serves its LAN.** `laptop` reached the machine on
  `office` through it.
- **The signs come and go.** Another process turned `0.0.0.0/0` off: both signs went, and came
  back with the route. It turned `annex` off: the machine's marker stayed, and the route went
  from the exit node's own map. `StillHolds` noticed each.
- **A later policy** let in somebody who was told to use the exit node while the policy hid it,
  and shut out somebody who was in before.
- **With `0.0.0.0/0` out of `tofu/`** the next apply left no device using the exit node.
- **With the guard broken** the apply stopped, and no device was told to use the exit node.
- **What a device sends by itself** doesn't delay it. With `phone` sending all the time and
  the exit node held up for 1.5 s, 18 of 20 later policies had a slow first answer before the
  third step was there, and none of 20 with it.
- **A rule for most of the internet** neither made a peer of the exit node nor held up the
  lab: every public IPv4 address, the same less `8.0.0.0/7`, the same and half of
  `2000::/3`, or one half of IPv4. With all of `2000::/3`, or with both halves of IPv4, it
  made one.
- **`headscale policy check`** rejects a grant to `0.0.0.0/0` or `::/0`, and `autogroup:member`
  as an exit node's approver. It takes an ACL to `0.0.0.0/0:*`.

**By `TestLANsWithAnExitNode`** (#255): 0069's `TestLANs`, with an exit node in the lab that
every other device uses. Each of its results is the same, also with something broken. A
denied path to a LAN is dropped now, since no device lacks a route.

**By the runner's tests, on a scripted lab** (#256): each question above answered with no,
alone, for a deny and an allow over TCP, UDP and ping. All are UNKNOWN with their own
cause. Those tests show what the runner does with an answer, and nothing about headscale.

**By `TestNothingGoesPastTheStandIn`** (#254), in a lab on headscale whose devices each have
a default route to a sink, as in 0068's test. The sink is inside the device, counts packets,
and lets none out. The exit node is the router of two LANs too: one called `internet`, and one
on `203.0.113.128/25`:

- **The sink counts:** one packet that the exit node sent there on purpose.
- **With the guard,** the stand-in answered `laptop` by name through the exit node, over TCP
  and UDP, and to a ping. So did the machine on each of those two LANs. Probes to
  `192.0.2.77`, `198.51.100.254` and `203.0.113.120` over each of the three added no packet.
- **Without the guard's first rule,** the same nine probes added 24. With the rule back,
  none again.
- **In 124 cases `CheckGuard` noticed what was wrong.** They're each rule taken out alone,
  and each address moved to another kind of interface, on the exit node, a subnet router
  and `laptop`. On the exit node, also its address as a `/28`, and each rule for IPv6. All
  that with a default route and without, and without one also what goes before a whole
  guard.
- **Docker's own answer:** each of the lab's networks is internal, `macvlan`, and without a
  parent. The exit node's container has the capabilities, devices and settings of a subnet
  router's, with `proxy_arp` off on each interface of either. The stand-in's has no capability, and one route, to its block.
- **Not shown with packets: IPv6.** No container of a lab forwards it, so there's nothing for
  a sink to count without the rules either. The kernel is asked, and the rules are listed.

**By `TestProjectWithAnExitNode`** (#172), through the commands, with the same versions:

- **`autogroup:internet` decides.** With the rule for Alice, `laptop` reached the stand-in over
  TCP and UDP, and with a ping, and Carol's `desk` didn't. Each deny's control was `laptop`, in
  the same run and through the same exit node. With the rule moved to Carol, and nothing else
  changed, all six results swapped, and `desk` was the control.
- **On a port that no rule opens** nobody got through, and the exit node was the control, from
  its own side.
- **The route went off in the middle of a run**, after the policy was applied and before the
  first probe: every result, allow and deny, was UNKNOWN (`route-down`). The same denies were
  PASS in the run before, and in the run after.
- **With `0.0.0.0/0` out of `tofu/`** every result was UNKNOWN (`route-not-enabled`), and the
  exit node was off.
- **A start cut short**, with the stand-in there and the lab not ready, printed nothing of it.
- **Each of these stopped with exit 3, with no result:** a state file without the exit
  node, one with another block, a guard with a rule gone, and a stand-in whose container
  was gone.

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

- **An exit node needs a kernel with IPv6,** turned off for its container or not. On one
  without it the rules can't be set, and the lab stops. That wasn't tried.
- A project can describe its exit node today, and the rest of its suite runs as before. A
  test of the internet is REFUSED, and so is one that takes the internet in with `*`,
  unless another of its paths fails. **Since #172's last part (2026-12-31)** that's so on the
  Tailscale engine alone.
- `model.json` is at version 5: a device may have `exitNode`.
- A pair to the internet has `"through": {"router": "exit-1", "internet": true, "route":
  "0.0.0.0/0"}` in the JSON, and no `lan`.
