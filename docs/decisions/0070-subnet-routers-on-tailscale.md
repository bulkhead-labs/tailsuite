# 0070: Subnet routers on the Tailscale engine: a guard on every device, and two signs of a route

Status: **accepted** (2026-12-30). Built in #234, the last part of
[#171](https://github.com/bulkhead-labs/tailsuite/issues/171). Amends
[0043](0043-tailscale-engine-and-cleanup.md): the join, the lab's containers, route
approvers and attaching; [0068](0068-a-lan-in-the-lab.md): which devices have the guard,
a line more in it, and name lookups; and
[0069](0069-what-proves-a-path-behind-a-router.md): what shows that a route is on.

## Context

Labs on headscale have machines behind subnet routers (0068, 0069). This engine differs
in three ways:

- **Its devices have a way out to the internet,** which they need for Tailscale's own
  servers. A route that's on and leads to no LAN, or an answer to a device that has just
  left, would go out there.
- **They have to look up names to join,** and the guard rejects some lookups (0068).
- **Nobody has seen when Tailscale gives a router its rules** for a route that isn't on
  yet, or never will be. On headscale that was measured.

**This changes how every lab on this engine starts, with a LAN or without:** each has a
container more, the name server, and each device gets the guard before it joins.

**Nothing here has run on real Tailscale yet:** see
[what's left to show](#not-yet-shown-on-real-tailscale).

## Decision

### Every device has the guard, in every lab

- **Also a router whose route leads to no LAN, a device without a route, and a lab
  without a LAN.** Any device may advertise a route, and a container passes packets on
  where the computer does. In a lab without a LAN it's the late answer that the guard
  stops ([#240](https://github.com/bulkhead-labs/tailsuite/issues/240)).
- **So each has the two lines that only a router had:** what comes out of the tunnel goes
  by table 171, and what that table has no LAN for is rejected (0068 has them all).
- **It's set before any device joins.** Every device's kernel is asked for all of it once
  they have joined, and again when a command attaches to the lab. A machine's router is
  asked after each blocked probe and at the end of a run too (0069).
- **Labs on headscale have it only with a LAN,** as before: their nodes have no way out.

### The lab has a name server of its own

- **It's a container on the lab's network, `tailsuite-resolver`,** which passes lookups
  on to the name server that Docker gave it, unread. Each device gets its address as
  Docker's `--dns`.
- **So a device only ever asks an address on the lab's own network,** whichever name
  server the computer has: in a LAN's range, or `100.100.100.100` as with Tailscale's
  MagicDNS. The guard has no exception for either.
- **That container has no guard and needs none.** It isn't on the tailnet, no route leads
  to it, and no test can name it. A device or a machine can't have its name.
- **It's the image and the agent that the lab has anyway,** with no capability, setting
  or change to the computer that another container of the lab doesn't have.
- **One more line in the guard:** what a device sends to the lab's own network stays out
  of the tunnel, also when it takes a route that has that network in it. Otherwise a
  route such as `172.16.0.0/12` would swallow its lookups.

### Two signs that a route is on

**A machine's marker in its router's filter isn't enough here. The router's own network
map has to list the route too**, exactly as `tofu/` does.

- **Both are asked for** before the first probe, after each blocked probe to the machine,
  and at the end of a run. Without either, the lab isn't ready, or the result is UNKNOWN
  (`route-down`).
- **It's the list of addresses that the router may use** (`AllowedIPs` of its own node),
  not `PrimaryRoutes`, which leaves some out.
- **headscale lists a route there only where the policy lets the router itself use it**,
  so its labs go by the marker alone, as measured in 0069.

### What `tofu/` and the policy say

- **OpenTofu turns the routes on**, with the project's own module, in the same apply as
  the policy (0066). The API is never asked to do it otherwise.
- **The copy of the policy keeps route approvers,** with users and groups as tags. One
  that no tag can stand for is left out and recorded, such as `autogroup:admin`: an
  API-only tailnet has no people. It used to refuse the run.
- **When none is left, the copy has an empty section:** `"autoApprovers": {"routes": {}}`
  where admins approve every route, and `"autoApprovers": {}` where they approve only
  exit nodes. tailsuite hasn't seen Tailscale's API save either yet
  ([below](#not-yet-shown-on-real-tailscale)).
- **So Tailscale may turn on a route that `tofu/` doesn't list.** The lab leaves it on.
  A path over it is UNKNOWN (`route-not-enabled`) as anywhere (0066). What arrives by it
  goes to the lab's own LAN where the route leads to one, and is rejected otherwise. It
  can't make another path look closed: each deny needs
  its own router's marker, route and an answer to somebody else.
- **Routes that changed in `tofu/` since `up` need a new lab.** The lab's credentials
  aren't on disk (0043), so `test` can't turn one on. It stops with exit 3, as for a
  changed policy.

## Rejected

- **An exception in the guard for the computer's name server.** It would be a way out to
  a real address in a LAN's range.
- **Stopping on a computer with such a name server.** Whoever works from the office they
  describe has one, and where Docker runs elsewhere tailsuite can't see it.
- **The API's list of routes as the second sign.** It says what was decided, not what the
  router has, and an attached lab can't ask.
- **The guard only on devices with a route.** #240 would stay, and a rule for which
  devices need it is one more thing to get wrong.

## Evidence

Measured 2026-12-30 on Docker 26.1.5 with Tailscale 1.102.5 nodes and made-up ranges.
The tests named here run in CI, on every pull request that's ready.

- **Nothing leaves** (`TestNothingGoesPastTheLAN`, on headscale, whose devices have a
  default route to a sink that counts):
  - A router whose route leads to no LAN passes nothing on. With rule 100 taken out, its
    sink counts the ping.
  - In a lab without a LAN, what a device has for one that left is rejected. With the
    `throw` for the tailnet's range taken out, the sink counts it.
- **The guard on this engine's own network** (`TestTheGuardOnARealKernel`): five devices,
  started as the engine does, on a bridge with a way out, with the agent alone and a
  made-up tunnel. Each line taken out on each device is noticed and named.
- **Name lookups** (the same test): each device finds a name that only the lab's name
  server knows, while a route for every private address leads into its tunnel. Without
  the guard's line for the lab's network, none does. No lookup leaves the lab there.
- **This engine's copy, markers, readiness and checks**
  (`TestTailscaleCopyRoutesOnHeadscale`): one path to a machine is proven open and two
  closed, a route that `tofu/` doesn't list isn't on, and its router has no rule for the
  machine there, though the policy has one. The routers' own routes, which headscale
  doesn't list, are added from another device's map. It shows nothing of what Tailscale
  does.
- **The second sign, in network maps from real Tailscale:** headscale 0.29.6's source has
  125 sets of them, taken in April 2026 to compare itself with (read 2026-12-30).
  - A router's own map listed 593 of the 593 routes that were on, and none of the 32 that
    were advertised and off.
  - Its `PrimaryRoutes` had 475 of the 593.
  - Of 2,392 routes that a router's filter let a device in to, 2,019 were in that
    device's map. For the other 373, another router had the same route on, which this
    engine refuses (0066).
  - They're of settled tailnets, so they say nothing of the order in which things arrive.

## Not yet shown on real Tailscale

`TestSubnetRoutes` is written for one `branch-run`, and asks:

1. Does the project's own module turn a route on, for a device that joined with an auth
   key?
2. Does a machine's marker reach its router's filter within the 60 seconds that a lab
   waits?
3. Do the marker, the policy's rule and the route all stay away from a router whose route
   `tofu/` doesn't list?
4. Does the guard hold on devices with a real way out? It asks their kernels, and sends
   nothing past a LAN.

It also logs, without failing on it, whether a denied device gets no route or no answer,
and whether an approver turned on a route that was advertised before the policy came.

`TestNoApproverIsLeft` asks one more thing in the same run, on two tailnets of its own:

5. Does the API save a copy in which no approver is left? The engine starts a lab for
   each of the two empty sections above, and OpenTofu saves the copy, as in any run. The
   API can't be taken to: on 2026-12-31 it refused empty lists in `ssh` rules that
   recordings had as saved (0065).

If 1 is false, subnet routes go back to refused on this engine. If 2 or 3 is, the
router's own map has to do alone. If 5 is, the copy has to leave the whole section out.
Until then, `up` for such a project would stop with the API's reason, and nothing would be
proven.

## Consequences

- **What may leave a device on this engine:** what its own Tailscale client sends, to
  Tailscale's servers and relays and in search of a direct path to a peer. Nothing for an
  address of a LAN or of the tailnet, and nothing that came out of the tunnel. The lab's
  name server sends the lookups. All of this is about IPv4: the
  guard has no lines for IPv6, which Docker leaves off unless its settings turn it on
  ([#248](https://github.com/bulkhead-labs/tailsuite/issues/248)).
- **Every lab on this engine has one more container.** If it stops, devices can't look up
  names any more. Those that have joined go on without, but `test` stops with exit 3 and
  names the container, as for any other of the lab's that has stopped.
- **An approver may turn on the same range for a second router.** Devices may then get the
  route through that one, and the lab wouldn't get ready: exit 3, not a wrong result.
  That's reasoned from the code. The run logs whether an approver does it at all.
- **On a computer whose own lookups don't work, `up` fails at the first join,** as before.
- **Exit nodes will need more** ([#249](https://github.com/bulkhead-labs/tailsuite/issues/249)):
  the guard rejects everything that one would pass on.
