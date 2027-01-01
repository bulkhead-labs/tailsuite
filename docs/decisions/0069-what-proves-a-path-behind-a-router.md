# 0069: What proves a path to a machine behind a router

Status: **accepted** (2026-12-30). Built in #233, the second of three parts of
[#171](https://github.com/bulkhead-labs/tailsuite/issues/171), on headscale. Amends
[0016](0016-engine-interface-capabilities.md): subnet routes are native there, and what
a lab waits for; [0026](0026-test-runner.md): whose filter proves a deny, and what "no
route" shows; [0062](0062-one-end-sends-first.md): whose turn it is behind a router;
and [0066](0066-tofus-list-says-which-routes-are-on.md) and
[0068](0068-a-lan-in-the-lab.md): labs have LANs now.

## Context

A deny is proven by three things (0026): the probe was dropped, the target's own
filter has nothing for it, and somebody else gets through. A machine behind a subnet
router has no filter. Its router's decides, and that raises a problem:

**A route that isn't on looks just like a policy that says no.** The router's filter has
nothing for anyone in that range, the device has no route, and the probe goes
unanswered. A router that's down or doesn't forward looks much the same. Read as a
deny, each would be a PASS for a policy that allows the path in production.

## Decision

### Turning routes on

- **In a lab where some device advertises an IPv4 route, every device accepts routes.**
  So the lab shows what the policy allows. A real Linux device has to be told to, with
  `tailscale set --accept-routes`
  ([Tailscale's docs](https://tailscale.com/docs/features/subnet-routers), read
  2026-12-30).
- **Each apply turns on exactly the routes that `tofu/` lists and `lab.yaml`
  advertises, and turns the rest off, before it sets the policy.** So a machine's
  marker, below, comes together with the policy's own rules for it.
- **A lab without routes is started with the same commands as before.** A test holds
  that.

### A marker for each machine

The lab already waits for a marker: a rule from an address that no node has. **Each
machine whose route is on gets one of its own**, a grant from that address to exactly
the machine's, on a second port.

- **It reaches the router's filter only while a route that's on holds the address.** So
  it shows that this router serves this machine, under this apply's policy.
- **The policy's own rules don't show that.** headscale gives a router every rule that
  overlaps one of its routes, whole. With `10.26.0.0/25` on, and `10.26.0.0/24`
  advertised and off, a rule for `10.0.0.0/8` is there, and names a machine at
  `10.26.0.200` that nobody can reach.
- **A machine gets none when its router isn't the only device with a route to it.** Every
  path to it is REFUSED or UNKNOWN before any probe (0066).

### No probe before the routes are there

Besides what it waited for before, and in the same 30 seconds, the lab waits until:

1. each router's filter holds the marker of each of its machines;
2. each device that this filter lets in to a machine has the route from that router in
   its network map, **and its kernel sends the machine's address through the tunnel.** A
   map alone is no proof of a route.

A lab that isn't ready by then ends the run with exit 3, and says what's missing.

### After a blocked probe

These questions are asked in this order, **of the router, after each blocked probe**.
The first "no" decides:

| Question | If not, it's UNKNOWN as |
|---|---|
| Can the router's filter be read, now? | `filter-unreadable` |
| Does it hold this machine's own marker? | `route-down` |
| Does the router's kernel say that its guard is whole, and that it forwards to its LANs (`CheckGuard`, 0068)? | `route-down`, with the kernel's words |
| Does the machine answer somebody else on this port, over the same protocol? | `control-dead` |
| Is it sure that the filter has nothing for this source, to this address and port? | `filter-may-admit` |

- **A filter that a run read earlier isn't used here**, unlike for a device: the router
  may have broken since.
- **A rule counts by its destination too** (`Filter.Admits`). For a device, every rule in
  its filter is about itself. A router's has rules for itself and for every machine.
- **The positive control goes through the router.** It's another device that the
  router's filter lets in, never the router.
  - **When the filter lets in nobody else, it's the router, from its own side of the
    LAN** (`"onLAN": true`). That's weaker, since it doesn't cross the tailnet, and a
    result says which it was. That the router forwards is asked of its kernel.
  - **When a device that's let in gets no answer, that isn't enough.** The way there may
    be what's broken, so the result is UNKNOWN.
- **"No route" is a deny only with all five.** Its words are "guest holds no route to the
  LAN office".
- **An open path needs the machine's own answer**: its name and the probe's value, or
  for a ping, its agent's word that it holds the address.
- **At the end of a run**, each machine's marker and each router's kernel are asked
  again. If another process turned a route off meanwhile, nothing of the run is proven.

### Whose turn it is

The tunnel is between the device and the router, so those are the two ends that take
turns (0062). Paths to two machines behind one router share it.

## Rejected

- **A marker for each route, or one for all.** Both engines give a router a rule that
  overlaps a route which is off, so a wide route's marker shows too early.
- **headscale's own list of routes as the proof.** It says what headscale decided, not
  what the router has.
- **The router's own reach as the usual control.** It would hide a tunnel that's down.
- **Taking a device's `no route` as a deny on its own**, as for a peer. A route that's off
  gives the same.

## Evidence

On headscale 0.29.6 with Tailscale 1.102.5 nodes, on Docker 26.1.5, 2026-12-30. The
tests named here also run in CI, on every pull request that's ready.

- **`TestLANs`**: two routers, a rule in the shape of Tailscale's own example for subnet
  routers, and 18 tests over TCP, UDP and ping. The 16 right ones pass and the 2 wrong
  ones fail. Of the denies, some sources have a route to the LAN and some have none.
- **Broken on purpose, one at a time, in the same lab** (four denies and an allow each;
  all are UNKNOWN, while the paths to the other LAN are still proven):

  | What's broken | What the results say |
  |---|---|
  | headscale turns the route off | `route-down`: "office-router isn't serving 10.28.0.0/24 in the lab" |
  | The router's kernel drops what comes from the tailnet | `route-down`: "the check that office-router forwards to its LANs and nowhere else failed" |
  | The router is stopped | `filter-unreadable`: "office-router's packet filter couldn't be read: the router may be down" |
  | The machine is stopped, or its listeners are changed | `moved`: its agent is asked at the end of each run what it listens on |

- **`TestLANsOnHeadscale`**: the overlapping rule above, on a real router; a route taken
  out of `tofu/` goes off with the next apply; a route that another process turns off,
  and a router that no longer forwards, are each noticed at the end of a run. **A
  restarted router** has lost its guard and its login, so nothing reaches its LAN, and
  the next command stops.
- **`TestLANDeny`** breaks each of the five conditions in code, for each protocol, for a
  deny and an allow. None reads as blocked.
- **The old wait isn't enough.** With the policy set before the route was turned on, and
  nothing else to wait for, the lab was ready 3 times of 3 while the router's filter had
  nothing for a path that the policy allows. The machine's marker was missing each time,
  and came within half a second of turning the route on.
- **Route approvers** (headscale's `policy check`, 2026-12-30):

  | In `autoApprovers.routes` | headscale 0.29.6 |
  |---|---|
  | A tag that isn't in `tagOwners`, one that differs in case from one there, or a group that isn't in `groups` | Rejects the policy |
  | `*`, an address, `autogroup:member` or a mistyped autogroup as an approver | Rejects the policy |
  | A route that's a bare address, a host's name, `*` or a first-last range | Rejects the policy |
  | A login that no user has, a group in an identity provider, `user:*@example.com`, `[]`, an IPv6 range | Accepts it |
  | `null` for the approvers, `10.20.0.5/24`, `::ffff:10.20.0.0/120` | Accepts it |

  Nobody has asked Tailscale's API. Its [docs](https://tailscale.com/docs/reference/syntax/policy-file)
  (read the same day) give an approver as a login, a group, an autogroup or a tag, and
  a route only as a prefix.
- **Measured while planning**, 2026-12-29 and 30, the same versions: with the route turned
  on first, the marker came with the policy's own rules within 0.24 s, 3 times of 3.

## Consequences

- **On headscale, a suite's first run proves allowed and denied paths to machines behind
  a router.** On the Tailscale engine too, since
  [0070](0070-subnet-routers-on-tailscale.md), where a router has to show a second sign
  that the route is on.
- **Still about devices alone:** the matrix, the headline, the baseline checks and the
  diff ([#173](https://github.com/bulkhead-labs/tailsuite/issues/173),
  [#174](https://github.com/bulkhead-labs/tailsuite/issues/174),
  [#146](https://github.com/bulkhead-labs/tailsuite/issues/146)). `up`, `test` and `diff`
  say so.
- **`diff` builds the LANs too**, though it doesn't compare them, so that its labs are
  the ones that `test` proves. So beside an `up` with the same LAN it stops (0068).
- **headscale no longer checks route approvers**, since its copy has none, and one
  mistake there used to stop the run. So tailsuite reads them when it reads the project
  (`Resolver.ApproverWarnings`), and **warns** of an approver or a route that the policy
  doesn't settle, with its line and the fix. It's no error: it changes no path in the
  lab.
  - A name it can't tell is said to be one, never to be nobody's.
  - It doesn't warn of a form that Tailscale's docs give, such as a login or a role that
    `lab.yaml` says nothing of, nor look into a group's members.
  - It does warn of the last row in the evidence above: the docs don't say what
    those mean.
- **In a lab without a LAN, a router with a route has no guard on headscale**, since it
  comes with a LAN there (0068). Those nodes have no way out of the lab. The Tailscale
  engine's do, and each has the guard (0070).
- **Each blocked probe costs two more questions** to the router, one for its filter and
  one for its kernel.
- **A change to a LAN in `lab.yaml` needs a new lab**, as any change to a device does. A
  route that `tofu/` turns on or off doesn't.
- **An exit node will need another sign.** headscale gives one every rule (read, not
  measured), so a machine's marker would show there without its route.
  [#172](https://github.com/bulkhead-labs/tailsuite/issues/172) has to settle that.

  **Amended by [0071](0071-exit-nodes-and-a-stand-in-internet.md):** for a path to the
  internet, it's also asked for `0.0.0.0/0` in its own network map. **Still open for a
  machine on a LAN whose router is an exit node too:** with the exit node on and the LAN's
  route off, the machine's marker is there, and so is `0.0.0.0/0`. The engine part of #172
  has to settle that before a lab turns on an exit node that's also a router.

  **Amended by [0071](0071-exit-nodes-and-a-stand-in-internet.md):** settled in
  [#255](https://github.com/bulkhead-labs/tailsuite/issues/255). A second marker, from the
  machine's address to the router's, puts the LAN's route in the router's own map, exactly
  while it's on. While the lab's devices use an exit node, each has a route to everywhere, so
  a path to a LAN that's closed is dropped there and never ends as "no route".

  **Measured since**, by `TestExitNodeOnHeadscale` (#255), where the first of these says
  "read, not measured": an exit node's filter has other people's rules too, and a machine's
  marker stays in it while the LAN's route is off.
