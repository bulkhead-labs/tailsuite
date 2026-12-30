# 0070: A guard on every device of the Tailscale engine, and a name server in its labs

Status: **accepted** (2026-12-30). Built in #234, the last part of
[#171](https://github.com/bulkhead-labs/tailsuite/issues/171). Amends
[0043](0043-tailscale-engine-and-cleanup.md): the lab's containers and route approvers;
and [0068](0068-a-lan-in-the-lab.md): which devices have the guard, a line more in it, and
name lookups.

## Context

The guard of 0068 came with a LAN. This engine's labs have none yet, and need it more
than headscale's:

- **Its devices have a way out to the internet,** which they need for Tailscale's own
  servers. A route that's on and leads to no LAN, or an answer to a device that has just
  left, would go out there.
- **They have to look up names to join,** and the guard rejects some lookups (0068).

**This changes how every lab on this engine starts, with a LAN or without:** each has a
container more, the name server, and each device gets the guard before it joins.

**It hasn't run on real Tailscale yet.**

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

### Route approvers

- **The copy of the policy keeps them,** with users and groups as tags. One that no tag
  can stand for is left out and recorded, such as `autogroup:admin`: an API-only tailnet
  has no people. It used to refuse the run.
- **That changes no result.** Which routes are on goes by `tofu/` (0066).

## Rejected

- **An exception in the guard for the computer's name server.** It would be a way out to
  a real address in a LAN's range.
- **Stopping on a computer with such a name server.** Whoever works from the office they
  describe has one, and where Docker runs elsewhere tailsuite can't see it.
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
- **The guard on this engine's own network** (`TestTheGuardOnARealKernel`): three devices,
  started as the engine does, on a bridge with a way out, with the agent alone and a
  made-up tunnel. Each line taken out on each device is noticed and named.
- **Name lookups** (the same test): each device finds a name that only the lab's name
  server knows, while a route for every private address leads into its tunnel. Without
  the guard's line for the lab's network, none does. No lookup leaves the lab there.

## Consequences

- **What may leave a device on this engine:** what its own Tailscale client sends, to
  Tailscale's servers and relays and in search of a direct path to a peer. Nothing for an
  address of a LAN or of the tailnet, and nothing that came out of the tunnel. The lab's
  name server sends the lookups.
- **Every lab on this engine has one more container.** If it stops, devices can't look up
  names any more. Those that have joined go on without.
- **On a computer whose own lookups don't work, `up` fails at the first join,** as before.
- **Exit nodes will need more** ([#172](https://github.com/bulkhead-labs/tailsuite/issues/172)):
  the guard rejects everything that one would pass on.
