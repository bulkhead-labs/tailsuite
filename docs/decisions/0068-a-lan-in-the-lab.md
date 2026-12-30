# 0068: A LAN in the lab: its real range, and nothing past it

Status: **accepted** (2026-12-30). Built in #237, a part of
[#171](https://github.com/bulkhead-labs/tailsuite/issues/171). Amends
[0003](0003-docker-one-container-per-node.md): which clashes over a range are real;
[0019](0019-docker-sandbox.md): a network with a range, a role for its machines, and
a node that forwards; and [0042](0042-sandbox-isolated-gateway.md): a LAN leaves the
host no address on any Docker version.

## Context

A lab has to rebuild the network behind a subnet router with its real range
([0003](0003-docker-one-container-per-node.md)), so that a policy's addresses mean
what they mean in production. Three things get in the way:

- **The user may be on that very network.** Docker normally gives the computer an
  address and a route in each network's range, and those would take the place of the
  real network.
- **Something else may have the range,** and then the lab can't.
- **A router forwards.** On the Tailscale engine every device has a way out to the
  internet, so a packet for an address like the office's could leave the lab, and
  reach a real machine that has it.

**No command builds a LAN yet.** This is the network and the guard. The engines use
them in [#233](https://github.com/bulkhead-labs/tailsuite/issues/233), and until then
every path to a machine behind a router is REFUSED
([0066](0066-tofus-list-says-which-routes-are-on.md)).

## Decision

### The network

**One Docker network for each LAN, made the same way on every Docker version:**

| Option | Why |
|---|---|
| Internal | It has no way out of the computer |
| The subnet is the LAN's range | 0003 |
| `com.docker.network.bridge.inhibit_ipv4` | The computer gets no address and no route in the range |
| The gateway is an address that nothing has | Docker 26 keeps the first address back for one otherwise, and a machine can have the first |

- **A machine is a container that runs the node agent alone.** It has its own address
  from `lab.yaml`, one route, to its own range, no TUN device, and no capability at
  all, not even Docker's usual ones. Its role is `machine`.
- **Only the router joins the LAN and the tailnet.** Forwarding is the setting
  `net.ipv4.ip_forward` of its own network namespace, given when its container is
  created, because `/proc/sys` is read-only inside. It gets no other privilege than
  any device has.
- **tailsuite picks the router's address,** and the one for the gateway: the highest
  that neither a machine nor this computer has.
- **LANs are created before the lab's own network,** so that Docker picks that one's
  range around them.
- **An IPv6 LAN isn't built.** Every path to one is REFUSED (0066).

### The guard

**Every device gets these routing rules before it joins, when the lab has a LAN.** They
take the `NET_ADMIN` it already has, and live in its own network namespace.

```sh
# On a router, for each of its LANs. eth1 is whichever interface has its LAN address.
ip route add 10.20.0.0/24 dev eth1 src 10.20.0.254 table 171
ip rule add pref 101 to 10.20.0.0/24 lookup 171
# On a router, once.
ip route add unreachable default table 171
ip rule add pref 100 iif tailscale0 lookup 171
# On every device, routers included: for each LAN, and for the tailnet's own range.
ip route replace throw 10.20.0.0/24 metric 4096
ip route replace throw 100.64.0.0/10 metric 4096
```

- **What a router gets from the tailnet goes to one of its LANs, or is rejected,**
  also where the route it advertises is wider than they are.
- **What a device sends to a LAN, or to the tailnet, goes through the tunnel or
  nowhere.** Two things would use the default route otherwise. A Tailscale client
  looks for a direct path to each address of its peers, and a router's address on its
  LAN is one. And an answer to a device that has just left the tailnet has no route
  through the tunnel any more.
- **Rule 101** keeps a router on its own LAN when it also takes another router's
  wider route.
- **The interface is found by its address.** Docker doesn't number them in the order a
  node joins its networks, and the kernel takes a route through the wrong one without
  a word.
- **The kernel can be asked** (`engine.CheckGuard`), in two ways, and neither sends
  anything:
  - **Is each rule there?** Every line above is looked for in what the kernel lists
    (`ip rule show`, `ip route show table all`). A line in other words counts as
    missing.
  - **Where would a packet go?** `ip route get` says so for one from the tailnet, to
    each LAN, past them all, and to the lab's own network, and for a device's own, to
    each LAN and to the tailnet. For a router's own LANs the answer has to name table
    171 as well as the interface. Only the kernel's two words for "unreachable" count
    as rejected. Anything else is an error.
- **Neither way is enough alone.** On a node without a default route, as in all of
  headscale's labs, a packet for another network has nowhere to go with the guard or
  without it, so the second way can't tell that a `throw` is gone. The first way
  can't tell that something else goes before the guard. The lab's own network is
  asked about because every router has a route there: that question means something
  on any lab.
- **What it can't notice:** it asks about one address in each range. A rule or a route
  that something else adds before the guard's, for other addresses only, isn't
  found. Nothing in a node adds one.
- **A router can answer everything only once it has joined.** Before, it has no route
  to any tailnet address, and where `rp_filter` is on, a kernel won't judge a packet
  from an address it has no route to. So before a device joins, `Guard` checks that
  its kernel has every rule, and where its own packets would go.

### When the range is in use

| What has the range, or a part of it | Is it a clash? |
|---|---|
| This computer: an interface, or a route | **No.** Each side keeps to its own, except at the computer's own address: where its `rp_filter` is 0, it answers for that one on the lab's network too. Where it knows that address, tailsuite gives it to nothing of the lab's own, and no test can name it |
| Another Docker network, of any driver | Yes. Docker refuses to hold both |
| Another tailsuite lab | Yes, for the same reason. The message says which `tailsuite down` frees it |
| This computer has a machine's own address | Yes. It can answer for it on the lab's network, and win |
| Docker's networks for a swarm, a template for others (`--config-only`), or one whose addresses a plugin gives out | No. Docker keeps those ranges apart |
| Podman | Yes. It always gives the computer an address in the range (0042) |

- **One pure function finds them** (`docker.Clashes`), from Docker's networks, this
  computer's addresses and the LANs. Each message names the range and the fix.
- **An error in reading any of these stops the run.** It never means "no clash". Nor
  does an answer that can't be one: a computer without a name, or without any address.
- **Docker's own refusal gets the same words,** for a network that came in between.
- **Where Docker runs on another computer, in a virtual machine or without root, or
  tailsuite in a container,** this side's addresses don't matter, and nothing can read
  those of the other side.
  Then `CheckRanges` and `HostAddrs` say that they **aren't known, and why**, which is
  another answer than "none has a machine's address".
  - tailsuite compares the name Docker gives for its computer with this one's. So
    another computer with the same name is taken for this one.
- **What a ping can't show then.** If Docker's computer has a machine's own address, it
  can answer in the machine's place. Over TCP and UDP the answer carries the machine's
  name, so that never passes for the machine. A ping's answer carries none. So where
  the addresses aren't known, an answered ping proves neither that a path is open nor,
  as the control for a deny, that the machine is there.
  [#233](https://github.com/bulkhead-labs/tailsuite/issues/233) has to refuse a ping to
  a machine there, with the reason it was given, and to ask again for each `test`,
  since a computer's addresses change.
- **One range, one lab at a time on a computer.**

## Rejected

- **`gateway_mode_ipv4=isolated`, as the lab's own network has (0042).** Only Docker 28
  and later have it. With one way for all, what a test shows on one version is what
  every user gets.
- **Firewall rules for the guard.** Tailscale's client manages the firewall in the same
  container, and one question to the kernel covers routes.
- **Stopping when the computer is on the LAN's range.** It would lock out whoever works
  from the office they describe.
- **A different range in the lab, translated.** 0003 has the reasons.
- **Leaving `10.0.0.0/8` and the like to the user:** a prompt, or a flag to go on
  regardless. Each clash either breaks the lab or doesn't.

## Evidence

Measured 2026-12-30 with made-up ranges, on Docker 26.1.5. The tests named here pass
on 28.0.4 too, in CI, which runs them on every pull request.

- **The network** (`TestALANOfItsOwn`): the computer has no address and no route in the
  range, and has both for a network with a way out, so the test can tell. A machine
  has the first address of its range, one route, and no capability, and still
  listens on port 22. A router's container has what any other device's has, and
  forwards.
- **A clash** (`TestALANsRangeInUse`): another lab, and a Docker network with the same
  range, a wider one or a narrower one, each stop the check, and Docker refuses each
  in the same words.
- **The guard** (`TestNothingGoesPastTheLAN`): a lab on headscale with three LANs, one
  router with two of them, and routes as wide as `10.0.0.0/8`. Each device has a
  default route to a sink that counts packets.
  - Each sink counts one packet sent there on purpose.
  - Every machine answers by name over TCP, UDP and ping.
  - After traffic for addresses past the LANs, the client's own search for a direct
    path to a router's LAN address, and an answer to a device that has left, the
    sinks have still counted only that one.
- **Whether the check notices** (the same test, at its end). Each rule is taken out on
  its own, on `laptop` and on both routers, in four kinds of lab: with and without a
  default route, and with both routers' overlapping routes on or only one's. That's 22
  rules, 88 cases, and each is noticed and named. So is each route or rule put before a
  whole guard, in 22 more without a default route.
  - The check as it was first built, which only asked where a packet would go, noticed
    16 of the 22 with a default route, and 3 without one. It was the same whichever
    routes were on, and on a lab that never had a default route.
  - It missed a rule 101 and a router's `throw` for its own LAN everywhere. The second
    changes nothing while rule 101 is there. It's checked like the others.
- **What each line of the guard is for.** The same test with one taken out:

  | Without | What the test finds |
  |---|---|
  | Rule 100 | On a router: packets for an address past the LANs, inside its route |
  | `throw` for a LAN | On each device: the client's search for a direct path to a router's address there |
  | `throw` for the tailnet's range | On a router: the late answer |
  | Rule 101 | Nothing leaks, but a router that takes another one's wider route sends what it has for its own LAN into the tunnel |
- **The sink is inside each device,** at the far end of a cable (a veth pair). One in
  another container would show nothing: Docker's own rules drop a packet to an
  outside address between two containers on an internal network.
- **An interface's number says nothing:** the LAN was `eth0` in a container that joined
  it second, and the kernel took a route through the other interface.
- **A question before joining** gets "Cross-device link" from every source, with
  `rp_filter` at 2, as Tailscale's interface has it here.
- **Docker's source** (28.5.2 and 26.1.5, read 2026-12-30): a swarm's ranges and the
  local ones are kept apart, a `--config-only` network holds no range, and public
  names are looked up from the container's network namespace. With a name server
  inside a LAN's range, four packets left by the default route without the guard, and
  none with it.

## Consequences

- A lab without a LAN is the same as before: no rule, no question to Docker, no other
  option on its network or its containers.
- `diff` builds labs of its own, so beside an `up` with the same LAN it will stop.
- **Not covered: the guard also stops lookups by some name servers.** On a lab with
  internet, Docker looks up public names from inside the device's own network
  namespace, so the guard applies to what it sends. No lab has both yet.
  [#234](https://github.com/bulkhead-labs/tailsuite/issues/234) has to settle it, and
  [#240](https://github.com/bulkhead-labs/tailsuite/issues/240) too, if every node on
  that engine gets the `throw` for the tailnet's range.
  - **This computer's name server is in a LAN's range:** measured, above.
  - **It's `100.100.100.100`,** as on a computer that runs Tailscale with MagicDNS.
    That's in the tailnet's range, and until a device joins, nothing but the guard's
    `throw` covers it. So its lookups before then would be rejected, those for
    Tailscale's own servers included, and it couldn't join. **This is reasoned** from
    the rules and from Docker's source, **and not measured.**
  - **A way that keeps the guard whole:** a resolver in a container of its own on the
    lab's network, given to each device as its name server (Docker's `--dns`). That
    container isn't on the tailnet and no route or test leads to it, so it needs no
    guard, and its lookups leave as any other container's do.
