# 0068: A LAN in the lab: its real range, and nothing past it

Status: **accepted** (2026-12-30). Built in #237, a part of
[#171](https://github.com/bulkhead-labs/tailsuite/issues/171). Amends
[0003](0003-docker-one-container-per-node.md): which clashes over a range are real;
[0019](0019-docker-sandbox.md): a network with a range, a role for its machines, and
a node that forwards; and [0042](0042-sandbox-isolated-gateway.md): in a lab with a
LAN, the computer isn't on the lab's internal networks at all, on any Docker version.

## Context

A lab has to rebuild the network behind a subnet router with its real range
([0003](0003-docker-one-container-per-node.md)), so that a policy's addresses mean
what they mean in production. Four things get in the way:

- **The user may be on that very network.** Docker normally gives the computer an
  address and a route in each network's range, and those would take the place of the
  real network.
- **The computer hears everything on a Docker bridge,** with an address there or
  without. When a node is gone, it can answer in its place, take the packet, and
  forward it to a real network.
- **Something else may have the range,** and then the lab can't.
- **A router forwards.** On the Tailscale engine every device has a way out to the
  internet, so a packet for an address like the office's could leave the lab, and
  reach a real machine that has it.

**No command builds a LAN yet.** This is the network and the guard. The engines use
them in [#233](https://github.com/bulkhead-labs/tailsuite/issues/233), and until then
every path to a machine behind a router is REFUSED
([0066](0066-tofus-list-says-which-routes-are-on.md)).

**Amended by [0069](0069-what-proves-a-path-behind-a-router.md):** labs on
headscale have them now. **And by [0070](0070-subnet-routers-on-tailscale.md):** so has
the Tailscale engine, and there every device has the guard, in every lab.

## Decision

### The network

**One Docker network for each LAN, made the same way on every Docker version:**

| Option | Why |
|---|---|
| The driver is `macvlan`, with an empty `parent` | The computer isn't on it, see below. An empty one is said, since Docker's settings can name a default, and that would be a real network card |
| Internal | No node gets a default route there |
| The subnet is the LAN's range | 0003 |
| The gateway is an address that nothing has | Docker 26 keeps the first address back for one otherwise, and a machine can have the first |

**The computer isn't on it, so nothing can answer or take a packet but the LAN's own
nodes.** On a bridge, the computer is one more listener. On a macvlan network, Linux
hands what a node sends to the network's other nodes. The rest goes to the network's
own dummy device, which drops it: ARP, and a packet for a node that's gone or for an
address nobody has. So it doesn't matter there how the computer is set up
(`proxy_arp`, `rp_filter`, forwarding, its firewall), nor which addresses it has, nor
whether tailsuite can read any of it.

**One of those settings gets into the nodes, so it's turned off there.** A container
starts with the computer's `proxy_arp`. With that on, a router that takes a route over
the lab's own range answers on the lab's network for a node that's gone, and sends its
packets into the tunnel. They stay in the lab, but a node would seem to answer for
another. So every container of a lab with a LAN is created with `proxy_arp` at 0. That
takes no privilege, and how it's said depends on the Docker version:

| Docker | For all interfaces, and for later ones such as the tunnel | For each interface that Docker makes |
|---|---|---|
| Up to 26 | `net.ipv4.conf.all.proxy_arp` and `net.ipv4.conf.default.proxy_arp` | `net.ipv4.conf.eth0.proxy_arp`, and so on for each network. The interfaces are there before the settings, so the default doesn't reach them |
| From 27 (API 1.46) | The same | The endpoint's option `com.docker.network.endpoint.sysctls`. From API 1.48, Docker refuses the names |

- **The lab's own network is made the same way in a lab with a LAN,** when it's
  internal, as headscale's is. The sandbox does it by itself once a run has a LAN, and
  refuses a LAN that comes after another network. A later command that attaches to the
  lab knows that it has one by its networks' driver.
- **A lab network with a way out stays a bridge,** as the Tailscale engine's is: the
  computer is the way out. It has an address and a route there, so it doesn't answer
  for a node that's gone (measured, below).
- **A Docker that can't make such a network gets no LAN.** The error says what it
  takes, and there's no falling back to a bridge.

- **A machine is a container that runs the node agent alone.** It has its own address
  from `lab.yaml`, one route, to its own range, no TUN device, and no capability at
  all, not even Docker's usual ones. Its role is `machine`.
- **Only the router joins the LAN and the tailnet.** Forwarding is the setting
  `net.ipv4.ip_forward` of its own network namespace, given when its container is
  created, because `/proc/sys` is read-only inside. It gets no other privilege than
  any device has.
- **tailsuite picks the router's address,** and the one for the gateway: the highest
  that no machine has.
- **LANs are created before the lab's own network,** so that Docker picks that one's
  range around them, and the sandbox knows to keep the computer off it.
- **An IPv6 LAN isn't built.** Every path to one is REFUSED (0066).

### The guard

**Every device gets these routing rules before it joins, when the lab has a LAN** or a
way out (0070). They take the `NET_ADMIN` it already has, and live in its own network
namespace.

```sh
# On a router, for each of its LANs. eth1 is whichever interface has its LAN address.
ip route add 10.20.0.0/24 dev eth1 src 10.20.0.254 table 171
ip rule add pref 101 to 10.20.0.0/24 lookup 171
# On every device, routers included (amended by 0070: the first two were a router's
# alone, and the third is new). 172.18.0.0/16 is whatever range the lab's network has.
ip route add unreachable default table 171
ip rule add pref 100 iif tailscale0 lookup 171
ip rule add pref 102 to 172.18.0.0/16 lookup main
# And for each LAN, and for the tailnet's own range.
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
- **The kernel can be asked** (`engine.CheckGuard`), in three ways, and none of them
  sends anything:
  - **Is the computer off the device's networks?** Its interface on each has to be a
    macvlan one (`ip -d link show`): on a router's LANs, and on the lab's own network.
    That one may be a bridge only where the device's way out goes through it.
  - **Is each rule there, and nothing before it?** Every line above is looked for in
    what the kernel lists (`ip rule show`, `ip route show table all`). A line in other
    words counts as missing. Any other rule up to 102 is an error, but for the kernel's
    own first one, and so is anything else in table 171. So is a route in the `local`
    table that isn't there for one of the node's own addresses: the address itself,
    `127.0.0.0/8`, or the broadcast address of its network. With any other `local`
    route, the node would answer a ping in a machine's place.
  - **Where would a packet go?** `ip route get` says so for one from the tailnet, to
    each LAN, past them all, and to the lab's own network, and for a device's own, to
    each LAN and to the tailnet. For a router's own LANs the answer has to name table
    171 as well as the interface. Only the kernel's two words for "unreachable" count
    as rejected. Anything else is an error.
- **None of them is enough alone.** On a node without a default route, as in all of
  headscale's labs, a packet for another network has nowhere to go with the guard or
  without it, so the last question can't tell that a `throw` is gone. The list can't
  tell whether a router forwards.
- **What a router passes on is checked whole:** the list leaves it one table, which has
  its LANs and nothing else.
- **What it can't notice:**
  - **A route in the main table that covers only some addresses of a range,** for what
    a device sends itself. It asks about one address in each range. Nothing in a node
    adds such a route.
  - **What a macvlan network hangs on.** One without a parent and one on a real network
    card look the same from inside a node. What rules the card out is the empty
    `parent` that the sandbox gives Docker, and a unit test holds that.
- **A router can answer everything only once it has joined.** Before, it has no route
  to any tailnet address, and where `rp_filter` is on, a kernel won't judge a packet
  from an address it has no route to. So before a device joins, `Guard` checks that
  its kernel has every rule, and where its own packets would go.

**Amended by [0071](0071-exit-nodes-and-a-stand-in-internet.md#the-stand-in-and-the-exit-nodes-guard):**
the lab's stand-in for the internet is one more network like a LAN's, whose router is the
exit node. That device has these rules for it too. Its address there is a `/32`, and its
kernel rejects what it would pass on over IPv6.

### When the range is in use

| What has the range, or a part of it | Is it a clash? |
|---|---|
| This computer: an interface, a route, or a machine's own address | **No.** It isn't on the LAN, so each side keeps to its own |
| Another Docker network, of any driver | Yes. Docker refuses to hold both |
| Another tailsuite lab | Yes, for the same reason. The message says which `tailsuite down` frees it |
| Docker's networks for a swarm, a template for others (`--config-only`), or one whose addresses a plugin gives out | No. Docker keeps those ranges apart |
| Podman | Yes. It puts a network like this on the computer's own network card ([its documentation](https://docs.podman.io/en/latest/markdown/podman-network-create.1.html), read 2026-12-30), and on its bridges the computer has an address (0042) |

- **One pure function finds them** (`docker.Clashes`), from Docker's networks and the
  LANs. Each message names the range and the fix.
- **An error in reading any of these stops the run.** It never means "no clash".
- **Docker's own refusal gets the same words,** for a network that came in between.
- **It's the same wherever Docker runs:** on this computer, on another one, or in a
  virtual machine. Nothing has to be asked of that computer.
- **One range, one lab at a time on a computer.**

## Rejected

- **A bridge without an address for the computer,** which this was first
  (`com.docker.network.bridge.inhibit_ipv4`, or `gateway_mode_ipv4=isolated` as in
  0042). The computer still hears everything on it. Each way to live with that left
  something open:
  - **Permanent neighbour entries on the router** close the way from a router to its
    machines. A machine has no `NET_ADMIN`, so it can't have them, and its answers to a
    router that just stopped could still be taken. Nor can headscale's node.
  - **Reading the computer's settings, and stopping,** can't be done where Docker runs
    elsewhere, and they can change while the lab runs.
- **Reaching a LAN by a macvlan network on a real network card.** It would be the real
  network.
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

- **Who answers for a node that's gone,** on each kind of network. Three containers
  stood for the computer, a router and a machine, on the kernel's own bridge and
  macvlan devices, with Docker's rules for an internal network. The settings were those
  of the first container, not of the computer it ran on. The router and the machine
  each pinged the other, and an address that no node has, three times.

  | The computer | On a bridge without an address for it | On a macvlan network |
  |---|---|---|
  | `proxy_arp` 1, `rp_filter` 0, not on the range or on it | **It answered both that it has the address. All 6 packets left it** | Nobody answered, 0 left |
  | `proxy_arp` 0, `rp_filter` 0, and the missing address is its own | It took the 3 pings. None was answered in the lab: its replies left by its own route | The same, nobody and 0 |
  | `proxy_arp` 0, `rp_filter` 0, and it has the address of a machine that's **up** | Both answered. One ping each way was lost, and one packet left | The machine answered all, 0 left |
  | `proxy_arp` 1, `rp_filter` 1 or 2 | Nobody, 0 | Nobody, 0 |
  | `proxy_arp` 1, `rp_filter` 0, forwarding policy `DROP` | It answered both, and dropped what it got | Nobody, 0 |

  - On the macvlan network the computer's firewall counted no packet in any of 10 such
    cases. On the bridge it counted even those between two nodes.
  - A ping was never answered by anything but its target, on either.
  - On a bridge where the computer has an address and a route, as a network with a way
    out does, nobody answered for a missing node, with `proxy_arp` 1 and `rp_filter` 0
    too. Linux doesn't answer for what it would send back the way it came.
- **A router with `proxy_arp` at 1** on a macvlan network, which takes a route over the
  lab's own range (`172.16.0.0/12`), answered for a node that was gone, and sent 3 of 3
  packets into its tunnel. Without the route, or with `proxy_arp` at 0, nobody answered
  ([the third review of #242](https://github.com/bulkhead-labs/tailsuite/pull/242#issuecomment-8222577540)).
- **`proxy_arp` on the interfaces themselves** (`TestALANOfItsOwn`): 0 on each, for a
  machine, a router and another device. They're 0 on most computers anyway, so the test
  also gives a node the same options with 1 for 0, and then each interface has 1. On
  Docker 26.1.5, `net.ipv4.conf.default.proxy_arp=1` alone left `eth0` and `eth1` at 0.
- **The same on Docker** (`TestALANWithThisComputersAddress`): a LAN with the range
  this computer is really on, whose machine has this computer's own address.
  - The machine answers the router's pings, and the router has the machine's MAC
    address for it.
  - Once the machine is stopped, nobody answers: not the router that still has its MAC
    address, not one that asks again, and not another machine. Nor for a router that's
    stopped, on the LAN or on the lab's own network.
  - Started again, the machine is found again, also with another MAC address.
- **The network** (`TestALANOfItsOwn`): the computer has no address and no route in the
  range, and has both for a network with a way out, so the test can tell. A machine
  has the first address of its range, one macvlan interface, one route, and no
  capability, and still listens on port 22. A router's container has what any other
  device's has, and forwards.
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
  default route, and with both routers' overlapping routes on or only one's. That's 27
  rules, 108 cases, and each is noticed and named. So is each of their 6 addresses, on
  the LANs and on the lab's own network, moved to an interface that isn't macvlan, in
  24 cases. And so is each route or rule put before a whole guard, in 60 more without a
  default route: 24 of them are a `local` route for a machine's address, or for a part
  of a LAN.
  - A sound guard passes on every device, after it has joined, with an SSH server on it
    ([0067](0067-ssh-logins.md)) or without.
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
- **The sink is inside each device,** at the far end of a cable (a veth pair), so
  nothing can get out whatever the guard does. On an internal bridge, one in another
  container showed nothing: Docker's own rules dropped what was sent to it.
- **An interface's number says nothing:** the LAN was `eth0` in a container that joined
  it second, and the kernel took a route through the other interface.
- **A question before joining** gets "Cross-device link" from every source, with
  `rp_filter` at 2, as Tailscale's interface has it here.
- **Docker's source, for macvlan** (read 2026-12-30 in 23.0.11, 25.0.5, 26.0.0, 26.1.5,
  27.5.1, 28.0.4, 28.5.2 and 29.10.2): with an empty parent, it makes a dummy device for
  the network, and an internal one gives no node a gateway. From 25 on, its settings can
  hold a default for any option that isn't said.
- **Docker's source, for a node's settings** (read 2026-12-30 in 23.0.11, 25.0.5,
  26.1.5, 27.0.3, 27.5.1, 28.0.4, 28.5.2 and 29.1.3): the endpoint's option is there from
  27.0 on, and is written to the interface itself. 28.0.4 refuses an interface's name
  from API 1.48 on.
- **Linux's source** (6.12, `macvlan.c` and `dummy.c`, read 2026-12-30): a frame for
  another node goes to it, a broadcast to every other node, and what's left to the
  dummy device, which frees it. None is handed to the computer as received for it.
- **Docker's source** (28.5.2 and 26.1.5, read 2026-12-30): a swarm's ranges and the
  local ones are kept apart, a `--config-only` network holds no range, and public
  names are looked up from the container's network namespace. With a name server
  inside a LAN's range, four packets left by the default route without the guard, and
  none with it.

## Consequences

- A lab without a LAN is the same as before: no rule, no question to Docker, no other
  option on its network or its containers.
- **Docker has to have the `macvlan` driver, and Linux the `macvlan` and `dummy`
  devices.** Docker's documentation says that the driver isn't supported on Docker
  Desktop, nor for Docker without root
  ([macvlan](https://docs.docker.com/engine/network/drivers/macvlan/), read 2026-12-30).
  **Neither was tried**
  ([#244](https://github.com/bulkhead-labs/tailsuite/issues/244)). The Linux that Microsoft ships for WSL 2 has both devices in
  its configuration, and so has LinuxKit's (read the same day). Where it doesn't work,
  a lab with a LAN stops with Docker's error, and other labs are as before.
- **Docker makes a dummy device for each such network, on the computer,** as it makes a
  bridge for others, and removes it with the network. Linux loads its `macvlan` module
  by itself if it hasn't yet. Nothing else of the computer changes, its firewall
  included.
- **Not covered: a lab without a LAN**
  ([#243](https://github.com/bulkhead-labs/tailsuite/issues/243)). On Docker 28 and later, its own network is a
  bridge without an address for the computer (0042). So with `proxy_arp` 1, `rp_filter`
  0 and a firewall that accepts forwarded packets, what a device sends to one that's
  stopped can leave the computer. That's Tailscale's encrypted traffic, or a request to
  a control plane that's gone. It was so before, and labs without a LAN are unchanged
  here. A macvlan network would close that too, and 0042's gap on older versions.
- `diff` builds labs of its own, so beside an `up` with the same LAN it will stop.
- **The guard also stops lookups by some name servers. Settled by
  [0070](0070-subnet-routers-on-tailscale.md)**, with the last of these, and so is
  [#240](https://github.com/bulkhead-labs/tailsuite/issues/240). On a lab with
  internet, Docker looks up public names from inside the device's own network namespace,
  so the guard applies to what it sends.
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
