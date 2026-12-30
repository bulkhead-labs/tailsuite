# 0049: UDP and ICMP probes: what an answer and a silence prove

Status: **accepted** (2026-12-27). Built in #56. Amends:

- [0015](0015-test-file-labels-profiles.md): `probe: udp` and `probe: icmp`
  exist, and a policy test that names no protocol can have both halves
  proven;
- [0020](0020-node-agent.md): the agent's UDP listeners, its UDP and ICMP
  probes, and a probe that goes through the tailnet or isn't sent;
- [0022](0022-reading-a-project.md): `listen` takes `udp`;
- [0026](0026-test-runner.md): the filter check and the positive control
  go by protocol, and "no route" is a field;
- [0036](0036-intents-first-verdict-and-map.md): a row on the page is worded
  from the protocol that decided it, and a ping has no port;
- [0048](0048-matrix-run.md): a declared UDP port has cells.

Amended by [0056](0056-names-in-rules.md): a pair is also REFUSED for a name
nobody can tell.

## Context

- **A policy test that names no protocol is about TCP and UDP.** With no UDP
  probe, its UDP half was always UNKNOWN, so a `deny` written that way could
  never pass.
- **UDP has no handshake.** A firewall's drop, a lost packet, a service
  that's down and a node that's off all look the same: nothing comes back.
  [0001](0001-truth-over-mocks.md) lets silence count as a deny only where
  the lab rules out the rest.
- **A ping is answered by a kernel, not by a tailsuite listener**, so the
  reply doesn't say which node sent it.
- **The Tailscale engine's lab network has internet access**, for
  Tailscale's control plane. "No route on the tailnet" has to mean that
  nothing was sent, not that a packet left some other way.

## Decision

### What the agent reports

The four outcomes keep the meanings 0020 gave them.

| Outcome | UDP | ICMP |
|---|---|---|
| `success` | A datagram came back from the probed address and port. `peer` is the node it names, if it carried this probe's random value. If nothing that came back did, `peer` is empty | An echo reply came back from the probed address with this probe's random value. `peer` is always empty |
| `refused` | "Port unreachable" came back: usually from the target, with nothing listening there | Never: a ping has no port |
| `timeout` | Nothing came back. The detail says so: "no reply to 3 datagrams in 3s: a timeout, not a refusal" | Nothing came back |
| `error` | No route through the tailnet (`no_route`, and nothing was sent), or anything else, with the detail | The same. Also a ping that was turned away, a reply that wasn't this probe's, or a node that may not open a ping socket |

**A stray or rejected ping is an `error`, never a `timeout`.** Something came
back, so it wasn't silence, and only silence can be read as a drop.

### How the runner reads it

| Read as | UDP | ICMP |
|---|---|---|
| **reached** | `success`, and `peer` is the target | `success`, and the target's own agent says it holds the probed address |
| **blocked**, when all three hold | 1. `timeout` or `no_route`<br>2. The target's compiled filter was read, and nothing in it might admit the source on that UDP port<br>3. A control was answered over UDP on that port in this run | 1. `timeout` or `no_route`<br>2. The filter was read, and nothing in it might admit the source to the target, for **any** protocol or port<br>3. A control's ping was answered in this run |
| **UNKNOWN**, with its cause | Everything else: `target-refused`, `other-peer`, `filter-may-admit`, `filter-unreadable`, `control-dead`, `probe-error`, or `no-listener` when `lab.yaml` declares none and nothing was sent | Everything else: the same causes, without `target-refused` and `no-listener` |

- **"Port unreachable" proves neither.** The datagram got somewhere, so it's
  no deny. The declared service didn't answer, so it's no allow.
- **A FAIL on an allow needs as much proof as a PASS on a deny.** Lost
  packets lead only to UNKNOWN: the filter still admits the source, or the
  control isn't answered either.
- **REFUSED never comes from UDP or ICMP themselves.** It still means that
  the engine's copy of the policy isn't exact for the pair (0016), or, since
  [0056](0056-names-in-rules.md), that a name can't be told.

### A policy test's two halves

Each half has its own listener, probe, filter check and control. TCP's say
nothing about UDP.

| One half | The other | `deny` | `accept` |
|---|---|---|---|
| blocked | blocked | PASS | FAIL |
| reached | anything | FAIL | PASS |
| blocked | UNKNOWN | UNKNOWN | UNKNOWN |
| UNKNOWN | UNKNOWN | UNKNOWN | UNKNOWN |

- **A half with no listener isn't probed**, and is UNKNOWN (`no-listener`).
  It says both ways out: "nothing listens on db UDP 5432 in the lab; add
  `{ udp: 5432 }` to devices.db.listen, or give the policy's test
  `"proto": "tcp"` if only TCP matters".
- **With no listener for either**, the whole test is UNKNOWN, as before.
- **A ping is never an implied half.** Only `probe: icmp`, or
  `"proto": "icmp"` in the policy's tests, sends one.

### An answer is tied to its probe and its node

- **UDP:** the probe sends a new random value, and the listener answers with
  its node's name and that value. The probe's socket is connected, so the
  kernel drops anything from another address or port. A listener answers
  only a probe's format, and its answers aren't in that format, so two
  listeners can't answer each other forever.
- **ICMP:** the random value ties the reply to this probe. The agent checks
  that the reply came from the probed address, because the kernel doesn't.
  Then the runner asks the target's own agent, through the sandbox and never
  the network, whether that address is on its `tailscale0`. It asks once per
  run. If the target doesn't hold the address, the half is UNKNOWN
  (`other-peer`).

### Loss, time and source ports

- **Three datagrams or pings**, at 0, 1 and 2 s of the 3 s budget, or spread
  evenly over a shorter one. The first valid answer ends the probe, and
  `sent` says how many went out. A probe isn't repeated as a whole, and a
  test is never re-run.
- **Every UDP probe has a new source port.** Tailscale's filter remembers UDP
  flows and keeps them when the policy changes, so on a lab that `up` holds,
  a probe from an old port could ride a remembered flow through a policy that
  now denies it. The agent picks each port from the kernel's ephemeral range,
  and never uses one twice while the node runs. With none left (there are
  about 28,000), the probe is an `error`.

### Through the tailnet, or not at all

Every probe the runner sends, controls and the matrix's cells included, names
`tailscale0`, the interface's name on both engines. The agent then:

1. **looks the route up first**, by connecting a UDP socket, which sends
   nothing, and reading the address the kernel picked. With no route, or an
   address that isn't `tailscale0`'s, the result is an `error` with
   `no_route`;
2. **binds the probe's socket to `tailscale0`**, so nothing leaves, and no
   answer arrives, any other way.

- **Both are needed.** A bound socket treats every address as reachable, so
  on its own it turns "no route" into a timeout. The lookup on its own lets a
  packet out if the route changes during the probe.
- **An interface that's missing, down or without an address** is an `error`
  without `no_route`, so UNKNOWN. A node whose client isn't running wasn't
  cut off by the policy.

### How a ping is sent

- **Linux's unprivileged ping sockets**, with the standard library. The
  kernel allows them by group, so a node gets no new capability, sysctl or
  privilege. Where they aren't allowed, the probe is an `error` that names
  `net.ipv4.ping_group_range`.
- **A ping stays under 100 bytes**, so it's never fragmented. Tailscale's
  filter lets later fragments through unchecked.

### A ping follows any rule

Tailscale lets a ping through as soon as any rule opens anything from one
device to the other. So `expect: deny` on a ping passes only where no rule
does. When it fails, the result says why: "Tailscale lets a ping through when
any rule opens anything from laptop to dns".

### Controls

0026's rule, per target, port and protocol:

- **UDP:** a device the target's filter certainly admits on that UDP port,
  other than the source; or else the target, to its own tailnet address.
- **ICMP:** a device the filter certainly admits to anything on the target;
  or else the target pings itself.

As for TCP, a control from the target itself shows that the service is up,
not that any path to it works.

### Syntax

- **`listen: [{ tcp: 53 }, { udp: 53 }]`**: a port can have one TCP or HTTP
  listener and one UDP listener. `icmp` is refused, because every device
  answers pings.
- **`probe: udp`** needs a UDP listener on the port, or the suite doesn't
  load, as for TCP. **`probe: icmp`** takes no `port:`.
- **With no `probe:`**, a test uses what the port's listener speaks. If TCP
  and UDP both listen there, the suite doesn't load until the test says
  which. Picking one would leave the other looking tested.
- **In the policy's tests**, `"proto": "icmp"` (or `"1"`) is a ping, and its
  port is ignored. A protocol tailsuite has no probe for, such as `sctp`,
  stays UNKNOWN (`no-probe`).
- **A test has a `probe:` label for each protocol it sends**, so
  `--only probe:udp` finds the policy's tests with a UDP half too.

### Output

- **JSON:** new keys `halves[].probe`, `outcome.sent` and `outcome.no_route`,
  and new values for keys that exist. `pairs[].probe` is the first half's
  that has a listener. JUnit and the exit codes don't change.
- **A failed deny names the protocol that got through**, in the text and on
  the page.
- **The matrix** has a cell for each declared UDP port, and the headline
  ([0050](0050-the-headline.md)) counts it as a path. A ping isn't a declared
  port, so it has none. `tailsuite diff` ([0051](0051-the-diff.md)) compares
  those cells, so it says which UDP paths a change opens or closes, and
  nothing about pings.
- **The agent's `ProtocolVersion` is 2.** `test` already refuses a lab that
  another build started.

  **Amended by [0067](0067-ssh-logins.md):**
  it's 3.

## Evidence

### What Tailscale does

Read in the source of Tailscale 1.102.5, the pinned client, on 2026-12-27.
Where a result depends on it, a test then checked it with real traffic: that
client, on headscale 0.29.6.

| Claim | In the source | Checked by |
|---|---|---|
| A ping follows any rule | `runIn4` in `wgengine/filter/filter.go`; the [policy reference](https://tailscale.com/docs/reference/syntax/policy-file) says so too | `TestPingFollowsAnyRule`: with only TCP 80 open from laptop to server, laptop's ping is answered, and server's ping to laptop isn't |
| A dropped datagram or ping is silent | `net/tstun/wrap.go` | `TestTheProtocolsSuite`, `TestTheProtocolsMatrix` |
| The target's kernel answers a ping, not the client | `net/tstun/wrap.go`, `wgengine/netstack/netstack.go` | `TestAPingNobodyAnswersIsNeverADeny`: with pings dropped in db's kernel, nothing answers |
| The filter remembers UDP flows, and keeps them when the policy changes | `filter.New`, called from `updateFilterLocked` | `TestAUDPProbeNeverRidesAnOldFlow`: after the policy stops allowing it, a datagram from the old source port is still answered, and a probe isn't |
| A node takes a packet only from the peer that owns its source address | `device/receive.go` in the pinned `tailscale/wireguard-go` | **Source only.** It's WireGuard's own rule, and testing it takes a hostile node |

### In the lab

On headscale 0.29.6 with Docker 26.1.5, on 2026-12-27:

- **`TestTheProtocolsSuite`** runs a synthetic project: a laptop that reaches
  a DNS server over UDP only, and a database it can't reach. 11 tests pass, 2
  written to be wrong fail, and 1 is UNKNOWN. A policy deny with no protocol
  passes with two controls, fails when only UDP gets through, and is UNKNOWN
  when one half has no listener.
- **What can't be proven isn't called a deny:**
  - `TestAClosedUDPPortIsNeverADeny`: with the listeners gone, "port
    unreachable" comes back, and the test is UNKNOWN;
  - `TestALiveTCPServiceNeverVouchesForUDP`: db's UDP port answers nobody
    while its TCP port is alive. The TCP half is proven, and the test is
    UNKNOWN;
  - `TestAPingNobodyAnswersIsNeverADeny`: both an allow and a deny are
    UNKNOWN.
- **`TestTheProtocolsMatrix`**: ten cells, three open and seven closed. Port
  53 on the DNS server is open to the laptop over UDP and closed over TCP.
- **`TestProbesStayOnTheTailnet`** and **`TestARouteChangeNeverLetsAProbeOut`**
  give a node a default route to another node that would answer, on a network
  with no way out. No packet from any of the four probes reaches it: without a
  `tailscale0`, with one that has no address or no route, or when the route
  goes away during the probe.
- **`TestPingNeedsNoAddedCapability`** pings from an agent that runs as nobody
  and holds no capability.
- **Both ends of a tunnel starting at once** (see Given up). On a lab that had
  just come up, a TCP probe from server to db was answered in 2 to 3 ms in 12
  of 12 runs. With a probe from db to server at the same moment, it took 5.01
  to 5.13 s in 12 of 12. `TestTheProtocolsSuite`, which brings the tunnels up
  first, passed 20 of 20.
- **The matrix needs no tunnel brought up first**, since it probes in two
  waves (0051). `TestTheProtocolsMatrix` and `TestAllowAllOpensUDP` run no
  test and bring none up. Each passed on 5 of 5 fresh labs. With all the cells
  probed at once, the first failed on 5 of 6 and the second on 6 of 6: allowed
  paths between the DNS server and the database were UNKNOWN, over both
  protocols, and none was closed.

### On Linux

Tried on Linux 6.12 while this was planned, on 2026-12-27, in network
namespaces that nothing could leave:

- 40 closed UDP ports probed at once gave 6 refusals. The kernel limits how
  many it sends, so a missing refusal proves nothing.
- A connected ping socket took a reply from a different address, so the agent
  checks the source itself.
- The kernel gave out the same UDP source port again after 54 probes.

### Faults planted

One at a time, in a copy of the code, on 2026-12-27. Each was caught:

| Fault | Caught by |
|---|---|
| Silence reported as `refused` | `TestUDPProbeOutcomes` |
| A UDP answer's random value not checked | `TestUDPProbeOutcomes` |
| A ping reply's random value, or its source, not checked | `TestReadEchoReply`, `TestPingOutcomes` |
| A source port used twice | `TestUDPSourcePortsAreNeverReused`, and on a real lab `TestAUDPProbeNeverRidesAnOldFlow`: the denied probe got an answer |
| The route lookup removed | `TestNoRouteThroughTheInterface`, and on a real lab `TestProbesStayOnTheTailnet`: "no address" became a timeout |
| The bind to `tailscale0` removed | `TestTheProbesSocketIsBound`, and on a real lab `TestARouteChangeNeverLetsAProbeOut`: 11 packets left, and all four probes were answered |
| One probe sent without naming the interface | `TestEveryProbeIsHeldToTheTailnet`, and the scripted lab, which fails any test that sends one |
| A UDP half given TCP's control | `TestControlsAreByProtocol`, and on a real lab `TestALiveTCPServiceNeverVouchesForUDP`: the deny passed, with db's UDP service dead |
| One control shared by both protocols | `TestControlsAreByProtocol`, and on a real lab `TestALiveTCPServiceNeverVouchesForUDP` |
| A rule for TCP or UDP read as not opening pings | `TestLabsFault`, `TestFilterAdmits`, and on a real lab `TestTheProtocolsSuite` |
| A half with no listener read as blocked | `TestAHalfWithNothingToSend`, and on a real lab `TestTheProtocolsSuite` and `TestTheStartupSuite`: both denies passed |
| The target not asked whether it holds the address that answered a ping | `TestAPingIsAnsweredByWhoHoldsTheAddress` |

### On Tailscale

[A run on Tailscale's own control plane](https://github.com/bulkhead-labs/tailsuite/actions/runs/52328151568),
on 2026-12-28, passed the two tests that send UDP and pings there. They use
the same client, 1.102.5, on throwaway tailnets, and each result below is one
they assert:

| Shown | By |
|---|---|
| A UDP port that the policy opens answers, and names its node | Both tests |
| A port open over TCP only is silent over UDP, after three datagrams. Its UDP service is up: the target's own probe is answered | Both tests |
| A rule for one TCP port lets a ping through, and the ping back is silent after three | `TestTailscaleEngineEndToEnd` |
| Two devices that no rule joins have no route: over TCP, UDP and ping, the probe ends as `no_route` and nothing is sent | `TestTailscaleEngineEndToEnd` |
| A grant for one TCP port and one UDP port reaches the target's compiled filter as both | `TestBareGrantsCompiledFilter` |
| After `{"grants": []}`, the TCP port, the UDP port and the ping that were open are all closed (silence or no route), and the target still answers itself over each | `TestBareGrantsCompiledFilter` |

**Still shown only on headscale:**

- **`tailsuite test`, the matrix and `diff` over UDP, and `test` with pings.**
  The two tests drive the agent directly. The user journey passed in the same
  run, but its templates declare no UDP listener and have no ping test. So how
  the runner reads UDP and pings, controls included, rests on the lab tests
  above.
- **What only the lab tests above cover**, such as a remembered UDP flow, a dead
  service, a ping nobody answers, and a route that changes during a probe.

## Alternatives

- **A plain UDP echo.** It can't name the node.
- **The node's name alone, with no random value.** A late answer to an
  earlier probe would count.
- **Letting the kernel pick the source port.** It repeats them.
- **A raw socket for pings.** It works on Docker by default but not on
  Podman, and sees every ICMP packet on the node.
- **The image's `ping` command.** Its text would have to be parsed.
- **`tailscale ping`.** Its default and `--tsmp` pings skip the filter.
  `--icmp` meets it, but the client builds that ping itself, so it skips the
  source's own network stack. It also can't ping its own node for a control.
- **Counting ICMP packets on the target** to see which node answered. Every
  ping moves the counter.
- **Probing a half with no listener, and reading "port unreachable" as an
  open path.** The kernel limits those, so a missing one proves nothing, and
  0026 reads a refusal as UNKNOWN.
- **A stand-in listener for an undeclared half.** The lab would then have a
  service nobody asked for.
- **TCP when a port has both listeners and no `probe:`.** A deny would
  quietly cover half the port.

## Given up

- **A policy deny with no protocol needs a UDP listener in `lab.yaml`** to
  pass, even for a service that has none in production. The other way out is
  `"proto": "tcp"`.
- **`startup`'s own policy deny stays UNKNOWN**, because its db declares no
  UDP listener.
- **ICMP denies will surprise people.** Someone who opened only TCP 443 will
  see "can't ping" fail. That's how Tailscale works, so the result explains
  it.
- **Adding a UDP listener beside a TCP one stops the suite from loading**
  until tests on that port say which they mean.
- **A dropped probe takes the full 3 s**, as TCP's does, and a policy test can
  take twice that, because its halves run in turn.
- **An allowed path can be UNKNOWN when both directions are first tried at
  the same moment.** If the tunnel between two devices is down and both send
  at once, each starts a WireGuard handshake, neither finishes, and they try
  again 5 s later, after a 3 s probe has given up. It's the same for every
  protocol. It's never read as a deny, because the target's filter admits the
  source (`filter-may-admit`). The matrix avoids it, by probing one path for
  each two devices first (0051). A test's own probes and the positive controls
  can still meet it (#155), so the lab tests here that run a suite bring each
  tunnel up first, one end at a time.

  **Amended by [0062](0062-one-end-sends-first.md):** a run's own tests and
  controls no longer meet it, and no lab test here brings a tunnel up first.
  When it does happen, it can last longer than 5 s. Two runs at once on one lab
  can still cause it.

- **Binding to the interface needs Linux 5.7**, or `NET_RAW` on an older
  kernel. Without either, probes are UNKNOWN.
- **No IPv6.** The lab probes over IPv4, so there are no ICMPv6 pings.
- **HTTPS and Postgres** listeners and probes are #145, and SSH is #59.
  **Amended by [0067](0067-ssh-logins.md):** SSH is built.
