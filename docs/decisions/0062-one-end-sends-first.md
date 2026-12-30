# 0062: One end sends first

Status: **accepted** (2026-12-29). Settles #155. Amends
[0026](0026-test-runner.md): a probe can wait for its turn;
[0048](0048-matrix-run.md) and [0051](0051-the-diff.md): the positive controls
are put in order too; and [0049](0049-udp-and-icmp-probes.md): what a run no
longer gives up.

## Context

- **Two devices that both start the tunnel between them can block it.** Each
  starts a WireGuard handshake, neither finishes, and they try again about 5 s
  later. A probe gives up after 3 s. So a path the policy allows reads UNKNOWN
  (`filter-may-admit`). It's never read as a deny.
- **It hits the first run on a lab whose policy opens both ways.** Eight tests
  start at once, and a positive control starts as soon as the target's filter is
  read. Only the matrix and the baseline checks had an order (0051).
- **One end alone is enough.** Its handshake finishes even when the policy then
  drops the probe, and from then on both ends can send at once.

## Decision

**When no probe has gone between two devices for 30 s, the next one has a head
start.** What goes the other way waits until that probe is over, however it
ends, or for 1 s.

- **What goes the same way never waits.** It shares the handshake.

  **Amended by [0069](0069-what-proves-a-path-behind-a-router.md):** on the way to a
  machine behind a subnet router, the two ends are the device and the router.

- **It holds for every probe of a run:** tests, positive controls, the matrix's
  cells and the baseline checks. They all go through one function, so it's the
  same for both engines and every protocol.
- **It adds no packet.** The first probe is one the run sends anyway.
- **The matrix's two waves stay** (0051). They need nothing remembered from one
  probe to the next.

### The two times

| | Value | Why |
|---|---|---|
| How long a tunnel is taken to be up after a probe | 30 s | WireGuard ends a session 180 s after its handshake, and renews one only when it's used after 120 s. So a tunnel outlasts its last probe by 60 s at least, and this is half of that |
| The head start | 1 s | One end alone finished its handshake and had its answer in about 14 ms at most, measured while planning. This leaves room for a slow machine |

**Bringing each tunnel up once per run isn't enough**, because a matrix can take
five minutes.

### Why it can't become evidence

- **Nothing that proves a result changed.** A deny still needs its probe
  blocked, a filter that doesn't admit it, and a live control. Going first, or
  waiting, counts for nothing.
- **No probe is added or repeated.** If a tunnel never comes up, every probe
  still goes once, and ends as it did before.
- **What the run remembers can be wrong, and the worst that does is UNKNOWN.**
  Two devices may then send at once, as before. An allowed path that's lost like
  that is one the target's filter admits, so it can't read as blocked, and a
  control that's lost proves nothing.
- **A first probe that wasn't sent doesn't count.** When it ended in an error,
  such as no route or a phase that ran out of time, nothing may have left the
  node. The next probe to ask for its turn then has a head start again. One that
  was already waiting goes without one, so the two can still collide (see
  [Given up](#given-up)).
- **A probe whose phase is over is never sent.** Its wait ends with the phase, and
  it would have gone before its turn. Until now the client could still send such a
  probe, though nobody waited for the answer.

## Evidence

On headscale 0.29.6 with Tailscale 1.102.5 nodes. Every lab was a new one.

### This code

On 2026-12-29:

- **`TestFirstRunProvesBothDirections`** starts eight tests at once, both ways
  between three devices, over TCP, UDP and ping, under a policy that allows all.
  All must pass:

  | | Labs | Passed | Tests UNKNOWN on each |
  |---|---|---|---|
  | Without the order: the call to it taken out, in a copy | 6 | 0 | 6 to 8 of 8 |
  | With it | 12 | 12 | none |

- **The five UDP and ping suites** that used to bring their tunnels up first
  (0049, 0055) passed 15 of 15 without it, three times each. They're no guard
  against this: while planning, they passed without the order too.
- **The runner's 15 other lab tests** passed, once each.

The unit tests run in fake time, on a scripted lab with a small model of a
tunnel. The model is evidence for the order alone, never for what WireGuard
does. **Faults planted**, one at a time in a copy of the code, were each caught:

| Fault | Caught by |
|---|---|
| Nobody waits | `TestBothWaysAtOnce`, `TestAControlWaitsForAProbe`, `TestOneEndFirst` and others |
| Each direction taken for a tunnel of its own | the same |
| The turn ends before the probe is sent | `TestBothWaysAtOnce`, `TestAControlWaitsForAProbe` and others |
| A control isn't put in order | `TestAControlWaitsForAProbe` |
| A tunnel taken to be up for ever | `TestOneEndFirst`, `TestAProbeThatNeverLeft` |
| Only the first probe counts as using the tunnel | `TestOneEndFirst` |
| No 1 s limit | `TestOneEndFirst`, `TestASilentNodeHoldsTheOtherEndBriefly` |
| What goes the same way waits too | `TestOneEndFirst`, `TestASilentNodeInTheMatrix` |
| Every probe sent twice | `TestBothWaysAtOnce`, `TestATunnelThatNeverComesUp` and others |
| A first probe that wasn't sent counts: any, one the node couldn't send, or one whose phase was over | `TestAProbeThatNeverLeft` |
| A wait outlasts its phase | `TestAWaitEndsWithItsPhase` |
| A probe is sent though its phase is over | `TestAWaitEndsWithItsPhase`, `TestAProbeThatNeverLeft` |

### Measured while planning

On 2026-12-29, with an earlier version of this code that had a switch to turn it
off. The [plan](https://github.com/bulkhead-labs/tailsuite/issues/155#issuecomment-8203306651)
has the details.

- **Both ends at once usually collide.** With eight allow tests, both ways
  between three devices, 25 of 30 pairs of devices collided on 10 labs.
- **It can outlast the 5 s.** Of 24 other collisions, 18 ended after about 5 s
  and 3 after about 10 s. In the last 3, nothing got through for as long as the
  probes waited: 12, 12 and 35 s.
- **One end alone brings the tunnel up**, in 6 of 6 when its probe was answered,
  and in 12 of 12 when the policy dropped it.
- **A tunnel idle for 110 or 170 s still worked** (0 of 8 pairs collided), and
  after 185 s it didn't (2 of 5).
- **The time it adds**, in fake time: 5 s to a run of 102 s that tests 45 pairs of
  devices both ways, all dropped; nothing when every test goes one way; and 2 s
  with one silent node. On a real lab, `startup` took as long as before.

**Only read**, in the source of the pinned client and its WireGuard library: the
120 s and the 180 s.

## Alternatives

- **An extra probe first.** It's the same packet. A dropped one never says that
  it's done, so every pair would need a fixed wait. And a control is chosen too
  late to know its pair beforehand.
- **`tailscale ping`.** By default it completes no handshake: all 4 pairs still
  collided after it. With `--tsmp` it does, but it needs a new command in the
  nodes, with limits of its own, and it collides too when both ends send it.
- **A longer probe timeout.** Every dropped probe would take that long, and no
  limit is long enough.
- **Repeating a probe that read UNKNOWN.** It would hide a lab that's in trouble
  (0051).

## Given up

- **Two runs at once on one lab can still collide,** and read UNKNOWN. They share
  no memory.
- **A first probe that couldn't be sent leaves a gap.** The probe that was waiting
  for it goes at once, and so does the next one the other way, so both can read
  UNKNOWN. No route doesn't lead there, because the next probe from that device
  has none either. It takes a fault in the node that passes, such as a socket
  that couldn't be opened. Seen only in fake time, in the review of #212.
- **The 1 s is a judgement.** A handshake that takes longer can still collide,
  and the path is UNKNOWN as before.
- **The Tailscale engine hasn't run it.** It's the same code, but a handshake
  there may go through Tailscale's relays, and take longer.
- **A control that collides was only seen in fake time**, not on a real lab.
- **A run can take longer:** up to 1 s for each two devices tested both ways, when
  nothing else can go meanwhile. A cell still waiting when the matrix's time ends
  is UNKNOWN (`out-of-time`).
