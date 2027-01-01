# 0026: The test runner: reading traffic into results

Status: **accepted** (2026-10-26); amended by
[0048](0048-matrix-run.md): a run also checks every pair on every declared
port, and there a path can be proven open past a rule the engine's copy
leaves out; and by [0049](0049-udp-and-icmp-probes.md): UDP and ICMP are read
too, each protocol with its own filter check and control; and by
[0053](0053-the-baseline-pack.md): the baseline checks can change the exit code;
and by [0056](0056-names-in-rules.md): who an identity in a test or a rule
names is read from a closed list, and what can't be told is REFUSED.
Built in #8. Implements
[0015](0015-test-file-labels-profiles.md) (the test file, labels,
profiles, results and exit codes) and the needs computation of
[0016](0016-engine-interface-capabilities.md), on the node agent
([0020](0020-node-agent.md)) and the headscale engine
([0025](0025-headscale-engine.md)).

## Context

0015 settled what users write and what a run reports, and 0016 how a test
becomes REFUSED or UNKNOWN before anything runs. They left to the code
how an identity becomes devices, how a probe's outcome becomes a result,
and what a positive control is in practice. 0001 asks that every deny
have "proof, in the same run, that the target is alive and reachable from
an allowed source or from itself".

## Decision

### Where it lives

- **`internal/suite`**: reading `tests/*.yaml`, mapping the policy's own
  tests, resolving identities, computing needs, labels, profiles,
  selection and warnings. All of it is pure.
- **`internal/runner`**: running a planned suite on a lab, and the
  human, JSON and JUnit outputs. The command line is #12's.

### Reading the suite

- **An SSH test's port defaults to 22.**
- **Test files are strict**, as `lab.yaml` is (0022): an unknown key, a
  second document, a missing name, a port out of range, an `expect` that
  doesn't fit, a probe the agent doesn't have, a `when` other than `os`,
  or a label with `:` (tailsuite's own) is an error naming the file and
  line.
- **The policy's own tests** map as 0015 says. A `tests` entry whose port
  isn't one number can't be probed, and is UNKNOWN.

### Identities become devices

**Amended by [0056](0056-names-in-rules.md)**, which has the list of what's read
exactly. A device that an identity only may name is a REFUSED pair, so the test
can't pass. When it names none for sure, the test can't load, or is UNKNOWN when
it's the policy's own.

| A test names | It means |
|---|---|
| A device in lab.yaml | That device. If a host has the same name, its address must be the device's pinned one |
| A login | That user's devices that aren't tagged. **0056:** one that differs only in case may be theirs |
| `group:…` | Its members' untagged devices. **0056:** a member that can't be told could be anybody |
| `tag:…` | The devices with that tag |
| `autogroup:member` / `tagged` | Untagged / tagged devices |
| `autogroup:self` (as `to`) | Each source's own user's devices |
| A role autogroup | The devices of users lab.yaml gives that role. **0056:** a user with no roles listed may have it |
| `*` | Every device |
| A host, an address or a prefix | The devices whose pinned address is in it. **0056:** one that covers `100.64.0.0/10` is every device, and a shorter one may be any with no `ip:` |

- **A device is never paired with itself.** Its traffic to its own
  address never meets a filter.
- **A test from `tests/` that names no lab device, or aims at a port
  where nothing listens on a device it names**, fails to load (exit 3);
  the error names the `listen:` entry to add. **A policy test** is
  UNKNOWN instead.

  **Amended by [0067](0067-ssh-logins.md):** a login needs a
  device with `ssh: true`, and the error says so. In the policy's `sshTests` it's
  UNKNOWN, `no-ssh-server`.


### Needs, before anything runs (0016)

For each pair, every rule in `acls` and `grants` (and `ssh`, for an SSH
test) that could match its source and its destination counts:

- **over-approximated:** ports and conditions are ignored; a selector that
  can't be resolved, an IP set, an unknown group or a role a user's
  listed roles don't rule out matches; any address in the tailnet's range
  could be any device's, since the engine assigns them. **Amended by 0056:**
  names are read from a closed list. An address that's one device's `ip:` is no
  other's, and a rule that only may name one of the pair's devices **refuses the
  pair**: matching alone used to refuse nothing;
- **each matching rule's features become needs:** users and groups, each
  autogroup's row, IP sets, `via`, routes to addresses outside the
  tailnet's range, posture conditions, app grants;
- **the test's own:** SSH, a check, a login tied to the source's, a
  `when` (posture, until M4);
- **the policy's `defaultSrcPosture`**, which applies to every rule.

A need the engine refuses makes the pair REFUSED, naming the capability.
**Every change in the engine's lowering that could touch the pair**
refuses it too, whatever the capability's row says (0025's `Changes`).
**Amended by [0065](0065-ssh-rules-change-only-logins.md):** a change to an `ssh`
rule counts only for an SSH test.
**Amended by [0067](0067-ssh-logins.md):** and only when the rule could be
about that test's login. Port 22 of a device with `ssh: true` needs SSH from the
engine, with a login or without.
The needs become `needs:` labels. **Amended by 0056:** a pair refused only for a
name nobody can tell has the cause `unclear-name`, not `engine`.

### A run

- **Listeners first.** One session per node declares its `listen:`
  entries, keeps the generation, and lasts the run. Every listener must
  open, or the run stops (exit 3). After the probes, a generation that
  moved, or a lost session, makes every pair to that node UNKNOWN (0020).

  **Amended by [0061](0061-a-silent-node-never-holds-a-run.md):** every question
  to a node has a limit. A node that misses one isn't asked again, and its pairs
  are UNKNOWN. Silent before its listeners are declared, it stops the run
  (exit 3).

- **Probes** use the pair's protocol (`tcp`, or `http` with `/`), to the
  destination's tailnet IPv4, 3 s each, up to 8 in flight. **Amended by
  0049:** or `udp`, or `icmp`, and always through the tailnet's interface.

  **Amended by [0062](0062-one-end-sends-first.md):** when no probe has gone
  between two devices for 30 s, one of them sends first. What goes the other way
  can wait up to 1 s.

- **What a probe saw:**

  | Agent outcome | Read as |
  |---|---|
  | `success`, answered as the destination | reached |
  | `success`, answered as another node, or anonymously | UNKNOWN: not the target |
  | `timeout`, not connected | blocked: a drop between peers |
  | `error`, "network is unreachable" | blocked: no path, so not peers (0025) |
  | `timeout`, connected | UNKNOWN |
  | `refused` | UNKNOWN: nothing listened, though lab.yaml says something does |
  | any other `error` | UNKNOWN |

  **Amended by 0049:** "no path" is read from the result's `no_route`, not
  from its text. A UDP or ICMP probe never connects, so its `timeout` is
  always read as blocked, and then has to pass the next two checks. A ping
  counts as answered as the destination once the destination's own agent
  says it holds the address.

  **Amended by [0067](0067-ssh-logins.md):** so does an SSH server
  that answers, or that lets a login in. A login that gets in also has to be one that
  an `ssh` rule lets in as it's written. The three outcomes that only a login has:

  | Agent outcome | Read as |
  |---|---|
  | `denied` | blocked, once the account, the address, the SSH policy that the server holds and the `ssh` rules as they're written rule everything else out. Else UNKNOWN |
  | `check` (**amended by 0075**) | a demanded check, once the address, the SSH policy that the server holds and the `ssh` rules as they're written bear it out. Else UNKNOWN |
  | `no-account` | UNKNOWN: nothing shows what the policy does |

- **A block the target's filter contradicts isn't a deny.** If the
  target's compiled filter can't be read, or might admit the source on
  that port to the target's address (a source or destination it can't
  parse counts as admitting), a blocked half is UNKNOWN: a lost packet or
  a peer not yet set up, not the policy. **Amended by 0049:** on that port
  over the half's protocol. For a ping, a rule for any protocol and port
  counts.
- **A blocked half needs its positive control** (0001), once per target
  and port (**and protocol, since 0049**):
  1. from a lab node the target's compiled filter certainly admits on
     that port (no benefit of the doubt here), other than the test's
     source;
  2. else from the target itself, to its own tailnet address, which
     never meets its filter.

  The control must reach the target, answered as the target. If it
  can't, the half is UNKNOWN: a dead service can't be ruled out.

  **Amended by [0067](0067-ssh-logins.md):** an SSH server never
  answers its own node, so the second doesn't work for one. The control is any
  device that the filter lets in, or might. Only when there's none does the
  target's own Tailscale client speak for the server, which is weaker. A login
  that the server refused is its own control.

- **A pair's result** (0015): an allow passes when a half was reached,
  fails when every half was blocked; a deny passes when every half was
  blocked, with its controls, and fails when a half was reached; anything
  between is UNKNOWN. In M1 a UDP half is always UNKNOWN (#56), so a
  policy `deny` with no `proto` is UNKNOWN, and its `accept` passes on
  TCP. **Amended by 0049:** the UDP half is probed when `lab.yaml` declares
  a UDP listener on the port.
- **A test's result** combines its pairs: any FAIL, then any REFUSED,
  then any UNKNOWN, else PASS.

### Profiles, selection and warnings

- **Profiles resolve as 0015 says**: `--profile`, else `default`, else
  headscale with every test and `unproven: report`. `unproven: fail`
  means strict. A profile that doesn't exist is an error.
- **A flag replaces the profile's setting** for one run (`--engine`,
  `--only`, `--skip`), and `--run` and `--strict` add to it. `--skip` wins
  over `--only`.
- **Warnings:** a test no profile runs; and, when every profile uses the
  engine the needs were computed for, a test it refuses on every pair.
  **Amended by 0056:** and a test whose every pair has a name nobody can tell,
  whatever engines the profiles use.

### Outputs

- **JSON** is the `Run`: every test, its pairs and halves, each probe's
  outcome and control, the summary and the exit code. The UI will read
  the same (0017).
- **Text** lists the results, then the unproven ones apart, under "Not
  proven in this lab".
- **JUnit**: FAIL is a `<failure>`; UNKNOWN and REFUSED are skipped, or an
  `<error>` under strict; a test the selection left out is skipped.
- **Exit codes** (0015): 1 for a FAIL; 2 when nothing was proven, or
  anything is unproven under strict; 0 otherwise. 3 is a suite that can't
  load, or a lab the runner can't drive. The baseline checks change it only
  under `findings: fail`, or, between 0 and 2, in a run narrowed to them alone
  (0053).

## Why

- **No route is a deny.** A control plane sends a node only the peers it
  has a path with, so "unreachable" between lab nodes is the policy at
  work, as a drop is. Reading it as an error would leave every deny
  between unrelated devices UNKNOWN.

  **Amended by [0069](0069-what-proves-a-path-behind-a-router.md):** for a machine
  behind a subnet router it isn't one by itself, since a route that's off looks the
  same. The router has to show that it serves the machine, and its filter decides.

- **`refused` is never a deny, nor a FAIL.** A Tailscale filter drops;
  something answered, so the policy didn't decide it.
- **A control from an admitted source** also shows the path works; the
  target itself is the fallback 0001 allows, and shows the service is up.
- **Over-approximating needs** refuses more than it must, never less, so
  a lowering the planner can't see past can't produce a false result.

## Evidence (2026-10-26)

- **Integration tests** (`go test -tags integration ./internal/runner/`)
  on headscale 0.29.5, with a synthetic startup project, all pass:
  - an allow over HTTP, a deny with no route (controlled from the
    server, which the database's filter admits), a deny between peers by
    drop (controlled from the target itself), an allow that's wrongly
    expected (FAIL, exit 1), a pair REFUSED because headscale's copy
    leaves out a rule that could touch it, and the policy's own tests
    (a PASS, an UNKNOWN for the missing UDP half, an UNKNOWN for a user
    with no device);
  - a dead service (every connection to its port reset, its listener
    still declared): the deny is UNKNOWN, as is an allow to it;
  - listeners changed during a run: UNKNOWN for that node only.
- **Six faults planted** one at a time were each caught: `refused` read
  as blocked; no positive control; REFUSED combined before FAIL; no route
  not read as a deny; the lowering's changes ignored; generations not
  checked.

## Alternatives

- **The positive control always from the target itself.** Simpler, but
  it proves only the service, not a path to it.
- **`refused` as a FAIL for an allow.** The policy didn't block it; a
  service did.
- **Ports in the needs computation.** Fewer REFUSED results, but 0016
  matches on source and destination, and a rule's ports aren't where its
  features live.
- **Sequential probes.** Simpler output order, slower suites; results
  never depend on order.

## Given up

- **More REFUSED results than strictly needed**, from over-approximation:
  an IP set is taken to hold any device. **Amended by 0048:** a cell of
  the matrix can still be proven open there; a test stays REFUSED.
- **A control from the target itself** proves the service is up, not that
  any path to it works.
- **UDP halves are UNKNOWN** until #56. **Since 0049**, only those with no
  UDP listener in `lab.yaml`.
- **Warnings about engines** cover only the engine the run used, until a
  second engine exists (#6). For the same reason, unproven results don't
  yet name a profile and engine that could prove them, as 0015 asks; #6
  adds that.
