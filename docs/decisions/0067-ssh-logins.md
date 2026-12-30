# 0067: SSH logins

Status: **accepted** (2026-12-30). Built in #221, the second of three parts of
[#59](https://github.com/bulkhead-labs/tailsuite/issues/59). It settles how a login
is tried and when a refused one is proven, on headscale. The Tailscale engine still
says REFUSED for every login; its part is #222. Amends
[0014](0014-tailnet-model-and-project-layout.md): `ssh: true` in `lab.yaml`;
[0015](0015-test-file-labels-profiles.md): what a test of a login needs, and what a
demanded check is; [0016](0016-engine-interface-capabilities.md): headscale's `ssh`
row, and the SSH policy's marker; [0020](0020-node-agent.md) and
[0027](0027-embedded-agent.md): the agent's `ssh` probe, accounts and first
dependency; [0025](0025-headscale-engine.md): a server's flags and the longer wait;
[0026](0026-test-runner.md), [0048](0048-matrix-run.md) and
[0054](0054-the-matrix-on-the-page.md): the positive control of an SSH server;
[0030](0030-the-cli.md): what `test` compares;
[0043](0043-tailscale-engine-and-cleanup.md): what the Tailscale engine refuses until
#222; [0036](0036-intents-first-verdict-and-map.md): new causes;
[0049](0049-udp-and-icmp-probes.md), [0050](0050-the-headline.md),
[0051](0051-the-diff.md) and [0053](0053-the-baseline-pack.md): port 22 of a server
is one more path; [0061](0061-a-silent-node-never-holds-a-run.md): two more questions
to a node; [0063](0063-unreadable-is-never-nobody.md) and
[0065](0065-ssh-rules-change-only-logins.md): the spelling test covers logins.

## Context

Whether somebody can log in takes two answers from a policy: a network rule that
opens port 22, and an `ssh` rule that names the login. Tailscale's own SSH server
gives the second, on the device itself. What it says to a device that tries, on
headscale 0.29.6 with Tailscale 1.102.5 (measured 2026-12-29, unless marked *read*,
which is from the client's source):

| What's true | What the device that logs in sees |
|---|---|
| The policy lets the login in | The line `SSH-2.0-Tailscale`, then it's in, with no credential |
| An `ssh` rule names the device, but not this login | `tailnet policy does not permit you to SSH as user "root"` |
| No `ssh` rule names the device | `tailnet policy does not permit you to SSH to this node` |
| The server has no SSH policy yet (*read*) | The same as the row above |
| A rule names the login, and the server has no such account | `failed to look up local user "deploy"` |
| The same, but the rule says `autogroup:nonroot` | `… does not permit you to SSH as user "deploy"`, as if the policy refused it |
| The rule demands a check | A text with a link. The server then holds the connection, for up to 30 minutes (*read*) |
| No network rule opens port 22 | No answer, or no route |
| The device's Tailscale client is stuck | No answer, just as when no network rule opens the port |
| The server is off, or a device logs in to itself | `connection refused` |
| The policy changed a moment ago | Often what the old policy says |

So the refusal's text alone proves nothing, nor does silence, and an SSH server
can't be its own positive control as a listener is.

## Decision

### A login is a real one

**The node agent tries the login on the device's own Tailscale SSH server**, with
Go's SSH client and no credential, as Tailscale SSH works. It opens no session and
runs no command. It leaves by the tailnet's interface or not at all, like every
probe.

**Reaching port 22 and being let in are two results.** Without a login, the same
probe reads the server's first line and stops. That's what a plain test of port 22,
the matrix, the baseline checks and the diff see.

The server's answer is judged by its exact words, those of the pinned client. A
later client that words one differently gives an `error`, so UNKNOWN, and never a
refusal.

| The server's answer | The login is |
|---|---|
| It's let in | **Accepted**, once the device's own agent says that the address is its own |
| One of the two refusals | **Refused at the SSH rule**, if all of the below holds |
| No answer, or no route | **Refused at the network**, if all of the below holds |
| It asks for a check | UNKNOWN, `check-demanded`. The link is never opened, kept or shown. #170 judges these |
| No such account | UNKNOWN, `no-account` |
| `connection refused`, silence after connecting, or anything else | UNKNOWN: `target-refused`, `silent` or `probe-error` |

`expect: allow` passes on an accepted login and fails on either proven refusal.
`expect: deny` is the reverse.

**Refused at the SSH rule** takes all of these:

1. The device's own agent says that the address is its own. Else `other-peer`, or
   `probe-error` when it can't say.
2. The account exists there: its agent said so before the first login. Else the
   login isn't tried: `no-account`.
3. The SSH policy that the device itself holds is this run's, by its marker, and
   could be read. Else `ssh-unreadable`.
4. That policy has no rule that may let this source in as this login. Whatever
   tailsuite can't tell counts as one that may: `ssh-may-accept`.
5. When the run ends, every marker is still there. Else `unproved`, as for any
   result.

**The login is then its own positive control**: on that connection, the server
answered this very device and named what it turned down.

**Refused at the network** takes what any closed port does (0026): the target's own
compiled filter lets nothing from the source in on TCP 22, and a positive control.
The control is another device that the filter lets in, or might, and that gets the
server's first line. When there are some and none gets it, that's `control-dead`,
whatever else is known.

### What's weaker: a server nobody may reach

**When the filter lets in no other device, the server's own Tailscale client is the
control.** It has to say that its SSH server is on, and hold this run's SSH policy.
The result says so: `"control": {"from": "vault", "alive": true, "sshServer": "on"}`.

**This is the weakest proof tailsuite gives for a closed port.** It shows that the
server is on, not that it ever answered anybody. A server that's on and answers
nobody would read as refused at the network. That the filter lets nobody in is
still shown, by the filter that the device holds.

A listener of the lab's own answers a probe from its own node here (0026). An SSH
server can't: a node's traffic to its own address never gets to it.

### No login before the new SSH policy

**Each apply marks the SSH policy too**, with an accept rule from each SSH server's
own identity to itself, for the login `tailsuite-marker-<port>`. The port is that of
the filter's marker (0016). No device has that account and the agent never makes
one, so the rule lets nobody in.

**No probe starts until every device that runs a server holds the marker**, in the
SSH policy its own client shows. At the wait's bound the run stops with exit 3. The
others don't have to: no device without a server reads its own SSH policy.

The filter's marker isn't enough. headscale sends an *empty* SSH policy when it
can't compile the rules (*read*, `hscontrol/mapper/builder.go`), and every login
would then be refused. The marker also keeps the section from being empty: a node
that's sent no SSH policy keeps its last one (*read*, `tailcfg.go`).

- **It can change which of the two refusals a device sees.** Both count the same.
- **A server's tag that the policy never defines** gets an empty owner list in the
  copy, since a rule can't name an undefined tag. An owner can't change who reaches
  what.
- **A policy whose `ssh` rules name such a login refuses the run** (0065), since the
  lab couldn't tell the rule from the mark.

### Servers and accounts in the lab

- **`ssh: true` on a device in `lab.yaml`** gives it Tailscale's own SSH server, and
  no other device gets one. The container's settings are what they were: no new
  privilege.
- **That server is the device's listener on TCP 22** (0014). A test with `ssh:`
  aimed at a device without one is an error in your own test, and UNKNOWN
  (`no-ssh-server`) for an entry in the policy's `sshTests`.
- **The lab makes the accounts**, before the first login: every plain name in the
  policy's `ssh` rules and `sshTests`, and in the run's tests. `root` is there
  already. When no login will be tried, it makes none.
- **An account it can't make** is a warning, and logins as it aren't tried:
  UNKNOWN, `no-account`, never a deny.

**A result says what the policy allows.** The lab makes the account, so a pass
doesn't say that your real server has it.

**A name the lab can have as an account** is a lower-case letter or `_`, then up to
31 of `a-z`, `0-9`, `.`, `_` and `-`. For any other:

| Name | In a test's `ssh:` | In `sshTests` | In an `ssh` rule |
|---|---|---|---|
| `Root`, `123`, `alice@example.com`, `tag:x` | An error | UNKNOWN, `unclear-name` | Every login between the rule's devices is REFUSED, `unclear-name` |
| `autogroup:nonroot` | An error | UNKNOWN, `unclear-name` | It names every login but `root` |
| `localpart:*@example.com` | REFUSED | REFUSED | Every login between the rule's devices is REFUSED |
| One that starts with `tailsuite-marker-` | An error | UNKNOWN, `unclear-name` | Refuses the run (0065) |

`123` is among them because Tailscale's server also looks a number up as a user ID,
and lets the login in as whoever has it (measured).

### Which logins are REFUSED

**An `ssh` rule counts for a login only when it could be about that login**: it names
it, or says `autogroup:nonroot` and the login isn't `root`, or has a `localpart:` or
a name that nobody can read. So one rule that an engine can't show refuses the logins
it could be about, and no others.

On headscale, a login is REFUSED when such a rule:

- demands a check, or has a `checkPeriod` (#170);
- has a `localpart:` login. headscale 0.29.6 takes those rules, but nobody has
  checked whom they let in;
- names an autogroup or a device posture that headscale's rows refuse, or asks for
  a recording;
- is left out of headscale's copy (0065).

So is every test with `expect: check`, until #170.

**On the Tailscale engine every login is REFUSED, and so is every path to port 22 of
a device with `ssh: true`** (#222). Its lab runs no server, so nothing of `lab.yaml`
is listening there.

### What a run records

Fields are only added:

- `ssh` on a test is its login. A test of a server's port 22 without one has
  `"probe": "ssh"` and no `ssh`.
- `stoppedAt` on a half is `network` or `ssh`, and is there only on a proven
  refusal.
- `control.sshServer` is `on` or `off`, and is there only when the server's own
  client was asked.
- New causes: `no-ssh-server`, `no-account`, `check-demanded`, `ssh-may-accept` and
  `ssh-unreadable`.

The terminal and the page say where a refused login stopped. **The page doesn't show
`ssh` rules yet** (#174), so a login's row names none, and a login never counts as a
test of the network rules on it. **The diff compares who reaches port 22, not who may
log in**, and says so whenever either version has a server (#173).

## Rejected

For the probe:

- **An `ssh` binary in the node.** The image has none. It's one more thing to pin,
  and its messages would have to be parsed.
- **A client on the host.** The host isn't a device of the tailnet.
- **A TCP probe, and reading the compiled SSH policy for the rest.** That's an
  evaluation, not a login (0001).

For a server that nobody may reach:

- **UNKNOWN.** A server that's locked down could never be proven locked down.
- **A device or a rule added only for the control.** That changes the policy under
  test.
- **An open policy first, to see the server answer.** It's one more apply and wait
  in every run, and the server could still stop right after.

For the wait:

- **Comparing each node's SSH policy with one that tailsuite compiles.** That's one
  more compiler to write for each engine, and nobody outside Tailscale knows its
  exactly.
- **A marker inside the user's own rules.** It edits the rules under test, and a
  policy without `ssh` rules has none.
- **Trying a login until its answer changes.** That uses what's under test to say
  when to start testing.
- **A fixed delay.** It's too short on a slow day.

## Evidence

**All of it is from headscale 0.29.6 with Tailscale 1.102.5. No login has been tried
on real Tailscale.** #222 has to show that its compiled rules, its words and its
timing are the same.

- **`TestSSH`** (headscale, on every pull request) tries nine logins on real servers
  and checks each against what the server's own filter and SSH policy say. Every
  refused one has a twin that gets in.
- **The wait is needed.** `TestNoLoginBeforeTheSSHPolicy` changes who may log in five
  times, and tries two devices as soon as each apply returns. With the wait taken out,
  7 of the 10 logins got the old policy's answer (2026-12-30). With it, none did.
- **`TestLogins`** (headscale, on every pull request) runs a synthetic project through
  the runner: accepted, refused at the SSH rule, refused at the network, and a server
  that nobody may reach. Tests that are wrong about the policy fail.
- **"Accepted" means it.** Three of its accepted logins, with no credential, open a
  shell as that account on that device. A refused one opens none.
- **What must never pass a deny**, on the same lab: an account deleted during the run,
  or that can't be made; another process's SSH policy; a server whose client is stuck;
  one that's off; and one that's gone. Each is UNKNOWN. On a scripted lab,
  `TestSSHHalf` breaks conditions 1 to 4, and those of a refusal at the network, one
  at a time.
- **Condition 4 is needed.** With the account deleted, the server refused a login that
  its own policy allows, in the policy's words. Only `ssh-may-accept` caught it.

## Consequences

- **#222** runs the same table, `internal/engine/sshlogins`, on real Tailscale. If its
  compiled rules don't name sources by address, tailsuite can't tell whom a rule lets
  in, and a refusal there is UNKNOWN wherever a rule names the login for anybody.
- **An upgrade of the pinned client can change the server's words.** `TestSSH` then
  fails, and until it's fixed a login refused at the SSH rule is UNKNOWN.
- **The agent has a dependency outside the standard library**, `golang.org/x/crypto`,
  pinned in `go.mod` (0020).
- **Whether a session works**, what somebody can do in it, and which variables
  `acceptEnv` lets through aren't tested.
