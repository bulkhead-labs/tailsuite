# 0067: SSH logins

Status: **accepted** (2026-12-30). Built on headscale in #221 and on the Tailscale
engine in #222, the second and third parts of
[#59](https://github.com/bulkhead-labs/tailsuite/issues/59). It settles how a login
is tried and when a refused one is proven. Shown on both engines, but for [what's left
on real Tailscale](#not-yet-shown-on-real-tailscale). Amends
[0014](0014-tailnet-model-and-project-layout.md): `ssh: true` in `lab.yaml`;
[0015](0015-test-file-labels-profiles.md): what a test of a login needs, and what a
demanded check is; [0016](0016-engine-interface-capabilities.md): both engines' `ssh`
rows, and the SSH policy's marker; [0020](0020-node-agent.md) and
[0027](0027-embedded-agent.md): the agent's `ssh` probe, accounts and first
dependency; [0025](0025-headscale-engine.md): a server's flags and the longer wait;
[0026](0026-test-runner.md), [0048](0048-matrix-run.md) and
[0054](0054-the-matrix-on-the-page.md): the positive control of an SSH server;
[0030](0030-the-cli.md): what `test` compares;
[0043](0043-tailscale-engine-and-cleanup.md): the Tailscale engine's SSH servers and
its second marker; [0036](0036-intents-first-verdict-and-map.md): new causes;
[0049](0049-udp-and-icmp-probes.md), [0050](0050-the-headline.md),
[0051](0051-the-diff.md) and [0053](0053-the-baseline-pack.md): port 22 of a server
is one more path; [0061](0061-a-silent-node-never-holds-a-run.md): two more questions
to a node; [0063](0063-unreadable-is-never-nobody.md) and
[0065](0065-ssh-rules-change-only-logins.md): the spelling test covers logins;
[0066](0066-tofus-list-says-which-routes-are-on.md): a login to a machine behind a
router.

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
| It's let in | **Accepted**, once the device's own agent says that the address is its own, and only when an `ssh` rule lets it in as it's written. Else UNKNOWN: `other-peer`, `probe-error` or `ssh-rules-differ` |
| One of the two refusals | **Refused at the SSH rule**, if all of the below holds |
| No answer, or no route | **Refused at the network**, if all of the below holds |
| It asks for a check (**amended by 0075**) | **Check demanded**, on headscale, by [evidence of its own](0075-ssh-checks.md#what-a-demanded-check-takes). The link is never opened, kept or shown |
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
5. No `ssh` rule in the policy lets this source in as this login, as it's written.
   Else `ssh-rules-differ`.
6. When the run ends, every marker is still there. Else `unproved`, as for any
   result.

**The login is then its own positive control**: on that connection, the server
answered this very device and named what it turned down.

**Refused at the network** takes what any closed port does (0026): the target's own
compiled filter lets nothing from the source in on TCP 22, and a positive control.
The control is another device that the filter lets in, or might, and that gets the
server's first line. When there are some and none gets it, that's `control-dead`,
whatever else is known.

### The server and the rules' text have to agree

**The server decides by the rules that headscale compiled, and those can let in more
than the policy says.** headscale 0.29.6 gives a rule with a `localpart:` login to its
source's own devices too. So a rule for `tag:prod` alone let alice in to her own desk,
as `root` as well, and the result was a PASS or a FAIL (#238). **So the server's
answer counts only when the policy's `ssh` rules, as the planner reads them, say the
same.** When they don't, it's UNKNOWN, `ssh-rules-differ`, whichever way round:

- **It got in, and no rule lets it in.** It never passes an `allow` or fails a `deny`.
- **The server refused it, and a rule lets it in.** This is the worse one: a rule that
  the engine loses would pass every `deny` it's about. No rule does that today.
- **It got no answer:** nothing more is asked. That's for the network rules, and the
  target's own filter is read for them.

The rules' text only ever takes a result away. It never makes a PASS or a FAIL.

**Amended by [0075](0075-ssh-checks.md):** a login that gets in also needs that no rule
demands a check of it, and a demanded check passes `expect: check` and fails the other two.

**What headscale 0.29.6 makes of an `ssh` rule**, against its text and Tailscale's
docs ([Tailscale SSH][1], [policy file][2], checked 2026-12-30). All of its compiler
was read (`compileSSHPolicy`, `hscontrol/policy/v2/filter.go`):

| In a rule | headscale | The docs | Such a login is |
|---|---|---|---|
| A `localpart:` login, and a `dst` other than `autogroup:self` | **More than the text.** Those of a user's devices that `src` names may also log in to each other, as every login in the rule. A tagged source gets only itself, which no login reaches | Nothing about it | REFUSED |
| `localpart:*@example.com` as a login | What's before the `@` in the source's own, `root` too, if the domain is the same but for case. A tagged source has none | The same, but nothing about case | REFUSED, whichever login it is |
| Another `localpart:`, such as `localpart:alice` | An account with that whole name | No such form | REFUSED |
| `autogroup:self` as a destination | The source's own devices, none of them tagged | The same | Tried on headscale (**amended by 0072**), and REFUSED on the Tailscale engine |
| `autogroup:member`, `autogroup:tagged` | Every device without a tag, or with one | The same | Tried on headscale for `autogroup:member` as a source, and REFUSED as a destination (**amended by 0072**). REFUSED on the Tailscale engine. `autogroup:tagged` is REFUSED until M4 |
| A check (**amended by 0075**) | Comes before every accept rule, wherever it's written | The same | Tried on headscale, and REFUSED on the Tailscale engine |
| `root`, `autogroup:nonroot` and plain names | `root` only when it's named, `autogroup:nonroot` for every other account, a name for itself | The same | Tried |
| A user or a group with several devices | Each device counts | The same | Tried |
| A tagged device | Nobody's, whoever added it | The same | Tried |
| Several accept rules | They add up | Its broadest example counts on that | Tried |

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
- **A machine behind a subnet router can't have one** (0066): it runs no Tailscale. A
  login to it is the same error, or UNKNOWN in `sshTests`, and the message says to
  name a device. When `*` or a range takes the machine in, the path stays and is
  REFUSED. On an engine that builds LANs it will be UNKNOWN, `no-ssh-server`, since a
  deny there would only be the missing server's doing. The router itself is a device,
  and can be a server like any other.
- **The lab makes the accounts**, before the first login: every plain name in the
  policy's `ssh` rules and `sshTests`, and in the run's tests. `root` is there
  already. When no login will be tried, it makes none.
- **An account it can't make** is a warning, and logins as it aren't tried:
  UNKNOWN, `no-account`, never a deny.

  **Amended by [0074](0074-every-ssh-login.md):** a run also tries every login, as
  `root`, as `tailsuite-user` and as each of those names. An account that only this table
  needs is made after everything else in the run, before the first login as it. When the
  lab can't say whether it has one, that costs only the table its logins.

**A result says what the policy allows.** The lab makes the account, so a pass
doesn't say that your real server has it.

**A name the lab can have as an account** is a lower-case letter or `_`, then up to
31 of `a-z`, `0-9`, `.`, `_` and `-`. For any other:

| Name | In a test's `ssh:` | In `sshTests` | In an `ssh` rule |
|---|---|---|---|
| `Root`, `123`, `alice@example.com`, `tag:x` | An error | UNKNOWN, `unclear-name` | Every login between the rule's devices is REFUSED, `unclear-name` |
| `autogroup:nonroot` | An error | UNKNOWN, `unclear-name` | It names every login but `root` |
| `localpart:*@example.com` | REFUSED | REFUSED | Every login the rule could be about is REFUSED: [which](#which-logins-are-refused) |
| Anything else that starts with `localpart:` | An error | UNKNOWN, `unclear-name` | The same logins are REFUSED, `unclear-name`. With a `*` in its domain it refuses the run (0065) |
| One that starts with `tailsuite-marker-` | An error | UNKNOWN, `unclear-name` | Refuses the run (0065) |

`123` is among them because Tailscale's server also looks a number up as a user ID,
and lets the login in as whoever has it (measured).

### Which logins are REFUSED

**An `ssh` rule counts for a login only when it could be about that login.** All three
have to hold:

| The login is | A rule could be about it when |
|---|---|
| From a device | `src` names the device, or may |
| Into a device | `dst` names the device, or may. `autogroup:self` names only the source's own, but for a rule that the engine's copy leaves out or changes, where it's every user's (**amended by 0072**). **With any `localpart:` login, also when** the two devices are one user's and `src` names both, or may |
| As an account | `users` names it, or has `autogroup:nonroot` and it isn't `root`. **A `localpart:` login, or a name that nobody can read, could be any account** |

A rule that an engine can't show refuses the logins it could be about, and no others.
On headscale that's a rule that:

- demands a check, or has a `checkPeriod` (#170);
- has a `localpart:` login. Whether Tailscale lets those in to the source's own
  devices too, nobody has shown;
- names an autogroup or a device posture that headscale's rows refuse, or asks for
  a recording;
- has a name that nobody can read (0056);
- is left out of headscale's copy (0065).

**The Tailscale engine refuses for the same reasons, and its copy leaves out more**
([0065's table](0065-ssh-rules-change-only-logins.md#rules-an-engines-copy-leaves-out)).

A login needs the network rules as well, so what refuses a test of port 22 between two
devices refuses their logins too, and what refuses the path to a machine behind a
router (0066) refuses a login there. So is every test with `expect: check` REFUSED,
until #170.

**Amended by [0075](0075-ssh-checks.md):** on headscale a check, with or without a
`checkPeriod`, refuses nothing any more, and nor does `expect: check`. A `checkPeriod` that
headscale's copy leaves out still refuses. On the Tailscale engine all of it stands,
but an `accept` rule with a `checkPeriod` is refused there as an `ssh` rule, not for a check.

### On the Tailscale engine

The rest of this record holds there too. What's different comes from users being
tags (0043):

- **A marker's rule is from one tag to that same tag**, and so is a rule for a user's
  own devices.
- **It can't show whether a `localpart:` rule lets a user in to their other
  devices.** Every device in an API-only tailnet has a tag, so no user has two, and a
  tagged source has no login that such a rule could mean. Tailscale's API saved one
  from a tag in the recordings below, and the compiled rule lets nobody in. Only a
  tailnet with real users can show it (#21).
- **A policy that Tailscale's API rejects ends the run**, whichever rule it was about.
  So the copy leaves out each kind of `ssh` rule that the API isn't known to save
  (0065). It has saved for tailsuite every other kind that the copy is known to hold,
  but for **an action with a space before it**, such as `" accept"`: headscale's
  recordings, below, have that saved, and the API hasn't answered tailsuite about it. It's
  in a copy only when your own rule says it.

### What a run records

Fields are only added:

- `ssh` on a test is its login. A test of a server's port 22 without one has
  `"probe": "ssh"` and no `ssh`.
- `stoppedAt` on a half is `network` or `ssh`, and is there only on a proven
  refusal.
- `control.sshServer` is `on` or `off`, and is there only when the server's own
  client was asked.
- New causes: `no-ssh-server`, `no-account`, `check-demanded`, `ssh-may-accept`,
  `ssh-unreadable` and `ssh-rules-differ`.

The terminal and the page say where a refused login stopped. **The page doesn't show
`ssh` rules yet** (#174), so a login's row names none, and a login never counts as a
test of the network rules on it. **The diff compares who reaches port 22 of a device,
not who may log in**, and says so whenever either version has a server (#173).

**Amended by [0075](0075-ssh-checks.md):** `saw` can also be `check`, and the cause
`check-demanded` is gone.

**Amended by [0074](0074-every-ssh-login.md):** `test` also reports every login under a
key of its own, `logins`, and `diff` compares them, apart from who reaches port 22.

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

For a rule that headscale compiles into more than it says:

- **Leaving it out of headscale's copy.** The logins that nobody can tell would then
  read as proven refusals.
- **Taking headscale's word for the source's own devices.** Tailscale's docs don't say
  so, and nobody has shown that it does.
- **Only the refusal, with no check in the runner.** It covers the one difference
  that's known, in the version that was read.
- **Letting the rules' text decide.** That's an evaluation, not a login (0001).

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

**It's from headscale 0.29.6 with Tailscale 1.102.5**, but for [the run on real
Tailscale](#on-real-tailscale), and for what Tailscale's own control plane compiled in
the recordings below.

- **`TestSSH`** (headscale, on every pull request) tries nine logins on real servers
  and checks each against what the server's own filter and SSH policy say. Every
  refused one has a twin that gets in.
- **The wait is needed.** `TestNoLoginBeforeTheSSHPolicy` changes who may log in five
  times, and tries two devices as soon as each apply returns. With the wait taken out,
  7 of the 10 logins got the old policy's answer (2026-12-30). With it, none did.
- **`TestLogins`** (headscale, on every pull request) runs a synthetic project through
  the runner: accepted, refused at the SSH rule, refused at the network, and a server
  that nobody may reach. Tests that are wrong about the policy fail. One of its
  servers is a subnet router too, and a login to the LAN behind it is REFUSED.
- **"Accepted" means it.** Three of its accepted logins, with no credential, open a
  shell as that account on that device. A refused one opens none.
- **What must never pass a deny**, on the same lab: an account deleted during the run,
  or that can't be made; another process's SSH policy; a server whose client is stuck;
  one that's off; and one that's gone. Each is UNKNOWN. On a scripted lab,
  `TestSSHHalf` breaks conditions 1 to 4, and those of a refusal at the network, one
  at a time. `TestALoginTheRulesDontExplain` breaks condition 5, and its like for a
  login that gets in.
- **headscale's compiler was compared with the rules' text** (2026-12-30), by running
  its own code at `v0.29.6` on 43,920 policies of one to three rules, for ten devices.
  Of 23.7 million logins, 83,062 came out differently, each between two devices of one
  user, by a rule with a `localpart:` login. 82,368 got in, or were asked for a check,
  where the text lets nobody in. In the other 694 such a check came before an accept
  rule. None was refused that the text lets in. That was a one-off.
  `TestTheRulesOfALoginThatRunsLetItIn` holds the planner to its result, and to the
  text for each login that runs.
- **Tailscale's control plane gives such a rule to its source's device too.** That's
  in the recordings of it that headscale's authors keep
  ([ssh_results](https://github.com/juanfont/headscale/tree/v0.29.6/hscontrol/policy/v2/testdata/ssh_results),
  read 2026-12-30). Every user in them has one device, so they don't show whether a
  second one could log in.
- **On a lab, alice gets in to her desk by a rule for `tag:prod`.** A step of
  `TestLogins` tries it: those logins are REFUSED, and UNKNOWN when the plan is made
  without that rule. So is a login that the server refuses and the plan's rules let in.
  Bob's logins, which the rule isn't about, run.
- **Condition 4 is needed.** With the account deleted, the server refused a login that
  its own policy allows, in the policy's words. Only `ssh-may-accept` caught it.
- **The Tailscale engine's copy of a policy gives the same answers, on headscale.**
  `TestTailscaleCopyOnHeadscale` (on every pull request) puts that copy, with users as
  tags and both markers, on a headscale lab. The eight logins that the engine tries, the
  changes and the runner's own suite come out as they do on headscale's copy
  (2026-12-30).
- **What the Tailscale engine's copy holds was taken apart** (`TestTailscaleSSHCopy`):
  the copies of the 55 rules in `sshforms` that it keeps, and of the policies that the
  logins run under. Each part is in a rule that Tailscale's API saved in [the run
  below](#on-real-tailscale), but for the one exception
  [above](#on-the-tailscale-engine).
  `TestACopysNames` puts some 3,000 other accounts and `acceptEnv` patterns in a rule,
  and finds no other part. That the API judges a rule by such parts, and not by which
  tag or account it names, is a guess. Its known answers fit it.
- **Tailscale's compiled rules name their sources by address**, as condition 4 needs.
  They do in all 80 policies it saved in those recordings: 626 sources, each one
  address. So they did in the run below. Every device got an SSH policy in both, an empty
  one where no rule was about it.

### On real Tailscale

**[One branch run](https://github.com/bulkhead-labs/tailsuite/actions/runs/52787178037)
tried logins there, on 2026-12-31**, on throwaway tailnets whose devices all have tags
(0058). `TestSSHLogins` starts the lab as a run does, and takes the same steps as
`TestTailscaleCopyOnHeadscale`. All of them passed, in 24 s:

- **The server's words are the ones above.** The table's eight logins came out as they
  do on headscale: four got in, two were refused by the server and two at the network.
- **The wait holds.** Of 10 logins tried as soon as a new policy was there, over five
  changes, none got the old one's answer. Each change took 0.9 s to apply. Both markers
  reached each server together, within 0.1 s of it.
- **The marker's shape works.** The API saved a rule from a tag to the same tag, and the
  compiled rule names the server's own addresses.
- **An `ssh` rule alone opens nothing** (0065).
- **The runner's suite has the same 15 results**: 14 PASS, and one REFUSED on purpose, for
  a rule with a check.

`TestSSHForms` then asked the API about `ssh` rules, on a tailnet with no device.
[0065](0065-ssh-rules-change-only-logins.md#what-the-api-says-now) has its answers. **The
test failed**, for two reasons that are fixed since:

- **The API refused five of the engine's copies**, each with a rule that has nobody in
  `src` or `dst`. Such a rule refuses the run now.
- **It ran out of its 5 minutes.** The API saves five policies at once and then one every
  5 s, whether it takes them or not. The test had counted on 0.3 s. Three copies and all
  70 rules that no copy holds got no answer. The test now saves its copies together, and
  asks about the other rules through `/acl/validate`, which the API didn't hold back: 77
  answers in 3 s.

### Not yet shown on real Tailscale

- **What `localpart:` lets in.** Only a tailnet with real users can show it (#21). Those
  logins are REFUSED.
- **That the API saves an action with a space before it**, the one kind of rule that a
  copy can hold and that got no answer.
- **What the API makes of the rules in `sshforms` that no copy holds.** 70 had no answer.
  One more, a check from a tag, it refused. `TestSSHForms` asks again in the next branch
  run, and about 31 rules that only headscale's recordings have an answer for. First it
  checks that `/acl/validate` refuses what the API wouldn't save. If it doesn't, they stay
  open. Five rules aren't asked: they need a user, or a domain of the tailnet's own.
- **SSH in the nightly run**, which gets it with #175's journey step.

## Consequences

- **Nobody has compared Tailscale's compiler with the rules' text**, as was done for
  headscale's. Where they disagree about a login, it's UNKNOWN, `ssh-rules-differ`.
- **If Tailscale stops naming sources by address**, tailsuite can't tell whom a rule
  lets in. A refusal there is then UNKNOWN wherever a rule names the login for anybody.
- **#169 reads `autogroup:self` as the source's own devices for an `ssh` rule** (0072).
  Read as any user's, a proven refusal between two users' devices would be
  `ssh-rules-differ`.
- **An upgrade of the pinned client can change the server's words.** `TestSSH` then
  fails, and until it's fixed a login refused at the SSH rule is UNKNOWN.
- **The agent has a dependency outside the standard library**, `golang.org/x/crypto`,
  pinned in `go.mod` (0020).
- **Whether a session works**, what somebody can do in it, and which variables
  `acceptEnv` lets through aren't tested.

[1]: https://tailscale.com/docs/features/tailscale-ssh
[2]: https://tailscale.com/docs/reference/syntax/policy-file
