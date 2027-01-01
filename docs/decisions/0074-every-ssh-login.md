# 0074: Every SSH login is tried, and counted apart from paths

Status: **accepted** (2026-12-31). Built for `tailsuite test` in
[#271](https://github.com/bulkhead-labs/tailsuite/issues/271). The diff's half is still
to come ([#250](https://github.com/bulkhead-labs/tailsuite/issues/250)).

## Context

A test checks the login its author thought of. The question behind it is who can log in
to what, and as whom. The matrix (0048) doesn't answer it: port 22 of a server is
`open` when the server answers, whoever may log in (0067). So a policy that lets
everybody in as `root` looked the same in the headline as one that lets in nobody.

## Decision

**After the matrix, `tailsuite test` tries every login**: from each device, on every
other one with `ssh: true` in `lab.yaml`, as each account.

### Which accounts

1. **`root`.**
2. **`tailsuite-user`**, a fixed name that stands for every account nobody named. A rule
   for `autogroup:nonroot` lets those in too, and only a login as one of them shows it.
   If a rule or a test names `tailsuite-user` itself, it's an account like any other.
3. **Each plain name** in the policy's `ssh` rules, its `sshTests` and the tests. Tests
   that a run skips count, so that `--skip` doesn't change the table.

### Four states

| State | When |
|---|---|
| `accepted` | The server let the login in, by all that 0067 asks of an accepted one |
| `denied` | 0067's proof of a refusal holds, and the login says where it stopped (`stoppedAt`: `ssh` or `network`) and what its control was |
| `REFUSED` | A rule that the lab can't show could be about the login (0067). It isn't tried |
| `UNKNOWN` | Everything else, with its cause |

- **It's the same code as a test's login**, and no state has weaker evidence. A state or
  a `stoppedAt` that this version doesn't know counts as not proven.
- **The JSON says `denied`**, since `refused` would differ from `REFUSED` only by its
  case. The text says "refused at the SSH rule" and "refused at the network".
- **A demanded check is neither yes nor no.** [#170](https://github.com/bulkhead-labs/tailsuite/issues/170)
  gives it a state and a group of its own.

### Counted apart

- **A login is never a path.** The matrix and its counts don't change.
- **The headline gets one more line**, after the count of paths. With even one login not
  proven, it doesn't say "all", and when none got in, it starts with those. It counts
  the logins as `root` again, since that's the account that matters most.
- **The table never changes the exit code**, like the matrix, and it can't change a
  test's result.
- **A run narrowed by `--run`, `--only` or a profile's `only:` leaves it out**, and says
  so.
- **When the policy has `ssh` rules and no device has a server**, the headline says that
  nothing was tried. Saying nothing could read as nobody getting in.

### What it may cost the rest of the run

- **It's after the tests and the matrix**, with a time limit of its own. What isn't
  done by then is UNKNOWN, `out-of-time`. Logins go one account at a time, `root` first.
- **The accounts that only the table needs are made after the tests**, in a request of
  their own. An agent that's slow or says nothing then costs the table its logins there,
  and the tests nothing. An agent that can't say which accounts a *test* needs still
  ends the run.
- **Once they're all in, the lab's policy and the servers' addresses are checked again.**
  If the lab no longer holds this run's policy, every login is UNKNOWN.

## Rejected

- **Taking "refused at the network" from the matrix's cell for port 22.** It would save
  most of the logins on a strict policy. But then a login that was never tried would
  read as refused.
- **The first named login as the ordinary account.** It can differ between two versions
  of a policy, so a diff couldn't compare them, and it doesn't show what
  `autogroup:nonroot` lets in.
- **Trying a named account only where its rule points.** That would miss a rule that
  the engine reads too widely, which happened (#238).
- **A grid in the terminal.** It has three sides, and each account doubles its width.
- **Making every account at the start**, with the tests'. One silent agent would end a
  run in which no test needs an account.

## Given up

- **Time**, in proportion to servers × devices × accounts.
- **One name stands for all that nobody named.** A rule that the engine wrongly read as
  naming some other account wouldn't show.
- **The accounts are the lab's.** The table says what the policy does, not that your
  server has the account. The text says so under it.
- **`tailsuite test` hasn't tried the table on real Tailscale.** The engine's own test
  has it now (`TestSSHLogins`), and hasn't run there since.

## Evidence

All on headscale 0.29.6 with Tailscale 1.102.5, on 2026-12-31, on synthetic policies.
Nothing here ran on real Tailscale.

- **The whole table, against one written by hand from the policy** (`TestLogins`, on
  every pull request): 7 devices, 4 of them servers, and 6 accounts. Of the 144 logins,
  11 were accepted, 23 refused at the SSH rule and 108 at the network, and 2 are REFUSED
  for a rule with a check. The same table comes out of the command
  (`TestSSHLoginsFromTheCommand`) and of the Tailscale engine's copy of the policy on a
  headscale lab (`TestTailscaleCopyOnHeadscale`).
- **It took 3.4 s** for the 142 that were tried, with the checks after them, on a small
  virtual machine. The limit is 5 minutes.
- **Many logins at once on one server** get the same answers as a few
  (`TestOneServerTakesManyLoginsAtOnce`: 120 logins, up to 64 at a time).
- **What must never read as refused**, on that lab: an account deleted during the run, a
  policy replaced before or during the table, a server whose client is stuck, and one
  that's off. Each is UNKNOWN.
- **Nine faults, planted one at a time** in the code that settles and takes back a login,
  each failed a unit test: an unproven login counted as denied, no control asked for, a
  dead one taken, no `stoppedAt` asked for, a demanded check read as accepted, a replaced
  policy, a moved server and checks that didn't finish each ignored, and denied logins
  kept when a run's results are taken back.
