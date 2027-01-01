# 0074: Every SSH login is tried, and counted apart from paths

Status: **accepted** (2026-12-31). Built for `tailsuite test` in
[#271](https://github.com/bulkhead-labs/tailsuite/issues/271), and for `tailsuite diff`
in [#250](https://github.com/bulkhead-labs/tailsuite/issues/250). Amends
[0030](0030-the-cli.md), [0050](0050-the-headline.md), [0051](0051-the-diff.md),
[0052](0052-the-github-action.md),
[0054](0054-the-matrix-on-the-page.md),
[0061](0061-a-silent-node-never-holds-a-run.md) and [0067](0067-ssh-logins.md).

## Context

A test checks the login its author thought of. The question behind it is who can log in
to what, and as whom. The matrix (0048) doesn't answer it: port 22 of a server is
`open` when the server answers, whoever may log in (0067). So a policy that lets
everybody in as `root` looked the same in the headline as one that lets in nobody.

## Decision

**As its last phase, `tailsuite test` tries every login**: from each device, on every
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
| `REFUSED` | A rule that the lab can't show could be about the login (0067), the engine has no SSH logins, or no lab can stand in for the project (0032). It isn't tried |
| `UNKNOWN` | Everything else, with its cause |

- **It's the same code as a test's login**, and no state has weaker evidence. A state or
  a `stoppedAt` that this version doesn't know counts as not proven.
- **The JSON says `denied`**, since `refused` would differ from `REFUSED` only by its
  case. The text says "refused at the SSH rule" and "refused at the network".
- **A demanded check is neither yes nor no.** [#170](https://github.com/bulkhead-labs/tailsuite/issues/170)
  gives it a state and a group of its own.

  **Amended by [0075](0075-ssh-checks.md):** it did. The fifth state is `check`: the server
  asked for one, by all that 0075 asks of a demanded check.

### Counted apart

- **A login is never a path.** The matrix and its counts don't change.
- **The headline gets one more line**, after the count of paths. With even one login not
  proven, it doesn't say "all", and when none is proven accepted, it starts with those.
  It counts the logins as `root` again, where that adds something, since that's the
  account that matters most.
- **The table never changes the exit code**, nor any test, path or baseline check.
- **A run narrowed by `--run`, `--only` or a profile's `only:` leaves it out**, and says
  so.
- **When the policy has `ssh` rules and no device has a server**, the headline says that
  none was tried. Saying nothing could read as nobody getting in.

### In the diff

- **`tailsuite diff` tries every login on both versions**, each on its own lab, after
  the matrix, and compares them login by login. They have a title, counts and sections
  of their own, and never change what the diff says of paths, or its exit code.
- **A login opens or closes only between an accepted one and a proven refusal.** A
  refusal that moved between the network and the SSH rule is unchanged: nobody got in
  either time. Anything else, a demanded check included, is "couldn't be compared".

  **Amended by [0075](0075-ssh-checks.md#in-the-diff):** a demanded check compares too.

- **Both versions are tried as one list of accounts**: `root`, `tailsuite-user`, and the
  names in either policy and in `tests/` as it is now. With a list for each, a policy
  that first names `admin` would give logins that only this version has, when what it
  does is open them.
- **The base's `tests/` isn't copied from git.** A name that only it has is in neither
  policy, so `tailsuite-user` stands for it.
- **A `tests/` that can't be read doesn't stop a diff**, which runs no test. It's a
  warning.
- **When `ssh` rules have no server to try them on**, the diff says so: that logins
  weren't compared, or, when the other version's were tried, which version's rules
  weren't. A change can take the last `ssh: true` away and let `root` in at once. The job
  page also says that a login on a device without `ssh: true` isn't seen.
- **A job page that's cut keeps what opens.** The titles stay, then the paths and logins
  that open, in turn, then the rest in order. What the diff doesn't see is below the
  text, and is never cut. Before, a long list of paths that close would have taken a new
  `root` login off the page.

### What it may cost the rest of the run

- **It's the last phase, after the baseline checks**, which can change the exit code
  under `findings: fail` (0053). Before them, it could take their time in a page run,
  which has 15 minutes in all (0038), or find an agent silent, which isn't asked again
  in that run (0061). Either could make a finding UNKNOWN, and turn exit 1 into 0.
- **So nothing that happens during the table changes what the run has concluded.** It
  does make the run longer. One that's stopped meanwhile, by Ctrl-C, the page's Stop or a
  CI job's own limit, has no results at all, as during any other phase.
- **It has five minutes**, or less in a page run: what's left of its time, less what the
  checks and saving need. What isn't settled by then is UNKNOWN, `out-of-time`. Logins
  start account by account, `root` first.
- **The accounts that only the table needs are made just before it**, in a request of
  their own. An agent that's slow or says nothing then costs the table its logins there,
  and nothing else. An agent that doesn't say whether it has an account that a *test*
  needs still ends the run.
- **Once they're all in, the lab's policy and the nodes' listeners are checked again**,
  as after the matrix. If the lab no longer holds this run's policy, or the checks don't
  finish, no login stays `accepted` or `denied`. If a server's listeners changed, or its
  agent no longer says, every login on it that was tried is UNKNOWN.
- **In the text it comes after the baseline checks too**, so a job page that's cut for
  its length never loses a check to a long table.

## Rejected

- **Trying the logins before the baseline checks, and keeping time back for those.** How
  long they take isn't known beforehand, and a silent agent would still cost them.
- **Taking "refused at the network" from the matrix's cell for port 22.** It would save
  most of the logins on a strict policy. But then a login that was never tried would
  read as refused.
- **The first named login as the ordinary account.** It can differ between two versions
  of a policy, so a diff couldn't compare them, and it doesn't show what
  `autogroup:nonroot` lets in.
- **Trying a named account only where its rule points.** That would miss a rule that
  the engine reads too widely, which happened (#238).
- **A grid in the terminal.** It has three sides, and each account doubles its width.
- **Saying on the job page that a login as any other account isn't seen.** It isn't
  quite so: `tailsuite-user` stands for those. The page names the accounts instead.
- **Making every account at the start**, with the tests'. One silent agent would end a
  run in which no test needs an account.

## Given up

- **Time**, in proportion to servers × devices × accounts, and twice that in a diff.
- **One name stands for all that nobody named.** A rule that the engine wrongly read as
  naming some other account wouldn't show.
- **The accounts are the lab's.** The table says what the policy does, not that your
  server has the account. The text says so under it, when a login was proven.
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
  virtual machine.
- **A run with the table and one without say the same of everything else**
  (`TestLoginTableNeverChangesTheBaseline`, on a scripted lab under `findings: fail`),
  when the logins take all the time there is, when an agent stops answering, and when
  another process replaces the policy or moves the listeners. With the table before the
  baseline checks, the test fails.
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
- **The diff, through the command on two real labs** (`TestDiff/logins`, 2027-01-01): a
  change takes one `ssh` rule away and adds another. Of 168 logins, 2 open, 1 closes, 163
  are unchanged and 2 couldn't be compared, for the rule with a check. None of the 30
  paths changes. Each login's state on both sides matches a table written by hand, and
  each accepted or refused one has its evidence.
- **On a pull request's page** (`TestActionOnAPRThatOpensALogin`, on headscale): a change
  that only lets somebody in as `root` opens no path, passes its tests, and is the page's
  title.
- **The diff's title never rounds up** (`TestDiffLoginTitleNeverRoundsUp`): 6,642 mixes of
  logins on two sides, each accepted, refused or not proven, give the right four numbers.
- **Faults planted in the diff's code, one at a time.** Eleven, each now caught by a unit
  test: an unproven login taken for a refused one, one not compared counted as unchanged,
  each version given its own accounts, two lists of accounts let pass, a missing login let
  pass, the two sides swapped, a demanded check read as accepted, a page cut from the
  end, logins that one version alone has counted in the page's title, and no word of `ssh`
  rules without a server or of a `tests/` that can't be read. The one about the title got
  through at first, and has a case of its own since.
