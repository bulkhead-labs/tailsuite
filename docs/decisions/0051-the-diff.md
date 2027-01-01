# 0051: The diff: which paths a change opens or closes

Status: **accepted** (2026-12-27). Built in #140. Amended by
[0052](0052-the-github-action.md): in the Action, exit 3 fails the job, a base
with no project doesn't, and git never takes the project's folder for a
repository of its own. Amended by [0053](0053-the-baseline-pack.md): a failed
test is no longer all that fails a pull request. Amends:

- [0030](0030-the-cli.md): a new command, `tailsuite diff`;
- [0048](0048-matrix-run.md): the matrix probes in two waves, and what a diff
  does about a run with no matrix.

It makes a step of the user journey required
([0046](0046-journey-suite-and-ci-triggers.md)).

## Context

- **"What does this change open or close?"** is what a reviewer needs to know
  about a pull request that touches a policy.
- **Comparing the rules answers another question.** Two rules can allow the
  same path, a tag can change with no rule changed, and an engine can drop a
  rule. [0001](0001-truth-over-mocks.md) takes traffic, not a reading of the
  file.
- **"Unchanged" is the dangerous word here.** A path the lab couldn't prove
  may have opened. Called unchanged, nobody looks at it.
- **The matrix (0048) already proves each path** open or closed, or says why
  it can't.

## Decision

`tailsuite diff --base <git ref>` checks the matrix on two versions of the
project, and compares the two results path by path. The base is the project as
that commit has it. The other version is the folder as it is now, uncommitted
and untracked files included, as for `test`.

### What a path did

A path is a source, a destination, a protocol and a port, and only one that
`lab.yaml` declares is checked: between its devices, on the ports under
`listen:` (0048). **A change that opens or closes any other port isn't seen.**
A new grant for SSH to a database whose `lab.yaml` entry declares only 5432
changes nothing in the answer, and gives no warning. The same goes for a grant
for UDP 5432, unless `lab.yaml` declares `{ udp: 5432 }` too. **Nor does the
diff say who can ping what.** A ping isn't a declared port, but any rule that
opens anything from one device to another lets its pings through (0049).

**Amended by [0067](0067-ssh-logins.md):** port 22 of a device with `ssh: true`
is a declared port too. **The diff compares who reaches it, not who may log in**, so
a change that lets somebody in as root moves nothing. Until #173 compares logins, a
diff where either version has such a device says so, on the terminal, in the JSON's
warnings and on the job page.

**Amended by [0074](0074-every-ssh-login.md):** it compares who may log in too, apart
from paths and with counts of its own, and no longer says that it doesn't. No baseline
check looks at logins (#146), so one that opens fails a pull request only by a failed
test.

**Amended by [0075](0075-ssh-checks.md#in-the-diff):** an SSH login can also lose or gain a
check, which neither opens nor closes it.

| Base | Now | Result |
|---|---|---|
| closed | open | **opens** |
| open | closed | **closes** |
| open | open | unchanged |
| closed | closed | unchanged |
| not proven | anything | **not compared**, with each side's state and reason |
| anything | not proven | **not compared**, the same |
| no such path | any state | **only now**, with its state |
| any state | no such path | **only in the base**, with its state |

- **Not proven** is UNKNOWN, REFUSED, or a state this version doesn't know.
- **A path that one version alone has never opens or closes.** Declaring a
  port in `lab.yaml` doesn't open it. It may have been open all along, and
  nobody checked. These paths have a section and a count of their own, which
  says how many are open and how many weren't proven.
- **A renamed device is one gone and one new.** tailsuite can't know they're
  the same. One with other tags or another user keeps its name, so its paths
  compare: that's a change people want to see.
- **`http` to `tcp` on one port is one path**, because a rule allows both or
  neither. **TCP and UDP are two**, on one port too: a rule that goes from
  `tcp:53` to `udp:53` closes one path and opens another, if `lab.yaml`
  declares both. UDP 5432 is never called Postgres, or an admin port (0050).
- **A run whose matrix is missing or was left out is an error**, exit 3. It
  never reads as an empty diff. `diff` has no `--run`, `--only` or `--skip`,
  and ignores a profile's `only:`, `skip:` and `unproven:`, which are about
  tests.

### Two labs, one after the other

- **Everything is checked on both versions before a lab starts**: the files,
  the engine, its copy of the policy, `tofu/`, the credentials and git.
- **The base's lab is torn down before the second starts.** If it fails, or
  the run is interrupted, the second never does. If only its teardown fails,
  its paths are proven all the same, so the second starts, and a warning names
  what's left. Both go through the code that `test` uses for a lab of its own,
  so they're torn down however they end, and `up --clean` finds a lab that a
  killed run left.
- **The lab `up` holds is left alone.** Using it would replace its policy,
  and a changed device or tag needs a new lab anyway (0030). It costs one more
  lab start.
- **Both run on the engine the project asks for now**, whatever the base's
  own profile says. Otherwise a difference could be the engine's.
- **No test runs**, and `.tailsuite/results.json` isn't written: the page
  would show it as a test run.
- **When a version's `tofu/` applies more than tailsuite's module** (0014),
  its paths are all REFUSED, so none of them compares. It gets no lab.

### The matrix probes in two waves

A run of the matrix alone meets #155. When the tunnel between two devices is
down and both send at once, neither handshake finishes for about 5 seconds,
and a probe waits 3. An allowed path then reads UNKNOWN. In `test`, the tests
usually bring the tunnels up first, by luck.

So the matrix probes one path for each pair of devices, waits for those, and
then probes the rest. Only the order is new: no probe is added or repeated,
and what proves a path is the same. A path that's REFUSED without a probe
never stands for its pair. #155 stays open for the tests' own probes, and for
the positive controls.

**Amended by [0062](0062-one-end-sends-first.md):** those are put in order too,
so #155 is settled. The two waves stay.

### Reading the base

`internal/gitbase` runs the `git` binary, with arguments and no shell, and
only commands that read objects: `rev-parse`, `ls-tree`, `cat-file` and
`merge-base`. With no checkout, worktree, stash or `git archive`, no hook or
filter runs, and the user's files, index and `.git` don't change.

- **The ref is checked, then resolved once** to a full commit ID, and only the
  ID is used after that. An empty ref, one that starts with a hyphen and one
  with a character that can't be printed never reach git. A range names two
  commits, so it's refused.
- **Only what a lab needs is copied**: the policy, `lab.yaml`, and the files
  directly in `tofu/`. They go to a new temporary folder that only the user
  can read, and it's removed when the run ends, fails or is interrupted. A
  killed run (SIGKILL) leaves it there, and `up --clean` doesn't look for it.
  A name that isn't one plain file name, or has a character that can't be
  printed, is refused.
- **A symlink is followed inside the commit**, never on the disk. One that
  leaves the repository, or leads nowhere, is an error. So is a submodule.
- **It never fetches**, not even in a partial clone, and never asks for a
  password. A ref that isn't there is an error that says to fetch it.
- **A git hook's own `GIT_DIR` and the like are dropped**, and `refs/replace`
  is ignored, so what's read is what the ID says.
- **Two warnings**, because each makes the answer mean something else: the
  branch lacks some of the base's commits, so their changes show up reversed;
  and `tofu/tailnet.auto.tfvars` is here but not in the base.

### What it says

- **Exit 0 whatever changed**, even when nothing could be compared, and 3 when
  it couldn't run. What opens fails a pull request only through `tailsuite
  test`: by a failed test (0015), or by a baseline check's finding under
  `findings: fail` (0053).
- **stdout is the answer alone**, as text or with `--json`. Progress and
  warnings go to stderr. The JSON carries the warnings about the comparison;
  those about the machine (Docker's host gateway, a temporary folder left
  behind) are on stderr only.
- **When nothing opens, the first line counts what was checked**: "None of
  the 9 paths checked opens, 0 close, 9 unchanged". "No path opens" would
  cover the ports nobody checked, and "0 paths open" would read as nothing
  being open. When some paths weren't compared, it starts with those. When
  something opens, the line is the issue's own ("1 path opens, …") and leaves
  the word out: only ports declared under `listen:` are checked there too.
- **Every checked path that opens or closes is printed**, however many there are. The
  other sections group paths by reason and name up to eight. The JSON has them
  all: its shape is in [architecture](../architecture.md#the-diff).

## Evidence

On a real headscale 0.29.6 lab with Tailscale 1.102.5 nodes, on 2026-12-27,
unless it says otherwise.

- **The two waves are enough for a matrix alone.** Ten fresh labs for each
  row, with no tests, the two orders taking turns:

  | Template | Order | Labs where an allowed path read UNKNOWN |
  |---|---|---|
  | `wide-open` | two waves | 0 of 10 |
  | `wide-open` | all at once | 8 of 10: `server` and `db`, all three paths |
  | `startup` | two waves | 0 of 10 |
  | `startup` | all at once | 8 of 10: `server` to `db:5432` |

  `TestMatrixAloneProvesBothDirections` keeps a lab test of it, and
  `TestMatrixProbesOnePathPerPairFirst` checks the order on a scripted lab.
  Over UDP, `TestTheProtocolsMatrix` and `TestAllowAllOpensUDP` do the same on
  real labs (0049).
- **`TestDiff`** runs the command on real labs. After each run, both labs and
  the base's copy are gone, and every file of the repository, `.git` included,
  is as it was.
  - `opens`: one more grant, on a policy with no IP set, prints the issue's
    example to the byte. The project's own lab is up meanwhile, and keeps its
    filters and its state.
  - `closes`: `wide-open` narrowed to `startup`'s first two grants gives 0, 6
    and 3, with nothing uncompared, and a live control behind each closed path.
  - `one-sided`: one device goes, one comes, and a port is newly declared.
  - `protocols`, on 0049's synthetic project: a rule goes from `tcp:53` to
    `udp:53`, and a UDP listener is newly declared on a port that had only a
    TCP one. One path closes, one opens and 8 are unchanged. The new
    listener's two are apart, and closed. Every cell names its own protocol's
    probe. The answer to an open cell, and to the control behind a closed one,
    was a connection for TCP and none for UDP. What a closed cell's own probe
    sent isn't checked here: `TestUDPCells` does that, on a scripted lab.
  - `interrupted`: cancelled while the second lab's paths are being probed. It
    exits 3 and prints no result.
- **`internal/gitbase`'s tests** use real repositories: hooks and filters that
  would leave a file if they ran, staged, unstaged, untracked and ignored
  changes, hostile refs and file names, symlinks, submodules, a shallow clone
  and another repository's hook environment.
- **Eleven faults planted**, one at a time in a copy of the code, were each
  caught:

  | Fault | Caught by |
  |---|---|
  | Not proven counted as unchanged | `TestChange`, `TestDiffTitle`, `TestWriteDiffText`, `TestDiffExitsZero` |
  | A path on one side only counted as unchanged | `TestChange`, `TestDiffOneSided`, `TestDiffTitle`, `TestWriteDiffText`, `TestDiffJSON` |
  | An open path on one side only counted as opening | `TestChange`, `TestDiffOneSided`, `TestDiffTitle`, `TestWriteDiffText` |
  | The two sides swapped | `TestDiffFollowsTheLabs`, `TestDiffExitsZero` |
  | The base run on its own profile's engine | `TestDiffUsesOneEngine` |
  | A missing or skipped matrix read as an empty one | `TestDiffNeedsBothMatrices`, `TestDiffPassesOnWhatALabSays` |
  | No waves | `TestMatrixProbesOnePathPerPairFirst`, `TestTheProtocolsMatrix`, `TestAllowAllOpensUDP`, and the measurement above |
  | TCP and UDP between two devices sent at once, as if they were two pairs | `TestMatrixProbesOnePathPerPairFirst` |
  | TCP and UDP on one port taken for one path | `TestDiffOneSided`, `TestWriteDiffText`, `TestDiffJSON`, `TestDiffTellsUDPFromTCP` |
  | UDP 5432 called Postgres | `TestWriteDiffText`, `TestDiffTellsUDPFromTCP` |
  | A new UDP listener listed as a TCP one | `TestDiffOneSided`, `TestWriteDiffText`, `TestDiffJSON`, `TestDiffTellsUDPFromTCP` |

## Alternatives

- **Compare the policies.** It needs no lab, and it's what 0001 rules out.
- **Compare with the merge base**, as a pull request page does. The commit the
  user names is the one compared, and a warning says when that surprises. A
  flag can come later.
- **`git worktree add`, or a stash and a checkout.** Both write to `.git`, and
  run hooks and filters.
- **A Go git library.** It's a large dependency for four commands that read,
  and whoever has a base to compare with has git.
- **Use `up`'s lab, or one lab with the policy swapped.** Neither can change a
  device or its tags.
- **Two labs at once.** Faster, with twice the memory.
- **Repeat a probe that read UNKNOWN.** It would hide a lab that's in trouble.

## Given up

- **Ports and devices that `lab.yaml` doesn't declare aren't compared**, and
  nothing says that a changed rule names one. That would take reading the
  policy, which the diff never does.
- **`diff` needs `git` installed.** The container image has none, so `diff`
  exits 3 there and says why.
- **Two of `startup`'s nine paths can't be compared** until #144, on either
  engine: a rule that names an IP set may touch them.
- **It takes two lab starts**, one after the other.
- **A base with no tailsuite project can't be compared with.** That's the pull
  request that first adds tailsuite, and the Action allows for it
  ([0052](0052-the-github-action.md)).
- **A shallow clone can't tell** whether the branch lacks commits, so there's
  no warning in one.
- **On real Tailscale, only the journey's `diff` has run**, where one TCP path
  opens. It passed on 2026-12-28
  ([run](https://github.com/bulkhead-labs/tailsuite/actions/runs/52328151568)).
  `TestDiff` runs on headscale only, so no UDP path has been compared there.
