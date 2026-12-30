# 0048: The matrix run: every device pair on every declared port

Status: **accepted** (2026-12-27). Built in #138. Amends:

- [0026](0026-test-runner.md): a run also checks every pair on every
  declared port, and there a path can be proven open past a rule the
  engine's copy of the policy leaves out;
- [0030](0030-the-cli.md): whether `up`'s lab still holds this run's
  policy is asked after the tests, and again after the matrix;
- [0016](0016-engine-interface-capabilities.md),
  [0025](0025-headscale-engine.md) and
  [0043](0043-tailscale-engine-and-cleanup.md), only in when things come:
  IP sets and app grants (#144), and pinned addresses on headscale (#67),
  are M4, not M2.

Amended by:

- [0049](0049-udp-and-icmp-probes.md) (2026-12-27): a declared UDP port has
  cells too;
- [0051](0051-the-diff.md) (2026-12-27): the cells are probed in two waves,
  and `tailsuite diff` runs the matrix with no tests;
- [0053](0053-the-baseline-pack.md) (2026-12-27): after the matrix, the
  baseline pack probes ports nobody declared, with the same judge and outside
  the matrix. Under `findings: fail` it can change the exit code; a cell still
  can't;
- [0056](0056-names-in-rules.md) (2026-12-28): a cell is REFUSED too when a
  name could be one of its two devices and nobody can tell. Its cause is then
  `unclear-name`.

Adds to [0015](0015-test-file-labels-profiles.md) (what a narrowed run
leaves out, and that a cell never changes the exit code),
[0038](0038-page-runs.md) (the page's count includes the cells) and
[0044](0044-tofu-export-and-roundtrip.md) (`Compare` covers the matrix).

"The matrix" here is the **reachability matrix**: what reaches what. The
one in 0016 is the capability matrix: what each engine can do.

## Context

- **A test checks the path its author thought of.** M2 asks the question
  behind it: what can reach what? The headline (#33), the diff between two
  policies (#140), the baseline pack (#32) and the page's table (#142) all
  read the answer.
- **"Closed" is the dangerous word.** Nothing gets through to a service
  that's down, a node that's offline or a lab that lost a rule. Each looks
  like a policy that blocks. [0001](0001-truth-over-mocks.md) allows
  "closed" only where the lab proved it.
- **The runner already knows how to prove one path**: its probes, how it
  reads an outcome, the filter check and the positive control (0026).

## Decision

### Cells

After the user's tests, `tailsuite test` probes one **cell** for each
ordered pair of different devices and each `listen:` entry of the
destination. Cells come from `lab.yaml` alone, never from what happens to
listen in the lab. Each goes through the same code as a test's pair, with
the listener's own protocol.

**Amended by [0067](0067-ssh-logins.md):** a device with `ssh: true` has one
more, for TCP 22. It's `open` when the server answers, whoever may log in.

| State | When |
|---|---|
| `open` | The destination answered, by its own name |
| `closed` | All four hold: the probe was dropped or had no route; the destination's compiled filter was read, and nothing in it might admit the source on that port; the positive control answered in this run; the engine's copy of the policy is exact for the pair. **0056:** and no name in it only may be one of the two devices |
| `REFUSED` | The copy isn't exact for the pair, and no traffic got through. **0056:** or a name could be one of its devices and nobody can tell |
| `UNKNOWN` | Everything else, with its cause |

**The positive control** is a deny test's (0026): a lab device the
destination's filter admits on that port. The destination is its own
control, probing its own tailnet address, in two cases:

- the filter admits no other lab device;
- it admits some, and none of them got through. The lab couldn't deliver
  traffic the policy allows.

So when `control.from` equals `to`, a reader may conclude that the service
was up, and nothing more: not that the policy lets nobody in, nor that any
path to the service works. The cell is still `closed`, because the filter
doesn't admit its source. What shows that no lab device may reach a port is
every cell to it being `closed`.

**Amended by [0067](0067-ssh-logins.md):** an SSH server is never its own
control that way, since it doesn't answer its own node. When the filter admits no
other device, the target's own Tailscale client says that the server is on, and
the cell's control has `sshServer: "on"`. When it admits some and none got through,
the cell is UNKNOWN (`control-dead`).

### A rule the engine's copy leaves out

A test whose pair such a rule could touch is REFUSED before any probe.
On `startup` that's every pair from `bobs-laptop`, because one grant names
an IP set. For a cell it matters what kind of gap the copy has:

- **Only whole rules are missing.** A rule only ever allows, so the copy
  allows no more than the policy does. The cell is probed. Traffic that
  gets through proves the path `open`; a block proves nothing, so
  anything else is REFUSED. (A copy with no rule left is refused as a
  whole, as before.)
- **Anything else**, such as a posture condition taken off a rule that
  stays, an address the lab can't reproduce, an app grant or a node
  attribute. The copy might allow more than the policy, so even an answer
  would prove nothing. The cell is REFUSED with no probe.

The planner works this out rule by rule (`Needs.OpenProvable`). A rule is
left out when the lowering records a removal that points at the rule
itself, not at something inside it.

### A run

1. The tests run, and their results, the summary and the exit code are
   settled, as before. No cell changes the exit code; the baseline pack, after
   the matrix, can (0053).
2. On `up`'s lab, `StillHolds` is asked. If another process replaced the
   policy, the tests' results are taken back as before, and no cell is
   probed.
3. The cells are probed. Then the listeners' generations and `StillHolds`
   are checked again, and a failure there takes back only cells.

- **A cell can't change a test's result, the summary or the exit code**,
  not even under `--strict`. The matrix has no error of its own: a lost
  session or an unreadable filter makes that cell UNKNOWN. A `tofu/` that
  applies more than tailsuite's module makes every cell REFUSED.
- **One cell for each pair of devices first, then the rest** (0051). When
  two devices first send to each other at the same moment, an allowed path
  can read UNKNOWN (#155). The order brings the tunnels up from one end at a
  time. It adds no probe and changes no evidence.

  **Amended by [0062](0062-one-end-sends-first.md):** the positive controls
  behind the cells are put in order too.

- **64 cells at a time, five minutes in all.** What isn't settled by then
  is UNKNOWN (`out-of-time`). The tests keep their 8 at a time.
- **The matrix ends in time to save the run.** A run that outlasts its
  caller's own limit is dropped whole, the tests' settled results with it.
  Only a page run has such a limit, 15 minutes (0038). So the cells get
  five minutes, or what the caller has left less a minute and a half,
  whichever is shorter:
  - **a minute for the checks after the cells.** They have that limit in
    every run, because a node that never answers would hold up the results
    for good. If they don't finish, every open or closed cell is taken
    back (`out-of-time`);
  - **half a minute to end the sessions and save the results.**

  With less than that left, no cell is probed. The reason on each cell
  names the limit that applied.

  **Amended by [0061](0061-a-silent-node-never-holds-a-run.md):** a node that
  doesn't answer the checks has a limit of its own, 10 seconds, and takes back
  only the cells to it. The minute can now only run out on the check of the
  policy, and that still takes back every cell.

- **A node's filter is read, and a control probed, by one caller at a
  time**, so 64 cells don't all do the same work.

  **Amended by [0061](0061-a-silent-node-never-holds-a-run.md):** a filter whose
  read failed twice isn't read again in that run.

- **`--run`, `--only`, a profile's `only:` and the page's one-test run
  leave the matrix out**, and the output says so. `--skip` doesn't: it
  names tests, not paths.

### Output

- **JSON:** one new key on the run, `matrix`. Its shape, and what a reader
  can rely on, is in
  [architecture](../architecture.md#the-reachability-matrix). `state` is
  the only verdict, and a skipped matrix has no `summary`, so it can't
  read as "0 open".
- **Text:** a line per declared port with who reaches it, then the paths
  that weren't proven, with why.
- **JUnit** has no cells: they have no expectation to pass or fail.
- **On stderr**, `tailsuite test` says when the matrix starts, how many
  paths it has and how long it may take. The results only print after it.
- **Exit code 2 now says "no test was proven"**, not "nothing": the
  matrix may have proven paths.
- **`Compare`** checks each cell's state, cause and refusals, so the
  `tofu/` round trip (0044) covers them.

## Evidence

All on a real headscale 0.29.6 lab with the `startup` template, on
2026-12-27, unless it says otherwise.

- **`TestTheStartupMatrix`** names all nine cells: three open, four
  closed, two REFUSED.

  | from \ to | server:80 | server:9000 | db:5432 |
  |---|---|---|---|
  | laptop | open | closed | closed |
  | bobs-laptop | open | REFUSED | REFUSED |
  | server | – | – | open |
  | db | closed | closed | – |

  Each closed cell has a control that answered in that run: for
  `server:9000`, which the policy lets nobody reach, it's the server
  itself. The same tests run without a matrix gave the same results.
- **What can't be proven isn't called closed**, with real traffic:
  - `TestMatrixDeadServiceIsNeverClosed`: `db` resets every connection to
    its port while the listener stays declared. The blocked path is
    UNKNOWN (`control-dead`), and so is the allowed one
    (`target-refused`).
  - `TestMatrixChangedListenersAreUnknown`: `db`'s listeners are closed
    after the tests and before the cells. The tests keep their results,
    and `db`'s cells are UNKNOWN (`moved`).
  - `TestMatrixReplacedPolicyProvesNothing`: another policy is applied
    during the run. No cell is open or closed.
- **`TestInitUpTestDown`** sees the same nine cells through the CLI: on
  `test`'s own lab, on `up`'s, and in a run from the page. A one-test run
  has no matrix, and says so.
- **Five faults planted**, one at a time in a copy of the code, were each
  caught:

  | Fault | Caught by |
  |---|---|
  | `closed` with no live control | `TestCellState`, `TestClosedNeedsAllFour`, and on a real lab `TestMatrixDeadServiceIsNeverClosed`: the dead service read as closed |
  | A block past a left-out rule read as `closed` | `TestCellState`, `TestClosedNeedsAllFour`, and on a real lab `TestTheStartupMatrix`: both REFUSED cells read as closed |
  | A pair with a removed posture condition probed | `TestACopyThatMayAllowMoreIsNotProbed` (the runner), `TestNeedsOpenProvable` (the planner, on both engines' lowerings) |
  | A matrix failure changing the exit code | `TestMatrixNeverChangesTheExit`, `TestMatrixRunOrder` |
  | A skipped matrix read as 0 open | `TestMatrixJSON` |

- **The minute and a half is generous.** On that lab `StillHolds` took
  0.14 to 0.23 s for four devices, and it asks them one after the other, so
  a minute covers about a thousand. Ending the sessions took 5 ms.
  `TestMatrixLeavesTimeToSaveTheRun` and `TestMatrixChecksThatNeverFinish`
  check the limits on a scripted lab. With the caller's limit ignored, or
  the checks unbounded, they fail.
- **How many at once.** In a trial while this was planned, 384 probes (256
  of them dropped) on one four-device lab were all read correctly at 8,
  32, 64 and 128 at a time, in 96, 24, 12 and 6 seconds. An overloaded
  machine can't fake a closed cell: a timeout from a source the filter
  admits is UNKNOWN (`filter-may-admit`).
- **Not run: the Tailscale engine.** The code and the states are the same
  on both, and the nightly journey checks the three open paths there.

  **Run on real Tailscale (2026-12-29):** the journey in the
  [nightly](https://github.com/bulkhead-labs/tailsuite/actions/runs/52526699626)
  got `startup`'s counts, 3 open, 4 closed and 2 REFUSED, and `wide-open`'s nine
  open. The rest of this section has only run on headscale.

## Alternatives

- **Read what an IP set holds, instead of probing past the rule.** The one
  in `startup` holds a range no lab device can be in, so all nine cells
  could be proven. But it changes the results of users' own tests, undoes
  a trade-off 0026 accepted, and is M4's work (#144).
- **Mix the cells in with the tests.** Paths a test covers would be probed
  once, not twice. But trouble in the matrix could then touch a test.
- **PASS and FAIL for cells.** Nobody said what a cell should do.
- **UNKNOWN when the filter admits a device and none got through.**
  Stricter, but the same path would then be a PASS as a deny test (0001,
  0026) and UNKNOWN as a cell. The filter was read in this run, and it
  doesn't admit the source.
- **A flag to turn the matrix on or off.** Asking for some tests already
  says it: whoever wants one test shouldn't wait for every pair.
- **A sample when there are too many cells.** It would hide paths. A time
  limit that gives UNKNOWN hides none.

## Given up

- **Two of `startup`'s nine cells stay REFUSED** until #144:
  `bobs-laptop` to `db:5432` and to `server:9000`.
- **A closed cell whose control is the destination itself** shows that the
  service is up. It doesn't say which of the two cases it was: the other
  cells to that port do.
- **A test and a cell can say different things about one path.** On
  `startup`, `bobs-laptop` to `server:80` is an open cell, while the test
  that names it stays REFUSED. Both are true. Reading a test's traffic the
  same way would change users' results and exit codes, so it isn't done
  here.
- **A left-out SSH rule makes blocked TCP cells between its devices
  REFUSED**, though it could never allow TCP on that port. Tests have the
  same over-approximation (0026). **Amended by [0065](0065-ssh-rules-change-only-logins.md):**
  neither does. A left-out `ssh` rule refuses only logins.
- **Runs take longer**: three seconds for each round of 64 dropped probes.
- **A page run whose tests end after 8½ minutes gets a shorter matrix.**
  After 13½ minutes it gets none: no cell is proven.
- **Undeclared ports and ICMP have no cell**, and nor does UDP until #56
  adds listeners and probes for it. **It does since 0049.**
- **Every pair is probed.** Grouping like devices is #22.
- **A narrowed run has no matrix.** `tailsuite diff` has no flag that narrows
  it, and a missing matrix is an error there, never an empty diff (0051).
