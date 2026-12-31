# 0053: The baseline pack: admin ports, wildcard sources and Funnel

Status: **accepted** (2026-12-27). Built in #32. Settles what
[0015](0015-test-file-labels-profiles.md) left to it: what the test format
needed for the pack. Amends:

- [0015](0015-test-file-labels-profiles.md) and
  [0026](0026-test-runner.md): profiles have `findings:`, and the pack can
  change the exit code under `findings: fail`, or, between 0 and 2, in a run
  narrowed to it alone;
- [0016](0016-engine-interface-capabilities.md): what the policy file says of
  Funnel is checked the same way on both engines;
- [0048](0048-matrix-run.md) and [0050](0050-the-headline.md): paths to ports
  nobody declared are probed too, after the matrix, and stay out of it and out
  of the headline;
- [0051](0051-the-diff.md): a failed test is no longer all that fails a pull
  request;
- [0052](0052-the-github-action.md): the Action's page counts the checks, and
  its title says when findings failed the job.

Amended by [0056](0056-names-in-rules.md): a `*` rule to an address range is
tried on every device the range holds, and one it only may hold keeps the rule
from being clean.

## Context

- **A user's tests check what they thought of.** Nobody writes a test for the
  SSH port they forgot. The matrix checks more, but only the ports `lab.yaml`
  declares.
- **A check nobody asked for must not break anyone's CI.** It also has to be
  worth reading, so it can't call a path the user wants open a mistake.
- **"Clean" is the dangerous word here.** A dead listener, a rule the engine
  left out or a file that didn't parse would each look like a clean policy.
  [0001](0001-truth-over-mocks.md) allows no result the lab didn't prove.
- **Whether Funnel is on isn't in the project's files.** The policy says who
  may turn it on. Turning it on happens on the device ([1]).

## Decision

After the matrix's closing checks, `tailsuite test` runs three checks of its
own. They're written in `internal/suite/baseline.yaml`, embedded in the
binary, and read by the parser that reads `tests/*.yaml`.

| Check | Asks | Proof |
|---|---|---|
| `baseline: admin ports` | Which device reaches which, on TCP 22, 2375, 3389, 5432, 6379, 9200 and 10250 | Traffic, on every ordered pair of devices |
| `baseline: wildcard sources` | Does a rule whose source is `*` or `autogroup:danger-all` really let every device in? | The file names the rules, and traffic proves them |
| `baseline: Funnel` | Does a `nodeAttrs` entry allow Funnel? | The policy file alone |

### What a check says

| Result | Means |
|---|---|
| `finding` | Traffic got through where the check says it shouldn't. For Funnel, the file says so |
| `REFUSED` | No finding, and at least one path or rule that can't be judged, for the engine's sake or, since 0056, an unclear name's |
| `UNKNOWN` | No finding, nothing refused, and something not proven. Also a lab with no path to check |
| `clean` | Admin ports: every path is proven closed, or is open and expected. The other two: the file has no such entry, which says nothing about traffic. **amended by 0063**: and nothing in it that could be one but for a part that's missing, or in no form Tailscale's docs give |

- **They win in that order**, and a finding also counts the paths that weren't
  proven. It's `clean`, not PASS, so nobody counts it as a test.
- **The matrix's judge judges these paths too.** `closed` asks for all it asks
  for in 0048: a block, the target's filter read, a positive control alive in
  this run, and an exact copy of the policy. There's no second judge.
- **`proof` is `traffic` or `config`.** Whatever rests on the file alone says
  so, in the JSON, the text and the page. That includes a wildcard rule with no
  path worth a probe.
- **A policy file with an unknown key, a key written twice or a `null`
  section** makes the two checks of the file UNKNOWN, never clean.
- **A `tofu/` that isn't tailsuite's module alone** makes all three REFUSED,
  because the file may not be what gets applied.

### Admin ports

**These are TCP ports.** A UDP listener on the same number is another service
([0049](0049-udp-and-icmp-probes.md)). It never answers for the TCP port, which
gets a stand-in beside it, and a test over UDP, or of a ping, never makes the
TCP path an expected one.

**A path one of the project's tests expects isn't a finding.** If a test in
`tests/`, or the policy's own `accept`, says a source gets through to a
destination on that TCP port, the path is listed as expected by that test. It
still has to show open. A test the profile skips counts, because it still says
what's intended. One with a `when:` doesn't, because it speaks for some of the
devices only. Without this, a team whose web tier uses Postgres could never
turn `findings: fail` on.

**Amended by [0063](0063-unreadable-is-never-nobody.md):** nor does a policy test
with a field in both its spellings, for what that field is about, since nobody
can say what it expects.

### Wildcard sources

- **The rules** are those in `grants` or `acls` that accept, with `*` or
  `autogroup:danger-all` among their sources, the older `users` and `ports`
  included. Their protocols and ports are read by the one reader the headline
  and the page use ([0054](0054-the-matrix-on-the-page.md)).
- **The paths**: for each lab device the rule certainly leads to, one port it
  opens, probed from every other device. It's the first of these there is:
  1. the lowest TCP port `lab.yaml` declares;
  2. the lowest admin port, on a stand-in;
  3. the lowest UDP port `lab.yaml` declares.

  **Amended by [0067](0067-ssh-logins.md):** `ssh: true` declares TCP 22, so
  that device needs no stand-in there, and its own SSH server answers the probe.
  On an engine that refuses SSH, a path to it is REFUSED.
- **A rule that opens only UDP is judged on UDP traffic**, as 0049 reads it:
  through only when the device answers by name, closed only with a control that
  answered over UDP. There's no UDP stand-in, so with no declared UDP listener
  on its ports the rule is UNKNOWN (`no-listener`), and the reason gives the
  `listen:` entry to add.
- **A rule that opens only ICMP is UNKNOWN** (`no-probe`), and gets no probe.
  Tailscale lets a ping through when any rule opens anything between two
  devices, so an answer would show nothing about this one.
- **A finding** needs every other device through to at least one of them. It
  names the rule by its number.
- **A rule the engine left out of its copy is REFUSED**, for example one that
  names an IP set. The lab never held it, so whatever got through, another rule
  let in. It's never probed or named in a finding. Its cause is `engine`, or
  `unclear-name` for a role nobody can tell the holders of (0056).
- **Allow-all is the widest case, not a fourth check.** When 0050's reading of
  the file says `found` for that rule, and the run proved no path closed, the
  finding says "This policy is allow-all".
- **Not proven**: a destination that can't be resolved or told (0056), a posture, a rule that
  opens no port the lab can listen on. The reason says which.
- **A rule with a `null` in it** is UNKNOWN whatever its source is, and the
  sentence says only that. Tailscale doesn't document what a `null` means there.

**Amended by [0063](0063-unreadable-is-never-nobody.md):** so is a rule that could have `*`
or `autogroup:danger-all` as a source but for a part that's missing, or in no
form Tailscale's docs give (cause `form`).

**Amended by [0066](0066-tofus-list-says-which-routes-are-on.md):** and so is one that
leads only to machines behind subnet routers, since these checks try devices alone
(cause `no-device`).

**Amended by [0071](0071-exit-nodes-and-a-stand-in-internet.md):** or to the internet, in a
project with an exit node.

- **The sentences claim no more than was read.** A rule "has `*` or
  `autogroup:danger-all` as a source"; none is said to be open to every device
  on the file's word, because a posture can narrow it. A clean result adds that
  a rule can still cover every device another way.

### Funnel

The finding says what the file allows, and what nobody has shown:

> The policy file allows Funnel, which lets a device publish a service to the
> internet (nodeAttrs entry 1). Read from the policy file: no traffic was sent,
> and tailsuite can't tell whether any device has it on.

**Amended by [0063](0063-unreadable-is-never-nobody.md):** an attribute that isn't
`funnel` and could be read as it, such as `Funnel`, makes this check UNKNOWN
(cause `form`), not clean. So does `funnel` for a target that's missing or in no
form Tailscale's docs give, which was a finding.

Both engines still leave that entry out of the copy they apply (0016), so
every path from or to a device it targets is REFUSED in the other two checks.

### Stand-ins

Where `lab.yaml` declares no listener on a port, tailsuite listens there
itself. 0050 set three rules, and they're kept:

1. **Never in the loaded `lab.yaml`.** A stand-in exists only in the pack's own
   paths.
2. **Its own JSON key, `baseline`.** Nothing of the pack enters `tests`,
   `summary`, `matrix` or `headline`, and `tailsuite diff` never runs it.
3. **Opened only after the matrix's closing checks.**

And:

- **Each listens on its own node's tailnet IPv4 only.** No Docker port is
  published, and nothing leaves the lab.
- **They close when the phase ends**, even if the run is stopped. If tailsuite
  is killed, they stay until the next run declares its listeners, or `down`.
- **One that won't open makes its paths UNKNOWN** (`no-stand-in`), for example
  because something on the device already answers on the port.
- **No sentence says the service runs there.** 6379 is "Redis" because that's
  its usual service, and the text says so, and that tailsuite listened itself.

### What it does to a run

- **Findings don't fail a run** unless the profile says so, in one new key:

  ```yaml
  profiles:
    pr: { engine: headscale, findings: fail }   # report is the default
  ```

  | | `findings: report` | `findings: fail` |
  |---|---|---|
  | A finding | no change | exit 1 |
  | REFUSED or UNKNOWN, under strict | no change | an exit 0 becomes 2 |
  | REFUSED or UNKNOWN otherwise | no change | no change |

- **The pack never counts as a proven test** (0015). A project with no tests
  still exits 2, or 1 when `findings: fail` meets a finding. The one exception
  is a run that `--run` or `--only` (or a profile's `only:`) narrowed to checks
  of the pack and none of the project's tests. It starts from 0 when at least
  one ended `finding` or `clean`, else from 2, and the table above applies to
  that. So with `findings: report`, findings alone exit 0 there too. Leaving
  every test out with `--skip` isn't this case, and exits as if no test was
  proven.
- **It's chosen by label, with no new flag.** Each check has `source:baseline`
  and a label of its own: `baseline-admin-ports`, `baseline-wildcard-sources`,
  `baseline-funnel`. `--skip source:baseline` turns the pack off,
  `--skip baseline-funnel` turns off one check, and `--only source:baseline`
  runs the pack alone. A profile's `skip:` and `only:` do the same.
- **A run narrowed to other tests leaves it out**, and says so, as it does the
  matrix.
- **It stops at five minutes**, or at the run's own deadline. What's left is
  UNKNOWN (`out-of-time`).
- **JUnit has a second suite, `tailsuite baseline`.** A finding is a
  `<failure>` only under `findings: fail`, else `<skipped>` with its sentence.
- **The Action's page has a line of counts, and the title says what made the
  exit code** (0052). Failed tests and checks with findings are never added up:
  "2 tests failed, and 1 baseline check has findings". When findings alone
  fail the run, it's "1 baseline check has findings, which this profile fails
  on". A run of the pack alone never says that tests passed. The sentences are
  in the page's `<pre>`, each value from the project on one printable line.

### What the test format gained

| 0015 expected | Settled as |
|---|---|
| Port lists | `port:` takes a number or a list. Every pair on every port is a path |
| `*` as a destination | Every device, as `from: "*"` already is. A device is never paired with itself |
| A check with no traffic | `policy: no-wildcard-source` or `policy: no-funnel`, with no `from`, `to`, `port` or `expect` |
| Findings that don't fail | `findings: report \| fail`, on the profile. A test has no severity |

**Port lists and `policy:` are for the pack only, for now.** In `tests/*.yaml`
they're a load error that says so: a user's test has one port in the JSON and
on the page. A user's test can't take the name of a check either.

## Evidence

Everything ran on 2026-12-27, or on 2026-12-28 for what is about UDP, on
headscale 0.29.6. **None of it has run on real Tailscale.** The code is the
same on both engines, unit tests plan both templates with both engines' copies
of the policy, and the nightly journey checks both templates there from the
first night after the merge.

**Run on real Tailscale (2026-12-29):** both templates gave the results in the
first two rows below, in the
[nightly](https://github.com/bulkhead-labs/tailsuite/actions/runs/52526699626)
on `34e42da`. The rest of this section has still only run on headscale.

| Policy | Admin ports | Wildcard sources | Funnel |
|---|---|---|---|
| `wide-open` | finding: 84 of 84 open, 1 expected | finding, allow-all | clean |
| `startup` | REFUSED: 1 open and expected, 62 closed, 21 REFUSED, all from `bobs-laptop`, whose rule names an IP set | clean | clean |
| `startup` without that rule | clean: 1 open and expected, 83 closed, each with a live control | clean | clean |
| `*` to `tag:db` on 5432, on `wide-open`'s devices | finding | finding, not allow-all | clean |
| That with Funnel allowed for the web tier | finding, with the web tier's 42 paths REFUSED | REFUSED | finding |
| `100.64.0.0/10` to `*` on every port, on `wide-open`'s devices | finding | clean, and says a rule can still cover every device | clean |
| That beside a `*` rule that names an IP set, to `tag:db` on 5432 | finding | REFUSED: the lab never held the `*` rule | clean |

- **`TestBaselineAloneProvesEveryPath`** runs the pack alone on a fresh lab:
  84 of 84 paths proven, so the first contacts that #155 is about didn't cost it any.
- **`TestBaselineClean`** then changes one node's listeners under the run, and
  resets a stand-in's port on another. Their paths are UNKNOWN, never closed.
- **`TestBaselineOverUDP`** (2026-12-28) has a `*` rule to `tag:db` on
  `udp:6379` alone. The rule is a finding, "db on UDP 6379", while TCP 6379
  there is closed, on a stand-in with a live control. All 42 paths to an admin
  port are closed. With db's UDP service cut off, the rule is UNKNOWN and those
  42 stay closed. db's UDP listeners are back after each run.
- **After a run, `up`'s nodes have exactly the declared listeners**
  (`TestInitUpTestDown`).
- **Whole runs, lab start and teardown included**: about 7 s for `wide-open`
  and 20 s for `startup`, on a lab of their own.
- **Tailscale's docs** say that Funnel needs "a funnel node attribute in your
  tailnet policy file", and to "use the tailscale funnel command to enable
  Funnel" ([1], last validated 2026-01-20, read 2026-12-27).
- **Ten faults planted**, one at a time in a copy of the code, were each caught
  by the unit tests:

  | Fault | Caught by |
  |---|---|
  | Closed without a live control | `TestCellState` |
  | A block past a left-out rule read as closed | `TestBaselineOnTheTemplates`, `TestClosedNeedsAllFour`, `TestCellState` and five more |
  | UNKNOWN counted as clean | `TestBaselineDeadStandInIsUnknown`, `TestBaselineNeverGuesses`, `TestBaselineResultOrder`, `TestBaselineTakenBack` |
  | Stand-ins opened before the matrix's closing checks | `TestBaselineRunOrder`, `TestBaselineNeverGuesses` |
  | A stand-in added to `lab.yaml`, and so to the matrix | `TestBaselineAdminPortPaths`, `TestBaselineRunOrder` and seven more |
  | A finding changes the exit code under `report` | `TestBaselineExit`, `TestBaselineChangesNothingElse`, `TestBaselineRunOrder` |
  | One source getting through called every device | `TestBaselineWildcard` |
  | Funnel's clean result without `config` | `TestBaselineFunnel`, `TestBaselineJSON`, `TestBaselineOnTheTemplates`, `TestWriteTextBaseline` |
  | An expected path dropped from the JSON | `TestBaselineOnTheTemplates`, `TestWriteTextBaseline` |
  | An expected path dropped from the text | `TestWriteTextBaseline` |

- **Five more, once there were UDP probes** (2026-12-28), were caught the same
  way:

  | Fault | Caught by |
  |---|---|
  | A UDP listener taken for the TCP one on its port | `TestBaselineAdminPortBesideUDP`, `TestBaselineAdminPortPaths` and two more |
  | A test over UDP expects the TCP path | `TestBaselineExpectedByProtocol`, `TestBaselineExpectedPaths` |
  | A rule for UDP tried over TCP | `TestBaselineWildcardOverUDP`, `TestBaselineWildcardPaths`, `TestBaselineExpectedByProtocol` |
  | A rule for pings tried over TCP | `TestBaselineWildcardOverUDP`, `TestBaselineWildcardPaths` |
  | Declared UDP listeners not put back after the stand-ins | `TestBaselineAdminPortBesideUDP` |

## Alternatives

- **Judge the rules on paper.** It needs no lab, and it's what 0001 rules out.
- **Declared ports only.** Then the port nobody thought of is never checked,
  which is the point of the pack.
- **An extra device that belongs to nobody**, to prove a clean wildcard result
  with traffic. It would add a node to every lab, and still prove nothing of
  a rule for another tag.
- **A severity on each test.** The user's tests are assertions. One that may
  fail without failing isn't one.
- **Count findings as FAIL.** Every new user's first run would fail on a policy
  Tailscale gave them.
- **List every open path as a finding, expected or not.** The user would have
  to choose between their own test and `findings: fail`.

## Given up

- **A clean wildcard result speaks of the file only.** Several rules can add up
  to every device. So can one rule, by an address range that holds them all, a
  `hosts` name for one, or `autogroup:member` and `autogroup:tagged` together.
  None of these is a candidate, and the result says a rule can still do it. The
  admin ports check and the matrix show what's open.
- **Whether Funnel is on isn't visible.**
- **A rule that opens only UDP needs a UDP listener in `lab.yaml`**, or it's
  UNKNOWN. One that opens only ICMP always is.
- **An admin port over UDP isn't checked.** RDP can use UDP 3389 too. The
  matrix has that path when `lab.yaml` declares it.
- **Every full run is some seconds longer.** Twenty devices make 2,660 paths.
- **Two runs at once on `up`'s lab can turn each other's results UNKNOWN**,
  because opening a stand-in changes a node's listeners under the other run.
  Never false.
- **The page doesn't list the paths.** The JSON does.

[1]: https://tailscale.com/docs/features/tailscale-funnel
