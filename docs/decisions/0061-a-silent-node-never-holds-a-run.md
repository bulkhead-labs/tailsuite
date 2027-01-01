# 0061: A node that stops answering never holds a run

Status: **accepted** (2026-12-29). Settles #152. Amends
[0020](0020-node-agent.md): what makes a node's listeners unproven, and how a
session ends; [0026](0026-test-runner.md): the runner's questions have limits;
and [0048](0048-matrix-run.md): a silent node takes back its own cells only, a
control's source isn't checked at the end, and a filter that failed twice isn't
read again.

## Context

- **In a terminal, a run has no time limit of its own.** Only a page run does,
  15 minutes ([0038](0038-page-runs.md)). So whatever waits on a node with no
  limit waits until Ctrl-C, and an interrupted run drops its results.
- **Nearly everything waited on a node's agent like that:** opening its session,
  declaring its listeners, a probe, a control, asking whether an address is its
  own, asking for its listeners after the tests, and ending the session. A
  probe's own 3 seconds are counted inside the agent, so an agent that hangs
  never applies them.
- **Sending could hang too.** A request was written while holding the client's
  lock. With an agent that no longer reads, every other call on that session was
  stuck behind it, past its own context.
- **The matrix and the baseline checks had limits, but one silent node spent
  them for everybody.** Its probes held the first wave of cells for the whole
  five minutes, then the checks for their minute, and then every cell was taken
  back. On `startup`, with `db` silent after the tests, that took six minutes and
  left no cell open or closed.

## Decision

### Limits

| Limit | Value | Why this value |
|---|---|---|
| One answer from an agent | 10 s, and 13 s for a probe: its own 3 s first | A healthy agent takes milliseconds. This leaves room for an overloaded machine |
| A session's first answer, in a run | 20 s | In the node, `connect` may already wait 10 s for the agent to start (0020) |
| One read of a node's filter | 10 s | When its `tailscaled` is stuck, the node's own command gives up after 5 s |
| One read of what a node's client says of its SSH server (**added by 0067**) | 10 s | It's such a read and one more, in one go |
| Making a server's accounts, before the first login (**added by 0067**), and before the table of logins those that only it needs (**amended by 0074**) | 10 s, of which the agent uses 8 | Each takes milliseconds. The agent then still says which ones it couldn't make |
| The check of the policy after the tests, on `up`'s lab | 1 minute | What it has after the matrix (0048) |
| Closing the baseline checks' own listeners | 10 s, of which the first try has 5 | It takes milliseconds. The second try, on a new session, always has at least 5 s |
| Ending a session | 5 s | It takes milliseconds. A page run keeps 30 s to finish and save, and closing those listeners can take 10 of them |

**They don't add up**, however many devices and paths there are:

- **A node that missed a limit isn't asked again in that run.** Every later
  question to it fails at once, with the same reason:
  `db's agent stopped answering (nothing came back within 13s)`. There's one
  exception: the baseline checks' own listeners are closed on a new session,
  tried once, because on `up`'s lab they'd outlive the run. That's so even when
  it's the closing itself that gets no answer.
- **Only the node's own limit counts against it.** When the matrix's time or the
  whole run ends first, nobody is blamed, and the next phase asks again.
- **All nodes are asked for their listeners at the same time**, and all sessions
  are ended at the same time.
- **A filter whose read failed twice isn't read again.** The second try is for a
  fault that passes. One that never came back isn't tried twice.

### What a silent node costs

- **Everything to it is UNKNOWN**, with the cause `moved`, whatever its paths had
  shown: nobody can say that its listeners stayed as they were. That takes back a
  FAIL too, as a lost session always has. `moved` now means that the listeners
  changed, **or that nobody could say whether they did**.
- **What it was still to probe is UNKNOWN** (`probe-error`). What it had answered
  stands: that answer was complete, and what it proves depends on the target,
  which is asked again at the end.
- **Nobody else's results change**, in the tests, the matrix or the baseline
  checks. Only when the check of the policy is what runs out is everything taken
  back, because then nobody can vouch for any of it. The reason says that the
  check didn't finish, never that somebody replaced the policy.
- **A node that's silent before anything is probed ends the run with exit 3**, as
  0026 says of a lab that can't be driven, naming the node, within 25 seconds.
  There's nothing to report, and the last saved results stay.

### A positive control's source isn't checked at the end

**A result stands even if the device its positive control came from went silent,
lost its session or had its listeners changed afterwards.** Before, the runner
took such a result back.

- **What a control proves is the target's own answer.** It says that the target
  was up on that port and named itself (0001). That answer had already arrived.
- **The source's listeners played no part in it.** They're what *it* serves, and
  the generation says nothing else.
- **The target is still checked at the end**, by the same rule as every result to
  it. A device that was its own control is the target, so it's still checked.
- **Checking the source cost healthy results.** One control stands behind every
  blocked path to a port, and one device is often the control for many ports. In a
  scripted lab of 20 devices where the silent one was every port's control, all
  324 closed cells between the 19 healthy ones were taken back. Without the check,
  none was.

0026 never asked for this check. It was in the code, and in one expectation of
`TestMatrixRunOrder`.

### Ending a session

- **`Close` waits up to 5 s for the session to end by itself.** Then it cancels
  the session's `Exec` **and still waits for it to return**, so nothing is left
  using a sandbox that's about to be torn down. `Sandbox.Exec` has to return as
  soon as its context ends; Docker's does.
- **It says that it cut the session off.** An error the `Exec` ended with by
  itself is returned as before, also when the cut is what brought it out.

### Starting a lab

**Neither limit on a session can fail a lab's start.** Each engine's `join` opens
a session to check a node's agent, through one function, `control.Check`:

- **A session that was only cut off is no error there.** The node had answered,
  which is all `join` asks. Any other error from ending the session still fails
  the start.
- **The first answer has what's left of `join`'s own time**, 60 s on headscale and
  90 s on Tailscale, as before. The 20 s would fail a slow machine's lab that used
  to start, and `join` never waited for good.

### Sending a request

The client's lock covers only the list of requests waiting for an answer. One
request is written at a time, in a goroutine that ends when its line is written or
the session closes. A caller waits for its turn, the write and the answer, and
gives up on any of them when its context ends. A line whose caller gave up is
still written whole, so the next one never lands in the middle of it.

## Evidence

Checked on 2026-12-29.

- **On a real headscale lab** (four devices, `startup`, tests and matrix),
  `TestAStoppedAgentIsUnknown` stops `db`'s agent with `SIGSTOP` once the
  listeners are declared. The run ended by itself in 22 s. Every result to `db`
  was UNKNOWN (`moved`), but for the cell from `bobs-laptop`, which headscale's
  copy of the policy makes REFUSED anyway. Every cell from `db` was UNKNOWN
  (`probe-error`). `laptop` to `server:80` passed and was `open`, and its blocked
  path to `server:9000` was still `closed`.
- **Everything else runs on a scripted lab in fake time** (`testing/synctest`),
  with the real limits. A wait with no end fails such a test at once, and so does
  a goroutine left behind.

  | One silent node | Extra time |
  |---|---|
  | The source or the target of a test (`TestSilentMidway`) | 15 to 18 s |
  | Among 20 devices and 380 cells (`TestASilentNodeInTheMatrix`) | 31 s at most |
  | Three of 20, silent when asked for their listeners (`TestSeveralSilentNodes`) | 15 s |
  | In the baseline checks (`TestASilentNodeInTheBaselineChecks`) | 25 to 28 s |
  | Only at the end, without the baseline checks (`TestSilentOnlyAtTheEnd`) | 5 s |
  | Only at the end, with them: when their listeners are to be closed (`TestSilentWhenItsStandInsAreClosed`) | 15 s, or 10 s when only its session went silent, and the new one closes them |
  | From the start (`TestSilentFromTheStart`) | exit 3 after 15 to 25 s |

- **Faults planted**, one at a time in a copy of the code, were each caught:

  | Fault | Caught by |
  |---|---|
  | No limit on a probe | `TestSilentMidway` |
  | No limit on asking for the listeners | `TestSilentMidway`, `TestMatrixChecksThatNeverFinish` |
  | No limit on `Close` | `TestCloseNeverWaitsForGood`, `TestSilentOnlyAtTheEnd` |
  | No limit on a session's first answer | `TestStartWithAnAgentThatNeverAnswers`, `TestSilentFromTheStart` |
  | No limit on the check of the policy | `TestThePolicyCheckAfterTheTestsNeverEnds` |
  | A silent node asked again | `TestASilentNodeIsAskedOnce`, `TestASilentNodeInTheMatrix` |
  | A phase's end counted against a node | `TestNobodyIsBlamedForAPhasesEnd` |
  | A filter read again after every failure | `TestAFilterNobodyCanRead` |
  | Silence read as "the listeners didn't change" | `TestSilentMidway`, `TestASilentNodeInTheMatrix` |
  | One silent node takes back every cell | `TestASilentNodeInTheMatrix`, `TestMatrixRunOrder` |
  | A control's source checked at the end again | `TestASilentControlSource` |
  | Nodes asked, or sessions ended, one after the other | `TestSeveralSilentNodes` |
  | `Close` returns while the exec it cut still runs | `TestCloseNeverWaitsForGood` |
  | A cut hides the exec's own error | `TestCloseNeverWaitsForGood` |
  | A request written under the client's lock | `TestNobodyReadsTheRequests` |
  | A session that was cut off fails a lab's start, on either engine | `TestJoinWithASlowSession` |
  | The 20 s apply to a lab's start | `TestJoinWithASlowSession`, `TestCheckWaitsAsLongAsItsCaller` |
  | A real error from ending a session doesn't fail a lab's start | `TestJoinWithASlowSession` |
  | The first try at closing the listeners takes all the time | `TestSilentWhenItsStandInsAreClosed` |

- **Not run: the Tailscale engine.** The sessions and the runner are the same on
  both.

## Alternatives

- **Limits only on the two waits the issue named**, the listeners after the tests
  and the end of the session. With a node silent any earlier, the run never got
  that far.
- **One limit for a whole terminal run.** It would drop a large lab's good
  results, and with these limits it isn't needed.
- **A new cause beside `moved`.** What a reader does about it is the same, and
  `moved` already covered a lost session. The reason tells them apart, and the
  page now shows it.
- **Asking a silent node again later.** One stuck question per path is what made
  the matrix take six minutes.
- **Reporting a node that's silent from the start as UNKNOWN tests** (exit 2)
  instead of exit 3. No probe was sent, so there'd be no evidence of anything in
  the report.

## Given up

- **A node that recovers after a missed limit stays UNKNOWN** for that run.
- **An agent slower than its limit reads as silent.** On a machine that
  overloaded, what needed it is UNKNOWN, never wrong. Before anything is probed,
  the run ends with exit 3, though the lab had started: the run used to wait, and
  can't tell that node from a silent one.
- **A question asked just before the first one runs out has its own limit.** So
  one silent node can cost up to 41 s: twice 13 s, 10 s for closing the baseline
  checks' listeners, and 5 s for the session.
- **Docker itself not answering** has no limit here. That isn't a node, and it
  would hold every command.
- **On `up`'s lab, one device whose filter can't be read still takes back every
  result**: the check of the policy fails on it, and doesn't say for which device.
  It ends in seconds and is never falsely green.
