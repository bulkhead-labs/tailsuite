# 0038: The page can run the tests on the lab that's up

Status: **accepted** (2026-12-21). Settles #90. Amends
[0017](0017-local-ui.md): the page is no longer read-only in M1; it may
start and stop runs of the project's own suite on the lab `up` holds.
Amends [0030](0030-the-cli.md): `up` can also run the suite, in its own
process. Amends [0031](0031-the-local-ui-built.md): the session trade is
no longer the only POST, the stream carries a `run` event, and the view
can be re-sent. Amends
[0036](0036-intents-first-verdict-and-map.md): the view isn't built only
once, and the page gains a Run bar and a per-test button. Amended by
[0039](0039-view-refresh-on-results.md): a new results file from a
terminal run also rebuilds the view before its results are sent.
Amended by [0043](0043-tailscale-engine-and-cleanup.md): a page run uses
the held lab's engine (as `--engine` does on the CLI), so profiles are
runnable on an overridden engine even when their declared engine
differs, and when no profile names the lab's engine they are all offered
on that engine.

## Context

- **The friction:** someone who ran `tailsuite up` had to run
  `tailsuite test` in a second terminal. They'd rather press a button on
  the page.
- **Read-only by default** ([0007](0007-read-only-by-default.md)): the
  lab is a stand-in for production, and `up` holds it. A page run must
  never start or stop a lab, edit a project file, deploy, or reach a
  real tailnet.
- **One lab, one run at a time:** two `test` runs on one lab at once
  spoil each other, and a result read under another run's policy is
  never trusted ([0001](0001-truth-over-mocks.md),
  [0030](0030-the-cli.md)).
- **Truth over mocks:** the runner can withdraw results at the end
  (`moved`, and `StillHolds` when another process applied a policy). A
  row that went green and then back to UNKNOWN is what 0001 exists to
  prevent.
- **The maintainer's answers** on #90 (2026-12-21):
  1. no per-row fill during a run: a count ("Probing 3 of 7"), no
     verdicts;
  2. after "Run this test", the page shows that run only, and Run all is
     one click away;
  3. no label picker yet; profiles cover it.

## Decision

### What the page may do (amends 0017)

- **Start and stop runs of the project's own suite on the lab `up`
  holds.** It still can't edit a project file, start or stop a lab,
  deploy, or reach a real tailnet.
- **The run happens inside the `up` process**, through the same
  functions `tailsuite test` uses. It starts no child process and never
  starts a lab.
- **One run at a time**, enforced by the server.
- **What it can run:** the suite, a profile, or one test by exact name.
  There is no label picker; a set of labels worth re-running is a profile
  in `lab.yaml`, and `--only` and `--skip` stay in the terminal.

### The request (amends 0031)

`POST /api/run`, body at most 4 KiB, `Content-Type: application/json`:

```json
{"after": 4, "profile": "pr", "test": "laptops can't reach the database"}
```

- `after` is required: the ID of the last run this page has seen (0 for
  none).
- `profile` omitted means the default, as in the CLI. `test` omitted
  means the whole profile.
- Nothing else is accepted: no regex, engine, path, flag or timeout.
  Unknown fields are a 400.
- A profile or test that doesn't exist isn't checked here. The run
  reloads the files, so it fails as a run, with the CLI's own message.

`DELETE /api/run`, body `{"id": 5}`, stops that run. An ID that isn't
the current run is a 409, so a late Stop can't hit another tab's run.

| Status | When |
|---|---|
| 202 | Started, or stopping. The body is the run state |
| 400 / 405 / 415 | Bad body or unknown field / wrong method / not JSON |
| 401 / 403 | No live session / wrong Origin. Checked before the body is read |
| 409 | A run is on, or `after` is out of date. The body carries the current state |
| 503 | The UI is closing, so no new run is accepted |

- **CSRF:** the session secret is a custom header no other site has, a
  cross-origin page would need a preflight the server never grants, and
  `authorized()` checks Origin as well. No cookie, no change to the CSP.
  Host, Origin and session checks are the same as every other API
  request.
- **Loops:**
  - the server runs one at a time;
  - `after` is a compare-and-set, so one request starts at most one run:
    a double click, a retry or a second tab can't queue another;
  - the page posts only from a click handler, never on load, reconnect
    or an event, and a smoke check covers that;
  - what's left is our own page deliberately looping. It would hold the
    session anyway, and could only re-run the project's own suite on its
    own lab, so there is no rate limit.

### How it runs (amends 0030)

- **One path for both callers.** `cmd/tailsuite` splits `runSuite` and
  `saveResults` out of `cmdTest`: load → lower → plan → tofu check → lab.
  Any error is exit 3. `cmdTest` passes `runOnLab`, unchanged: up's lab,
  or one of its own. The page passes `runOnHeld(runID)`: read the state,
  require that it names **this `up`'s run** and that the run is alive,
  then call the existing `onUpsLab`. It never reaches `onOwnLab`, never
  starts a lab and never removes the state.
- **`onUpsLab`** already refuses another folder, engine, device plan or
  build, applies the current policy, probes, and checks `StillHolds`. No
  new lab code.
- **One test by exact name.** `suite.Options.Test` has no CLI flag. It
  selects by name alone, so a profile's `skip: [slow]` can't turn "Run
  this test" into a run of nothing; the profile still sets the
  strictness. The others get `SkippedBy{Flag: "test"}`. An unknown name
  is a `LoadError`. This avoids building an escaped regex and showing it
  to the user.
- **Progress without results.** `runner.Config.Progress(done, total)` is
  called once the listeners are declared and after each pair, never with
  a result. Results still arrive a whole run at a time (0031 stands).
- **Bounds.** The run's context comes from the server's, so closing the
  UI cancels the run. One run has a 15-minute limit; probes (3 s) and
  readiness (30 s) keep theirs. `Server.Close` waits up to 10 s for the
  run to end, so `up` never tears a lab down under its own run. `up`
  closes the UI before tearing the lab down on every exit path,
  including the state-write failure path. A detached `up` logs the page
  run's start and end lines, with names `%q`-quoted.
- **`ui.Options.Run`** is the hook; nil hides the Run button. It saves
  the results before returning, and a returned view replaces the page's.
  The view is rebuilt from the project the run loaded, so a page run on
  an edited policy explains new results with the new rules. A run that
  fails to load leaves the view alone.
- **Results that can't be saved fail the run:** nobody saw them.
- **Stop and the time limit drop the results, and the outcome agrees
  with `results.json`:** a cancellation that lands before the save
  leaves the previous results alone and records the run `stopped` (or
  `failed` for the time limit). A run that returns without error has
  already saved its results and is recorded `done`, even if Stop arrived
  as it returned, so a run recorded stopped never leaves its results
  behind.

### The stream (amends 0031)

- `/api/events` gains a `run` event, and may send `view` again.
- **On connect:** `view`, `run`, then `results` if there are any. A
  reload or a second tab during a run sees it as busy.
- **State changes wake the stream** through a channel; the 500 ms poll
  of `results.json` stays, for terminal runs. Each pass copies the state
  first, then reads the file, rebuilds the view for new results (0039),
  and sends `view`, `results`, `run`, so `done` never arrives before its
  results.
- **Page runs reach the page through `results.json`**, exactly as
  terminal runs do.

### What the page shows (amends 0036)

- **The Run bar sits in `.A-top`**, under the headline and tally.
  #93's verdict-first layout, piles, map and colors don't change.
- **States:**

| State | Page |
|---|---|
| Nothing run | "Nothing has run yet. Press Run, or use `tailsuite test` in this folder." |
| Ready | **Run the tests**; the profile picker only if there is more than one |
| Running | Run and every "Run this test" disabled; **Stop**; "Getting the lab ready", then "Probing 3 of 7", then "Checking the results still hold" |
| Running, with older results | They stay, under "From the run before this one" |
| Exit 0, 1 or 2 | Results replace the page. Exit 2 under strict says "Unproven results fail this profile". The run's warnings are listed |
| Exit 3 | An alert with the CLI's message; older results stay, labelled as above |
| Stopped | "Stopped. A stopped run proves nothing, so its results were dropped" |
| `up` gone | Today's "tailsuite up has stopped"; buttons disabled |

- **Profiles:** the view gains `profiles`. One whose engine isn't the
  lab's is listed but disabled ("nightly: needs the tailscale engine"),
  unless the lab runs an engine no profile names (`up --engine`), when
  the profiles run on the lab's engine (0043). The default is preselected
  if this lab can run it.
- **"Run this test"** goes in the opened row, so every row becomes
  expandable. It runs the whole test, which can be several rows, and
  says so.
- **Accessibility:** native `<button>` and `<select>`; status in a
  `role="status"` region that announces phase changes, not every count;
  focus stays put when Run becomes Stop; one column at 390px.
- **`words.mjs`:** "Run tailsuite test again" becomes "Run the tests
  again" throughout, plus a sentence for the `test` skip flag.
- **One-test runs replace the page's results.** The others say "Left out
  of this run", with Run all one click away.

## Why

- **Inside `up`, through the CLI's own path**, means the page and the
  terminal can't disagree: same load, lowering, planning, tofu check,
  `onUpsLab`, probes and `StillHolds`.
- **One run at a time, with an `after` compare-and-set**, makes a double
  click, retry or second tab harmless without a lock shared with
  terminals (which could get stuck).
- **A count, not provisional rows**, keeps 0001: the runner can withdraw
  results at the end. Results still arrive whole runs, as 0031 settled.
- **The run's view is rebuilt from its project**, so edited rules and
  results agree on the same page.
- **Rebuilding the view after a page run** closes the old-rules gap for
  page runs; **amended by 0039:** #99 closes the terminal gap too.

## Evidence (2026-12-21)

- The accepted plan and the maintainer's three answers on #90
  (2026-12-21), above.
- 0031's runner turns results UNKNOWN at the end (`moved`, `StillHolds`),
  so filling rows during a run could show a verdict later withdrawn.
- The built page and server are covered by Go tests (auth, CSRF, body
  limits, `after` compare-and-set, one run at a time, stop, failure,
  panic, time limit, `Close`, event order) and the Playwright smoke test
  (Run by mouse and keyboard, busy/disabled, progress, reload mid-run,
  Stop, "Run this test", no POST on load or reconnect, light/dark at
  1280px and 390px).

## Alternatives

- **A `tailsuite test` child process.** It isolates crashes, but needs
  hidden flags so it never starts its own lab, a progress protocol, and
  signals Windows lacks.
- **Provisional rows.** They would show results the runner can withdraw
  at the end.
- **Merging partial runs.** Old verdicts read under different policies
  on one screen would mix; one-test runs replace the page instead.
- **A lock shared with terminal runs.** Overlaps are already reported
  honestly (UNKNOWN or exit 3), and a stale lock would be a new way to
  get stuck.
- **A label picker.** A label set worth re-running is a profile; adding
  a picker now would duplicate profiles and widen the request.
- **A rate limit.** The remaining loop is the owner's own page, holding
  the owner's own session, running only the project's own suite on its
  own lab.

## Given up

- **A panic in one of the runner's goroutines now takes `up` down** and
  leaves the lab for `tailsuite down`. The top-level goroutine recovers;
  the runner's own can't be covered from outside.
- **Someone who wins 0017's few-second race for a printed link can now
  start the suite**, not only see the map.
- **One-test runs replace the page's results**, rather than merging them
  with the rest.
- **#88 (links on a tailnet) must decide whether a remote viewer may
  start runs.**
- **A terminal `tailsuite test` on an edited policy still leaves the
  page's view stale**; #99 tracks that. **Amended by 0039:** the view is
  now refreshed from the project before terminal results are sent.
