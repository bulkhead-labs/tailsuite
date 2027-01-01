# 0036: The first screen is intents, not a map

Status: **accepted** (2026-12-20). Amends [0017](0017-local-ui.md):
the first screen is the verdicts and their intents, with the map beside
them, not a map first. Amends [0031](0031-the-local-ui-built.md): the
page receives the planned suite in the view, merges it with each run by
test name, and reads structured cause codes rather than parsing prose.
Amends [0035](0035-map-lines-rules-and-lock.md) in part: a map line is
keyed by direction and intent and carries chips per port and verdict;
the lock goes with zoom, pan and dragging. Amended by
[0038](0038-page-runs.md): the view isn't built only once, and the page
gains the Run bar and the per-test button. Amended by
[0049](0049-udp-and-icmp-probes.md): pings, and a row worded from the
protocol that decided it. Amended by [0050](0050-the-headline.md): three
lines on open paths, written in Go, go above the headline when no test
failed. Amended by [0054](0054-the-matrix-on-the-page.md) (2026-12-28): the
page shows the run's reachability matrix as a table. For #93, carrying #91's
commits.
Amended by [0056](0056-names-in-rules.md): the cause `unclear-name`, for a
REFUSED that is about a name and not the engine.

## Context

The design rounds on #93, against the synthetic startup template:

- **A map first made the results look like a CI log.** The maintainer
  wanted the answer first: what failed, what couldn't be tested here,
  and what held.
- **The list and the map counted different things.** One row per test
  took the worse of its device pairs, so a green line could open an
  amber card, and two green lines made one held row.
- **One row per device pair on one port was the maintainer's answer**
  to the open question in the review: a row and a chip on the map are
  then the same thing.
- **The map's shapes had been doing two jobs.** An arrow or bar said
  both the policy's intent and what traffic did, which hid a failed
  deny.
- **The map was locked by default** because a wheel over it zoomed it
  and Cytoscape needed a CSP workaround; the page also did not need
  dragging or zooming at all.
- **The policy's own tests, comments and causes weren't in the view.**
  The page drew from a run only, so before a run it couldn't list the
  planned intents, and it parsed reasons with regular expressions to say
  why something wasn't tested.

## Decision

### What the first screen says

- **Verdict first.** A headline ("2 intents failed.", or "Nothing has run
  yet."), then a tally bar of failed, not tested and held, then the
  piles: **Failed** on top; **Couldn't be tested here**, grouped by the
  cause that stopped each intent, each group saying why and what would
  prove it; **Held**; then **In the policy, with no test**. A line under
  the tally says how many intents come from how many tests.
- **One row per test and device pair, on one port.** A test over two
  devices is two rows; a test that names no device in the lab is a row
  of its own (a ghost on the map). A row and a map chip are the same
  intent, so the counts match the map.
- **The plain sentence leads each row**: "laptop should not connect to
  db on TCP 5432". The verdict words are "The block held" or "The block
  failed", and "The allow held" or "The allow failed". `PASS`, `FAIL`,
  `UNKNOWN` and `REFUSED` stay only as small grey tags; `skipped` is a
  small grey tag too. Each tag is keyboard-focusable and explains itself
  on hover or focus from `words.mjs`'s `MEANING` (#89).
- **The policy's rules are listed in plain words** (restoring 0035's
  rule list under the verdict-first layout): each accept rule's comment
  and `ruleSays` sentence, with a "Not in this lab" note for each entry
  that names no lab device, or "Can't tell" for one that might, such as an
  IP set ([0054](0054-the-matrix-on-the-page.md)). A rule with no
  drawable path or with such a note also appears in "In the policy,
  with no test"; picking a rule lights its lines and filters the piles,
  and a line or row names the rules behind it.
- **Each row names its test, what the test selects when that's wider
  than the pair, where it's written, and the other pairs the same test
  covers.** A test's comment, or a policy test's comment on its entry or
  test object, is its author's note. A test the last run didn't include
  says "not in the last run".
- **Nothing unproven ever looks held** ([0001](0001-truth-over-mocks.md)).
  UNKNOWN, REFUSED, skipped and a test not run yet are never green, and
  a test's result never rounds a pair up: a pair's verdict comes from
  the pair's result only. A protocol-allow that passed on one protocol
  while another couldn't be probed stays held because that is the
  runner's semantics ([0015](0015-test-file-labels-profiles.md)), with
  the note "UDP wasn't probed" in its evidence.

### The planned suite, merged by name

- **The view carries the suite as planned** (`tests` in the view JSON:
  name, from, to, port, protocols, expect, where, labels, comment,
  `cause`, `identity`, `side`, `skippedBy`, and planned pairs), built
  once by `up` with headscale's lowering and capabilities, never with
  `Select`. A suite that can't be planned puts its problems in
  `problems`; the page still serves the map.
- **Rows are merged by test name.** Result pairs win when a run has
  them; otherwise the planned pairs are used, as for a skipped test or
  before any run. A test only in the results draws from its own from,
  to and comment.
- **Cause codes are fields, never parsed prose.** The suite names why a
  planned test can't run (`unresolved` with the identity's kind and side,
  `no-port`, `same-device`, `no-listener`) and what left it out
  (`skippedBy`: `run`, `only` or `skip`). The runner copies those and
  adds `tofu` for `RefuseAll` and `unproved` for `Unprove`; a pair says
  its cause (`engine`, `unclear-name` since [0056](0056-names-in-rules.md), `moved`, `unproved`, `needs-ssh`, `halves`); a
  half says its cause and issue (`no-probe` with 56 for UDP or 59 for
  SSH (**since 0049** UDP is probed, and a half can be `no-listener`),
  `probe-error`, `other-peer`, `silent`, `target-refused`,
  `filter-may-admit`, `filter-unreadable`, `control-dead`). The
  runner's `reason` text, text output and JUnit output stay as they
  were; the new JSON fields only add, so old runs still load and fall
  back to their free text.

  **Amended by [0063](0063-unreadable-is-never-nobody.md):** a planned test can
  also be `two-spellings`, for a policy test with a field in both its spellings.

  **Amended by [0065](0065-ssh-rules-change-only-logins.md):** or `incomplete`, for one
  that leaves out what it would take to try it.

  **Amended by [0066](0066-tofus-list-says-which-routes-are-on.md):** or `own-lan`, for a
  router tested against its own LAN. An identity's kind can be `lan-source`,
  `no-host` or `lan-conflict`. A pair to a machine behind a router can be
  `route-not-enabled`.

  **Amended by [0071](0071-exit-nodes-and-a-stand-in-internet.md):** or `own-exit`, for an
  exit node tested against the internet.

  **Amended by [0067](0067-ssh-logins.md):** or `no-ssh-server`, for a
  login on a device without one, or on a machine behind a router. A half has five
  more causes: `no-account`, `check-demanded`, `ssh-may-accept`, `ssh-unreadable` and
  `ssh-rules-differ`. SSH has a probe, so none is `no-probe` with 59.

  **Amended by [0075](0075-ssh-checks.md):** `needs-ssh` and `check-demanded` are gone. A demanded
  check is a result, and the page's words for a test that expects one are "should need a
  check to log in to". A half no longer has an `issue`: nothing set one any more.

  **Amended by [0069](0069-what-proves-a-path-behind-a-router.md):** or `route-down`, when
  the router wasn't carrying traffic to a machine behind it.

- **The page's words have one home**: `internal/ui/assets/words.mjs`
  holds the outcomes, the capability names (the only copy), the rule
  sentences, the policy port labels and a cause table keyed by cause
  code. Unknown or old causes show the runner's free text; the page
  never matches on reason strings. The one exception is 0050's three
  lines, which the terminal and the JSON carry too: Go writes them, and
  the page prints them as they come.

### The map

- **Beside the list**, and under the headline when the page is narrow.
  Picking a line or a device filters the piles and scrolls the
  "Showing…" bar into view; pointing at a row lights its line. Lines and
  devices are buttons: focusable with `tabindex="0"` and activated by
  Enter or Space, as well as by click (#89).
- **Shape is the intent**: an arrow where devices should connect, a
  wall where they should not. **Color and stroke are the verdict only**:
  solid green held, solid red failed, dashed amber not tested, dotted
  grey for a policy path with no test or before a run. Color never
  means allow or deny.
- **Lines are keyed by (from, to, shape)**: allow, deny or policy.
  Chips are one per `(port, verdict)`, with `×n` when several rows
  share one; a policy-only port rides as a grey chip on the pair's
  arrow line when one is present, otherwise on a dotted grey policy
  line. Policy-only coverage uses real protocols: a bare port covers
  each protocol, so proving TCP leaves UDP untested.
- **No drag, no zoom, no Cytoscape.** A deterministic SVG layout
  breaks cycles with a DFS for ranking only (the drawn line doesn't
  change), ranks longest paths in topological order, orders neighbors
  by mean position with names as tie-break, puts isolated devices last,
  bends lines that skip a rank, and puts siblings side by side.
  Orientation switches below 560px and only a `ResizeObserver`
  re-lays it out. Dynamic sizes use Preact style objects (CSSOM), so
  the CSP still refuses inline styles.
- **Cytoscape.js is gone**: `vendor/cytoscape.mjs` (434,102 bytes), its
  licence entry, its hash in the vendor test, its CSS rule and the
  stylesheet-id workaround in `index.html`.

### Policy tests and comments

- **A policy test's comment is its own**, read with
  `policy.File.Comment` from the accept/deny entry or, if none, the test
  object; for `sshTests`, the dst entry then the test object. It is
  never a rule's comment.
- **A test from `tests/` keeps the comment above its entry**, whether
  yaml.v3 hangs it on the mapping node or its first key; only the last
  comment block counts, as a blank line cuts off earlier ones.

## Evidence (2026-12-20)

- **Design rounds on #93**, ending in the maintainer-settled round 3:
  verdict first, map on the side, one row per device pair on one port,
  shape for intent and color for verdict, no drag or zoom, Cytoscape
  dropped.
- **Cytoscape's size, measured from the removed pinned file**:
  `vendor/cytoscape.mjs` (cytoscape 3.34.3,
  `dist/cytoscape.esm.min.mjs`, SHA-256 `c299a4d5…`) was **434,102
  bytes**, against Preact 11.0.1's 11,897 bytes and htm 3.1.1's 1,207
  bytes. The new page modules are plain ES modules (`app.mjs` 15 KB,
  `words.mjs` 15 KB, `model.mjs` 14 KB, `map.mjs` 18 KB, `style.css`
  13 KB) with no build step.
- **Cycles:** the Playwright smoke test plans a synthetic reverse test
  (server → laptop) beside the startup template's laptop → server, so
  the map has a 2-cycle, and checks `layout` returns finite positions
  for 2- and 3-cycles in both orientations.
- **Smoke tests pass** (`go test -tags ui ./internal/ui/`, Playwright
  1.55.0 in its pinned image, 2026-12-20): grey lines before a run,
  every intent sentence, the policy's rules in words with their Missing
  notes and rule selection, the verdict words and small tags, outcome
  tag explanations on hover and focus, causes and what would prove
  them ("Waits on #56", **gone since 0049**), several refusal reasons in
  one group, ACL ports on a failed deny, port 0, an unresolved
  destination ghost, line and device filtering with the Showing bar in view, keyboard
  activation of a line and a device, row hover lighting its line, light
  and dark at 1280px and 390px, no external requests and no console
  errors. Screenshots were kept for review.
- **Unit tests** cover test and policy comments (both yaml.v3
  placements, blank-line cut), resolve kinds, planned causes and
  skippedBy, runner causes on every path and table case, JSON
  compatibility with old runs and text/JUnit output unchanged, the
  planned suite and problems in the view, and the suite-view problem
  path serving the UI.

## Given up

- **The page counts intents where the terminal counts tests.** A test
  over two devices is two rows; the line under the tally says intents
  from tests, every row names its test, and its grey tag is that pair's
  own result. Many devices would make a long list until #22's
  equivalence classes bound it.
- **The map no longer zooms, pans or lets devices be dragged.** It lays
  itself out for every device set; a large tailnet may produce a tall
  or wide SVG, and reading an exact line is done from the list or by
  picking it.
- **More fields in `test --json` and the view JSON.** `from`, `to`,
  `comment`, `cause`, `identity`, `side` and `skippedBy` only add; old
  runs still load and show their free text where a cause is missing.
- **A policy-only port covered by a test that didn't prove it is not
  listed as policy-only.** Coverage is whether a test asks about that
  pair, port and protocol, not whether it proved it; the test's own row
  says why it wasn't proven.
- **A protocol-allow with an unprobed protocol is held with a note**,
  not left untested, because that is the runner's reading of Tailscale's
  omitted-proto test ([0015](0015-test-file-labels-profiles.md)). A
  deny with the same halves stays UNKNOWN, never green.
