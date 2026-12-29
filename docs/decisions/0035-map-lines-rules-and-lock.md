# 0035: The map: one line per direction, rules in words, locked by default

Status: **accepted** (2026-11-08). Amends [0031](0031-the-local-ui-built.md)'s
"Results replace the map path by path": the map draws one line per
direction between two devices, not one per test result. For #89. Amended
in part by [0036](0036-intents-first-verdict-and-map.md): lines are keyed
by direction and intent with chips per port and verdict, and the lock
goes with zoom, pan and dragging (all dropped). Amended by
[0056](0056-names-in-rules.md): REFUSED isn't always the engine's doing.

## Context

The maintainer's second try of the UI (#91, 2026-11-08), on the startup
template:

- Two devices with several tests between them got a line per test,
  stacked, with labels on top of each other. Whether a pair was allowed,
  and which way, couldn't be read.
- Selecting a test that covers two pairs lit both lines. One was a
  proven deny drawn in the "pass" green, which read as allowed.
- A REFUSED reason, as the runner writes it ("headscale refuses ip-sets:
  rule /grants/2 names ipset:office; …"), meant nothing to someone who
  doesn't know the engines. It also named the rule as a JSON pointer,
  counted from 0, where the page counts rules from 1.
- Scrolling the page over the map zoomed the map, and every new run
  laid it out again.
- The policy's own comments, which say what each rule is for, were
  nowhere on the page.

## Decision

- **One line per direction.** Every test result and every policy port
  between the same two devices, the same way, is one line. Its label
  lists each protocol and port, one per row: ✓ allowed or ✕ blocked,
  then ? not proven or ! failed. A port that a test tried is marked by
  the test, not again by the policy.
- **Shape says what's expected, style says proven.** It has an arrow if
  the policy or a test expects anything on the line allowed, and a bar if
  every test on it expects a block. The shape doesn't follow the
  traffic: an UNKNOWN result says nothing about it, so a FAIL is shown
  by the color and the ! mark instead. The line is
  solid once every test on it passed and nothing is left unproven:
  green if something on it is allowed, the text color if all of it is
  blocked. It's dashed when the policy alone draws it, dotted when a test
  on it came back UNKNOWN or REFUSED, and red on any FAIL. The worst
  wins.
- **Rules in words.** The view carries each accept rule: its place
  counted from 1 ("grant 3"), its pointer, its sources, destinations and
  ports, and the comment written above it in the policy. Each path names
  the rules that draw it. The page lists the rules, says each in a
  sentence, and selecting one lights its lines. Selecting a line names
  its rules. A rule with an entry the map can't draw, such as an IP set,
  says so in the list, as 0031's notes did.
- **REFUSED in words.** A refused pair carries its reasons as fields
  (`refusals` in `test --json`: engine, capability, rule pointer, and
  how the engine's copy treats the rule). The page says which rule the
  engine can't copy, in its author's words, and why that could make the
  result wrong. The runner's own text stays as it is, under "Technical
  detail". **Amended by [0056](0056-names-in-rules.md):** when the reason is a
  name nobody can tell, the page's own words name no engine, and say which name
  and what to write instead.
- **Locked by default.** The map starts locked: centered, no zoom or
  pan, devices fixed, so the wheel scrolls the page. A lock button
  unlocks zoom, pan and dragging; locking again centers it. Devices are
  laid out again only when the set of devices changes.

## Evidence

- Two devices with three tests between them gave three overlapping
  lines and labels before; one line with a three-row label after, in the
  smoke test's screenshots at 1280px and 390px (2026-11-08).
- Cytoscape.js doesn't capture the wheel while `userZoomingEnabled` is
  off: the smoke test scrolls over a locked map, and the zoom is
  unchanged.
- hujson keeps comments in each value's `BeforeExtra`;
  `policy.File.Comment` reads the last comment block above a value.

## What's given up

- **A test's result is no longer its own line.** Two tests on the same
  pair, port and protocol share one mark; the line's panel lists them
  separately.
- **The map isn't interactive until unlocked.** Someone who wants to
  zoom first presses the lock.
- **One more field in `test --json`.** `refusals` only adds; `reason`
  stays the same.
