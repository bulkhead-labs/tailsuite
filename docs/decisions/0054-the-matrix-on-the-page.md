# 0054: The reachability matrix on the page

Status: **accepted** (2026-12-28). Built in #142. Amends
[0031](0031-the-local-ui-built.md) and
[0036](0036-intents-first-verdict-and-map.md): the page gains a matrix
section. Points [0050](0050-the-headline.md) at it. Reads [0048](0048-matrix-run.md):
`state` is the only verdict. Amended by
[0055](0055-port-and-protocol-forms.md): the one reader takes only the forms
Tailscale's docs give.

## Context

- **The page received the run's matrix, and showed no table.** The headline
  counted its cells; a reader couldn't see which device reaches which port.
- **"Closed" is the dangerous word** ([0001](0001-truth-over-mocks.md)). A
  cell the lab couldn't prove must never look open or closed, and a stale
  table must never look current.

## Decision

The page has one new section, **What can reach what**: a table with a row for
each device and a column for each port `lab.yaml` declares. It is drawn from
the run's `matrix`, already sent in the `results` event; the run's JSON
doesn't change. The page's view gains `reads`, below.

### Which rules allow a path

- **Go reads the rules, once** (`policy.GrantPorts`, `policy.ACLPorts`), for
  the allow-all check ([0050](0050-the-headline.md)), the baseline's wildcard
  check ([0053](0053-the-baseline-pack.md)) and the page. The
  view's `reads` say, for each pair of devices, which rules open which
  protocols and ports. The page compares numbers and names, and parses no
  rule. Two readings, one in Go and one in the page, had already disagreed on
  port lists, protocol case and an ACL's `proto`.
- **An ACL's ports belong to their own destination**: `tag:prod:80` and
  `tag:db:5432` in one rule don't open 80 on `db`.
- **No protocol means TCP and UDP.** Tailscale's docs say so for ACLs, and say
  a grant's also implies ICMP (checked 2026-12-27); neither means SCTP. The
  page claims only TCP and UDP.
- **Any rule that opens anything between two devices lets a ping through**
  ([0049](0049-udp-and-icmp-probes.md)), so a ping test names them all. If
  only a rule that can't be read, or one with a condition, joins the two, the
  page says it can't tell. An app capability opens nothing.
- **A deny that both protocols got through names each one's own rules**: "On
  TCP, grant 1 allows it. On UDP, no rule on the page explains it."
- **What can't be read is said, not guessed.** One entry the planner can't read
  leaves the whole rule unread: it draws nothing, and its words say what
  couldn't be read. A path that rule might allow says "tailsuite can't say
  whether these allow it", and never "No rule". A rule with a condition
  (`srcPosture`, `defaultSrcPosture`, `via`) gets the same words.
- **"No rule" needs every identity to be read exactly, device by device**
  (`Resolver.Naming`). What's read exactly is a closed list; any other source or
  destination could be any device, so its paths say "can't say". A new form
  Tailscale adds is therefore unclear until someone adds it here. The list:
  - `*`; `autogroup:danger-all` as a source;
  - a tag, a plain login, and a group defined with plain logins. One that
    differs from the device's only in case could be it;
  - `autogroup:member` and `autogroup:tagged`; `autogroup:self` and
    `autogroup:internet` as destinations. `autogroup:self` is only ever the
    source's own user's devices, so another user's are "No rule";
  - a role, for a user whose roles `lab.yaml` lists. An owner could be in
    `autogroup:admin` ([0025](0025-headscale-engine.md));
  - an IPv4 address or prefix, or a host for one, against a device's pinned
    address. A device with no pin could have any address in the tailnet's range,
    also when the range holds another device that has one. Addresses wholly
    outside the tailnet's ranges are no device's.
- **So these could be any device**: `user:*@example.com` and the like, IP sets,
  services, a first-last range or IPv6 prefix that meets the tailnet's, other
  autogroups, and any name the policy doesn't define.
- **An entry like that is noted under its rule**: "Can't tell: which lab devices
  ipset:office names". "Not in this lab" is only for one that surely names none.
- **The page and the wildcard check agree on what can't be read.** A `null` in a
  rule leaves it unread, its `app` included, and a `null` source or destination
  could be any device. A `null` inside an app capability is the app's own to
  read. A `null` `defaultSrcPosture` leaves every rule that falls back to it
  unread, and is named as that, not as the rule's. An ACL whose action is `null`
  is listed, since it may accept. The check still tries the ports it can read
  beside one it can't, because traffic can prove those; the page has only the
  file, so it says it can't tell. The check gives no cause for a `null`
  `defaultSrcPosture`, `srcPosture` or `via`, which the page leaves unread.
- **`autogroup:danger-all` as a source is every device**, as 0050 and 0053 read
  it.
- **"In the policy, with no test" names a rule only when it opens the whole
  port or range listed**, where any overlap used to do. ICMP has no ports, so
  a rule for it reads "laptop can ping server", once, and a test that pings
  covers it.

### Cells and the section

- **Only the exact states `open` and `closed` show as open or closed.**
  Everything else (`REFUSED`, `UNKNOWN`, any unknown state, or no cell for
  two different devices) is **not tested**, with the dashed amber `?`.
- **The word is always in the cell**, and the marks differ in shape: a solid
  square with an arrow, an outlined square with a bar, and the dashed `?`.
  **Open and closed use only text colors**, never a verdict color.
- **A device on both sides is `–`**, "same device" for screen readers.
- **No table**:
  - before a run, or while the first run is on, failed or stopped: "Not
    checked yet. A run of all the tests checks every path at the end.";
  - a run that left the matrix out: "Not checked in this run (`<skipped>`). A
    run of chosen tests leaves this out.", and either "Run the tests to check
    every path." or "Run without that filter, or under another profile.";
  - a run with no `matrix` key: "This run didn't record which paths are open.";
  - no cells and not skipped: "No path to check: that takes two devices, and
    a `listen:` entry in `lab.yaml`."
- **An older result with a run on, failed or stopped** keeps the table,
  labelled "From the run before this one", and the section then says "that
  run", never "this run". A disconnected page keeps it,
  labelled "The page is disconnected, so this may be out of date". A run that
  skipped the matrix never keeps the last full run's table.
- **A refused `tofu/`, results taken back or no time left** keeps the table:
  those cells are UNKNOWN or REFUSED, so they read "not tested" with their
  cause.

### Picking a cell

Each cell is a `<button>`; picking it opens a panel under the table, and
picking it again closes it.

- **The traffic**: what the probe saw (an open path reached the target by its
  own name; a closed path says the target's filter admits nothing from the
  source on that protocol and port, since the other protocol may be open, and
  how the positive control answered, including when it was the
  target itself).
- **Not tested**: the lab can't say whether the path is open or closed, then
  the cause's title, text and what would prove it. A path isn't a test, so
  these never speak of one.
- **The rules** for the pair, port and protocol come under the traffic,
  worded with an ACL's protocol too. A closed cell with none lists the pair's
  other rules, whose own words give their ports and protocols. "Not tested" never says "No rule allows
  it": that would read as closed.
- **Technical detail**, collapsed, is the cell's raw `state`, `reason`,
  `outcome` and `control`; the page parses none of it.
- **An open cell whose own test is REFUSED** (same devices, port and
  protocol) says a test needs an exact copy of the policy, and an open path
  needs only the traffic that got through (0048). A test of another protocol
  isn't that test.
- **The panel is always in the page** with the table, `aria-live="polite"`,
  rendered plainly while empty (no border or padding), never `display: none`.
  Picking a cell scrolls the panel into view and leaves the focus on the
  cell. A picked cell stays picked across new results by its key, and the
  panel closes if the key is gone.
- **The table scrolls in its own box**, with the device column sticky and a
  matching `scroll-padding-left`, so a focused cell is never hidden behind it.
  The page itself never scrolls sideways. Column names are the terminal's
  (`server:80`, `dns:53/udp`), and a line may break after the colon. Devices
  and columns are alphabetical.

### Where it goes, and what it doesn't do

- **After Failed and before "Couldn't be tested here"**: a failed test still
  leads, and the table never moves. With no failure it comes first, also when a
  baseline finding fails the run. The baseline checks stay below Held (0053),
  and their paths, on ports nobody declared, never enter the table.
- **Two separate selections**: picking a cell doesn't filter the tests or
  the map, and picking on the map doesn't filter the table.
- **Tab moves through the cells**; there are no arrow keys.

## Evidence

- **`TestMatrixOnThePage`** reads both templates in a browser: the 12
  positions on `startup` (3 open, 4 closed, 2 not tested, 3 same device) and
  the 9 open on `wide-open`, every no-table state, each cause, picking a cell,
  keyboard and phone width in light and dark, TCP and UDP on one port (one
  open, one closed, one not tested), rules
  and REFUSED-test notes matched by protocol, and no console error on either
  template's two pages.
- **`TestTheViewReadsRules` and `TestRuleWordsOnThePage`** share one table of
  policies: grants and ACLs with `*`, a port, a range, a list, protocols by
  name, by number, in uppercase and unknown, SCTP, ICMP, IP-in-IP, conditions,
  nulls, and sources and destinations of each kind, with devices pinned and not. The first checks what the view reads. The second checks, in the browser,
  every place the page names a rule, over 26 paths a policy, pings included. The page ignoring
  protocols, an unsure rule counted as allowing, and only the first port of a
  list being read were each planted, and caught.
- **`TestNaming`** gives every form of source and destination to a tagged device
  and to users' devices, pinned and not. Reading a range as naming only the
  pinned devices, and `user:*@example.com` as one login, were planted, and
  caught there and in the shared table.
- **`TestTheBaselineAndTheViewReadAlike`** gives the same policies a `*` source,
  and compares what the wildcard check and the view read.
- **The six faults planted** were each caught by that test: REFUSED shown as
  closed; a missing cell shown as closed; an unknown state shown as open; the
  last table kept after a one-test run; the older label dropped; two protocols
  merged into one column.
- **On a real lab**, `TestTheStartupMatrix` pins the same nine cells, and one
  look at the page with `startup` showed them.

## Given up

- **The section gives no totals.** The headline has them, and two counts can
  disagree.
- **A picked table cell and a picked map line don't filter each other.**
  One filter hiding a failed test is a worse surprise than two selections.
- **Tab is the only way through the cells**, many stops on a large lab, but
  native and like the map.
- **Cells don't fill in during a run**, and the diff is still not on the page
  (M6, #34).
