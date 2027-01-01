# 0050: The headline: open paths, admin ports and allow-all

Status: **accepted** (2026-12-27). Built in #33. Amends
[0036](0036-intents-first-verdict-and-map.md): three sentences the page
shows are written in Go, not in `words.mjs`, and go above its headline when
no test failed. Adds to [0048](0048-matrix-run.md) (what a finished matrix
adds up to), [0015](0015-test-file-labels-profiles.md) (what the text prints
first) and [0044](0044-tofu-export-and-roundtrip.md) (`Compare` covers it).
Amended by [0055](0055-port-and-protocol-forms.md): a grant whose ports are
written `0-65535` can't be read, so the answer is `unclear`, and such a policy
is refused before a lab starts.

Amended by [0056](0056-names-in-rules.md): a name nobody can tell counts
as REFUSED, and no engine is blamed for it.

## Context

- **It's the first thing a new user reads**, so a false claim here is the
  worst kind. "All paths are open" when two weren't proven is one. So is
  "this policy isn't allow-all" when nobody can tell.
- **Two questions sound alike and aren't.** What got through in the lab is a
  matter of traffic. Whether the policy is allow-all is a matter of what its
  file says. A policy can open every declared path and still have no
  allow-all rule.
- **Four things show it**: the terminal, the JSON, the page, and the
  Action's job page, which holds the terminal's text
  ([0052](0052-the-github-action.md)). `tailsuite diff` doesn't: it has a
  first line of its own, which counts what changed, not what's open
  ([0051](0051-the-diff.md)).

## Decision

After a run, all four say the same three lines. On `wide-open`:

> **All 9 paths checked are open.**
> 4 devices. 3 of the open paths reach an admin port (Postgres, 5432).
> This policy is allow-all: grant 1 lets every device reach every other on every port.

On `startup`:

> **3 of 9 paths are open, 4 are closed, and 2 couldn't be proven.**
> 4 devices. 1 of the open paths reaches an admin port (Postgres, 5432). 1 more path to an admin port couldn't be proven.
> This policy has no allow-all rule (\* to \* on every port).

### The first two lines count the matrix

- **One path is one cell of the matrix** (0048): one device reaching another
  on one port and protocol that `lab.yaml` declares. The lines read nothing
  else. TCP and UDP on one port are two paths, because a rule can open one
  without the other. A ping has no cell ([0049](0049-udp-and-icmp-probes.md)),
  so it's never one of them.
- **A cell that's neither `open` nor `closed` couldn't be proven.** It has
  its own number. It's never counted as closed, and with even one of them no
  sentence says "all" (0001). Nor does one say "the only open path": it's
  "the one path proven open", because an unproven path may be open too. A
  state this version doesn't know counts the same way.
- **When no path is open and some weren't proven, the line starts with
  those**, so it can't be read as "locked down".
- **Admin ports** are SSH 22, Docker 2375, RDP 3389, Postgres 5432, Redis
  6379, Elasticsearch 9200 and the kubelet 10250. TCP only, because all seven
  are TCP services: an `http` listener on 9200 counts, and UDP on 5432
  doesn't.
- **A run that counted no path gives no number**: "Open paths weren't checked
  in this run (--run web).", or "No path to check: that takes two devices,
  and a listen: entry in lab.yaml."

  **Amended by [0067](0067-ssh-logins.md):** the second ends "and a listen:
  entry or ssh: true in lab.yaml", since a device's SSH server is a path too. The
  headline counts who reaches it, and says nothing of logins (#173).

  **Amended by [0074](0074-every-ssh-login.md):** the headline has one more line, which
  counts the SSH logins, in a run that has something to say of them. The first two still
  count only paths. The terminal, the JSON and the job page have it, and the page doesn't
  yet (#174). It can hold what the user wrote too: a device's name, or what narrowed the
  run.

### The third line reads the policy file

It reads the user's own file, never the engine's copy, which leaves rules out
and adds tailsuite's marker.

| Answer | When |
|---|---|
| `found` | One rule goes from every device to every device on every TCP and UDP port, with no condition on it. Or the file has neither an `acls` nor a `grants` section |
| `unclear` | That rule has a `srcPosture`, a `defaultSrcPosture` it falls back to, or a `via`. Or tailsuite can't read one of its ports, or something in the file. Or `tofu/` isn't tailsuite's module alone: it has more in it, or `tailsuite.tf` is missing or edited. Or the lab proved a path closed |
| `not-found` | Anything else |

**Amended by [0063](0063-unreadable-is-never-nobody.md):** the answer is `unclear` too
(cause `form`) for a rule that could be allow-all but for a part that's missing,
or in no form Tailscale's docs give.

- **`not-found` is worded literally**: "This policy has no allow-all rule".
  It never says the policy isn't allow-all, because several rules can add up
  to that. Adding them up would be judging the policy on paper (0001). The
  count above it shows what's open.
- **Traffic can only withhold the claim, never make it.** Nine open paths
  don't make a policy allow-all. One closed path means the file and the lab
  disagree, so the line says it can't tell, and why.

### Where it's written, and what goes first

- **Each sentence is written once, in Go** (`internal/runner/headline.go`).
  The terminal prints it, the JSON carries it in `headline`, and the page
  shows it word for word. The page still parses no prose.
- **Only one sentence can repeat text the user wrote**: the first line of a
  narrowed run, which says what narrowed it. That's the value of `--run`, the
  labels of `--only` or of a profile's `only:` in `lab.yaml`, or the name of
  the one test the page was asked to run. A pull request can change
  `lab.yaml`, so the job page escapes it, with the rest of the text
  ([0052](0052-the-github-action.md)).
- **Nothing else is quoted from the user's files.** A rule is "grant 1", as
  the page's list of rules calls it.
- **They go first when a path was counted and no test failed.** A failed test
  always goes first. Go decides, and saves it as `leads`.
- **It's written last, and again if the results are taken back**, so it can't
  outlive the cells it counted.
- **Exit codes and JUnit don't change.** An open path the headline counts isn't
  a failure. The baseline checks can find the same path, and fail the run under
  `findings: fail` (0053). On the page it has no color, because color there means
  a verdict (0036).

### Rules for the baseline pack (#32)

Its stand-ins are listeners nobody declared. They can't reach the headline,
because a cell exists only for a `listen:` entry.
[0053](0053-the-baseline-pack.md) kept all three rules (**amended by 0067:** or for
a device's `ssh: true`):

1. It never adds a stand-in to the loaded `lab.yaml`. Both the listeners and
   the cells come from it.
2. It reports under its own JSON key, never in `matrix`.
3. It opens stand-ins only after the matrix's closing checks. Any earlier,
   and a node's listeners have changed under the run, which turns its cells
   UNKNOWN.

## Evidence

### What each form means

Read and run on 2026-12-27. For headscale 0.29.6, a build of `main` ran
`tailsuite test` on a `wide-open` lab with only the policy changed. For the
Tailscale engine, its own lowering and matrix planning read the same policies,
with no tailnet; "exact" means its copy of the policy is exact for all nine
paths. The rows marked 0021 were measured on real Tailscale on 2026-10-25.

| Form | Tailscale's docs | headscale | Tailscale engine | Answer |
|---|---|---|---|---|
| Grant `*` → `*` on `*` | "Allow all" [1] | 9 open | exact | `found` |
| ACL `*` → `*:*`, or the older `users` and `ports` | The default policy [2] | 9 open | exact | `found` |
| Neither section | "equivalent to the default allow all policy" [2] | 9 open | allows everything (0021) | `found` |
| That grant beside `acls: []`, or with its ports written `1-65535` | "every grant is an allow rule" [3]; ranges are allowed [4] | 9 open | not checked | `found` |
| That grant with `via: []`, `via: null` or `srcPosture: []` | An empty or `null` `via` is the same as none [4]. An empty `srcPosture` turns the default posture off [3] | 9 open | exact | `found` |
| That grant with an `app` too | "An app grant opens no ports" [3], but its `ip` does | 9 REFUSED | 9 REFUSED | `found` |
| `autogroup:danger-all` → `*` on `*` | "includes all devices, even those outside your tailnet" [5] | 9 REFUSED | 9 REFUSED | `found` |
| That grant with a `srcPosture` | Only for devices that meet it [3] | 9 REFUSED | 9 REFUSED | `unclear` |
| That grant with a `via` | "limits which routers one grant can use" [3]. What that opens between two plain devices isn't said | 9 REFUSED | 9 REFUSED | `unclear` |
| That grant under a `defaultSrcPosture` | A grant with no posture of its own uses it [3] | run refused, exit 3 | run refused, exit 3 | `unclear`\* |
| A `null` section, or a key tailsuite doesn't know | | run refused, exit 3 | run refused, exit 3 | `unclear`\* |
| TCP only: `tcp:*`, or an ACL with `proto: tcp` | Only that protocol [6] | 9 open | exact for `tcp:*` | `not-found` |
| Two rules that add up to every TCP port | Rules add up [3] | 9 open | not checked | `not-found` |
| `autogroup:member` and `autogroup:tagged` → `*` | Members' devices, and tagged ones [5] | 9 REFUSED | run refused, exit 3 | `not-found` |
| `acls: []` or `grants: []` alone | "Deny all" for `acls` [2]. Nothing about `grants` | 9 closed | denies everything (0021) | `not-found` |

**Amended by [0056](0056-names-in-rules.md):** a range such as `100.64.0.0/10` is
every device too, for the tests and the matrix. This reading of allow-all is as
it was: it looks for `*` and `autogroup:danger-all` only.

**Amended by [0063](0063-unreadable-is-never-nobody.md):** it still claims allow-all for
those two only. Text that could be one of them, such as `" *"`, is `unclear`, and
so is a rule that takes the ports of such text to open every port.

\* A refused run has no results, so nobody sees this line yet. The code still
needs a safe answer.

[1] [Grants examples](https://tailscale.com/docs/reference/examples/grants)
(last validated 2026-01-05) ·
[2] [ACL examples](https://tailscale.com/docs/reference/examples/acls)
(2026-02-02) ·
[3] [Grants explained](https://tailscale.com/docs/features/access-control/grants/grants-explained)
(2026-11-04) ·
[4] [Grants syntax](https://tailscale.com/docs/reference/syntax/grants)
(2026-01-05) ·
[5] [Targets and selectors](https://tailscale.com/docs/reference/targets-and-selectors)
(2026-01-05) ·
[6] [Policy file syntax](https://tailscale.com/docs/reference/syntax/policy-file)
(2026-04-08).

- **Two sentences in the docs mislead when read alone.**
  - The [ACL page](https://tailscale.com/docs/features/access-control/acls)
    (2026-10-29) says "in the absence of an acls section" Tailscale allows
    everything. A policy with only `grants` has no `acls` section either, and
    `startup` is one: four of its paths are proven closed. So the rule is
    *neither* section. headscale reads it that way
    ([`filter.go`](https://github.com/juanfont/headscale/blob/v0.29.6/hscontrol/policy/v2/filter.go#L142-L143)),
    and so does the readiness marker (0021).
  - A comment in the ACL examples [2] says allow-all applies "if the acls
    section is empty", and the next example calls `"acls": []` "Deny all".
    0021 measured `[]` on real Tailscale: it denies everything.
- **No form called allow-all gave a closed path.** Each gave nine open ones,
  or nine the lab won't judge.
- **The TCP-only and add-up rows are why there are two claims**: every path
  checked is open, and yet no one rule is allow-all.

### On a real lab

headscale 0.29.6, through the CLI:

- **`TestInitUpTestDown`** gets `startup`'s three lines on `test`'s own lab,
  on `up`'s, in the terminal's text and from the page. `Compare` finds no
  difference between the page's run and the terminal's. With the engineers'
  grant removed, the FAIL goes first.
- **`TestWideOpenTemplate`** gets `wide-open`'s, and then rewrites its rule as
  an ACL, as no section, as `[]`, for TCP only and with a posture. Each gives
  the row above. With the template's own deny test added, the FAIL goes first.
- **A listener nobody declared changes nothing.** Both tests open db:6379.
  On `wide-open`, laptop is first shown to reach it. It's the same nine cells
  and the same three lines.
- **With UDP**, in the runner's own lab tests, on 0049's synthetic project (ten
  paths, four of them over UDP):
  - `TestTheProtocolsMatrix`: 3 of the 10 are open, two of those over UDP.
    One is UDP 5432, and only TCP's 5432 is said to reach an admin port;
  - `TestAClosedUDPPortIsNeverADeny`: with nothing listening on UDP, those
    four are the ones that "couldn't be proven";
  - `TestAllowAllOpensUDP`: under an allow-all grant all ten are open, so the
    traffic agrees with the claim over UDP too.

`TestHeadlineOnThePage` reads the page in a browser, on both templates, in
light and dark, at 1280 and 390 px. The user journey checks both templates'
lines from the built binary, on headscale for a pull request and on real
Tailscale every night.

### Faults planted

One at a time, in a copy of the code. Each was caught:

| Fault | Caught by |
|---|---|
| UNKNOWN counted as closed | `TestHeadlineTitle`, `TestHeadlineDetail`, `TestHeadlineNeverRoundsUp` |
| "The only open path" said while others weren't proven | `TestHeadlineDetail`, `TestHeadlineNeverRoundsUp` |
| REFUSED left out of the total | `TestHeadlineTitle`, `TestHeadlineDetail`, `TestHeadlineOnTheTemplates`, `TestHeadlineWhenAllIsRefused`, `TestHeadlineJSON` |
| `[]` read as a missing section | `TestAllowAll` |
| `srcPosture` ignored | `TestAllowAll` |
| UDP 5432 counted as an admin path | `TestAdminPort`, `TestHeadlineCountsByProtocol`, `TestHeadlineOverUDP` |
| TCP and UDP on one port counted as one path | `TestHeadlineOverUDP` |
| A UDP path that wasn't proven counted as closed | `TestHeadlineOverUDP` |
| A rule for every TCP port read as allow-all | `TestAllowAll`, `TestHeadlineOverUDP` |
| These lines first after a failed test | `TestHeadlineOrder` |
| One word changed on the page only | `TestHeadlineOnThePage` |

## Alternatives

- **Words in `words.mjs`, as 0036 has it.** The terminal and the page would
  each word the same claim, and could drift apart. The cost of this way is one
  block of the page's words in Go.
- **Always below the tests' result.** Simpler, but then the count isn't the
  first thing a new user reads.
- **"No" in place of `not-found`.** It would invite a script to read it as
  "this isn't allow-all".
- **Working it out from the engine's compiled filter.** That's the policy as
  one engine compiled it for the lab's devices. The claim is about the user's
  file.
- **The totals again in `headline`.** They're in `matrix.summary`. Two copies
  can disagree.

## Given up

- **Several rules that add up to allow-all read as "no allow-all rule".** The
  count shows what they open. The baseline pack
  ([0053](0053-the-baseline-pack.md)) flags a rule with `*` or
  `autogroup:danger-all` as a source, when traffic shows it lets them all in.
- **Which paths are open is the page's matrix table** (#142,
  [0054](0054-the-matrix-on-the-page.md)). That section gives no totals, so
  these lines stay the only counts of the matrix.
- **A page left open after the policy changes keeps the last run's lines**,
  and says whose results they are, as it does for the tests.
- **A run saved by an older version has no headline.** The page shows that
  run as it did, and never works one out from old cells.
