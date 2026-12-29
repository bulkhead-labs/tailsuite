# 0057: Docs that two open pull requests can change without a conflict

Status: **accepted** (2026-12-29). Settles #182. Amends
[0012](0012-status-page-hosting.md): the page builds the list of decisions.
Amends [0041](0041-status-page-plan-tests.md): a second test file. Amends
[0046](0046-journey-suite-and-ci-triggers.md): the journey's steps are listed
in its code only.

## Context

Every M2 pull request edited the same few lines of the same docs, so each merge
put the other open ones in conflict. Of nine merges of `main` into an M2 pull
request, all nine conflicted in `docs/plan.md`, and five conflicted in docs
only. In #163, one of those cost another merge, another run of the checks and a
second approval.

Two things about git decide what layout helps (tested with 2.47.3):

- **Changes to neighbouring lines conflict.** One unchanged line between them is
  enough to prevent it.
- **Two insertions at the same place always conflict**, blank lines or not. So
  "one item per line" doesn't fix a list that every pull request appends to.

## Decision

- **Each fact has one place**, named in
  [where a change goes](../process.md#where-a-change-goes). What GitHub or a
  file already lists isn't copied by hand.
  - A milestone's row in the plan gives its scope and links to its issues.
    GitHub says what's done.
  - The journey's steps are `RequiredSteps` and `PendingSteps` in
    `internal/journey/journey.go`. The checks on real Tailscale are the steps
    of `tailscale.yml`. The docs point there.
- **Every planned feature has its place before anyone builds it:** an item under
  "What works today" in the README, and a section in the architecture. Until
  then both say "Not built yet", and the pull request that builds it replaces
  that.
- **An item or section starts with its name on a line of its own, and a blank
  line ends it.** So the architecture's Layers and Commands are sections, not
  table rows.
- **No table of decisions in git.** The files are the list. The status page
  builds the table: one GitHub API call lists the files, and each record comes
  from the page's own site. The page reads the title, status and date from the
  record's first lines, and the later records it links to.
  - A record that can't be fetched is listed by its file name.
  - If the API can't be reached, the page links to the folder on GitHub.
- **An earlier record is amended by a note right after the passage that
  changed**, on lines of its own, and no longer in its Status paragraph, which
  every amendment edited. Records up to 0056 keep theirs.
  **Amended by [0059](0059-what-m3-covers.md):** a table is amended in its
  cells, marked in the row.
- **`plan.md`'s "Last checked" date is changed only by a `post-merge` pull
  request.**
- **Tests hold the layout.** `tests/statuspage/plan.test.cjs` fails when an open
  milestone's row says what's built. `tests/statuspage/layout.test.cjs` makes
  two feature branches from the real files, for every two neighbouring items and
  sections, and fails if `git merge-tree` finds a conflict. It also checks that
  every record can be listed.

## Evidence (2026-12-29)

**What collided.** Each of these merges of `main` into a pull request was run
again with
`git merge-tree --write-tree --name-only --no-messages <merge>^1 <merge>^2`:
`4b9a9c8`, `f28dfd3`, `466e555`, `f422897`, `070ac47`, `a7be13a`, `2f53b8c`,
`43e1529` and `b766095`. Docs only: `4b9a9c8`, `466e555`, `f422897`, `43e1529`
and `b766095`.

| File | Conflicted in | Lines |
|---|---|---|
| `docs/plan.md` | 9 of 9 | M2's row every time; in 5, the tiers "User journey" and "Real Tailscale" too |
| `docs/architecture.md` | 8 | The Layers rows, mostly Tests and Outputs |
| `README.md` | 7 | The status paragraph, which every pull request rewrapped |
| `docs/decisions/README.md` | 7 | The "amended by" cells, and the last row |
| Earlier records | 6 | "Amended by" in the Status paragraphs of six records, and one bullet |

**What each layout would have saved. This is a model, not a measurement:** a
script moved the text of those nine merges into each layout and merged again. It
assumes that each pull request puts its text where the rules say. Merges with a
conflict:

| Layout | README | Architecture |
|---|---|---|
| As it was | 7 | 8 |
| One item per line, one section per table row | 3 | 6 |
| Plus: every planned feature has its place from the start | 0 | 6 |
| Plus: a feature's facts are only in its own section | 0 | 1 |

With the last one, the plan and the list of decisions had none, and the earlier
records one. Two of the nine would still conflict only in docs, on sentences
that both pull requests reworded.

**The real check comes later:** the next five merges of `main` into an open pull
request, where none should conflict only in docs (#182).

**The page's requests.** A load makes 4 GitHub API calls instead of 3. The limit
is 60 an hour for one address (0012), so that's about 15 loads. It also fetches
each record from the site itself: 57 small files, about 230 KB compressed.

## Alternatives

- **`merge=union` in `.gitattributes`.** A merge in a bare repository ignores
  the attribute (tested with git 2.47.3), and people report that GitHub's
  conflict check does too. Where it does work, two edits of one line silently
  keep both versions.
- **A table generated into git.** Two pull requests still add a line at the same
  place.
- **Items in alphabetical order.** That only makes a conflict less likely.
- **Updating the table after each merge.** One more pull request, review and CI
  run every time.

## Given up

- **GitHub's own view of the folder shows file names, not titles.** The list with
  titles is on the status page, and needs GitHub's API.
- **Readers follow a link** for the journey's steps and the checks on real
  Tailscale.
- **Someone has to add the "Not built yet" places** when a milestone starts.
- **A feature nobody planned has no place of its own**, so two of them can still
  land in the same spot.
- **Two pull requests can still take the same record number.** The test fails
  once both are on `main`, or when one has merged `main`.
- **Two that amend the same passage still conflict.** They should: someone has to
  decide what's true.
