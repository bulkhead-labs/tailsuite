# 0039: The page's view follows the project after a terminal test

Status: **accepted** (2026-12-21). Settles #99. Amends
[0038](0038-page-runs.md): the view is rebuilt from the project on disk
before a new results file's results are sent, not only after a page run.

## Context

- After `tailsuite up`, editing `policy.hujson` and running `tailsuite
  test` in another terminal wrote `.tailsuite/results.json`. The stream
  sent the new results, but the page still explained them with the rules
  and paths from `up`; 0038 left this gap as #99.
- 0038 already lets the stream re-send the view, and sends `view` before
  `results` so done never arrives before its results. A page run rebuilds
  the view from the project it loaded; a terminal run returns no view to
  `up`.
- The page must never explain new results with old rules
  ([0001](0001-truth-over-mocks.md)): the view and the results have to
  describe the same project load.

## Decision

- **`ui.Options.RefreshView`** is a callback that reloads the project from
  disk and rebuilds the view through the shared `suiteView` path (load,
  headscale lowering, `buildSuite`, `NewView.WithSuite`, profiles). `up`
  passes it in `cmd/tailsuite/uiserve.go`; `internal/ui` still imports
  neither Docker nor the engine.
- **The server watches results file writes, not just its bytes.** Each
  read of `.tailsuite/results.json` carries a version from its mtime, size
  and hash. When a version the current view wasn't built for appears, the
  server calls `RefreshView` once before sending either event. The view
  is sent before the results. The 500 ms poll still catches terminal runs,
  and a connect or reload with unseen results refreshes before its first
  `view`.
- **A page run keeps its own view.** `RunFunc` returns the view built from
  the project it loaded together with the version of the results write it
  saved; the server associates the view with that carried version rather
  than re-reading `results.json` later, so an overlapping terminal run
  can't relabel the view and the stream doesn't rebuild it from disk or
  disagree with the policy the run applied.
- **A suite that can't be planned is a view problem, not a failure.** The
  same `suiteView` path puts problems in `view.problems`; the page stays
  up and still receives the results.
- **A project that can't be loaded holds the new results back.** The
  server keeps the last good view, doesn't send the new results, and
  retries on later polls until the rebuild succeeds. The stream stays
  open; once it succeeds, it sends the refreshed view and then the
  results.
- **No new files are watched and no state is written.** A policy edit
  alone doesn't redraw the page; the next run that writes results does.
  No lab, engine, permission, secret, CSP or session check changes.

## Why

- **Refreshing on the results write** matches the moment the page has
  something new to explain, and costs one project load and suite plan per
  run.
- **The view goes first** because the page merges results into the view;
  sending results first would explain them with the old rules.
- **Calling the CLI's own view builder** keeps the page's rules, paths,
  planned tests and profiles identical to what `up` and page runs show.

## Evidence (2026-12-21)

- `internal/ui` tests cover a terminal results write rebuilding and
  sending the view before results, a reload doing the same on connect, a
  rewritten identical results file still refreshing, one rebuild per
  write across polls and tabs, a failed rebuild holding results back
  until the next pass, a page run whose saved write is overwritten by a
  terminal run before the server records its view keeping the view on
  the page write's version and refreshing for the terminal results, and
  a stale refresh waiter not pairing old results with a newer view or
  rebuilding twice.
- `cmd/tailsuite` tests cover the refresher rebuilding the view from an
  edited policy (rules and paths), a broken suite surfacing as problems
  while results still flow, a broken policy returning an error, and the
  saved results version naming its own write even after another write
  replaces the file; the integration test checks the view after a
  terminal test on an edited policy.

## Given up

- **A policy edit alone doesn't update the page.** It waits for a run
  that writes results, so no watcher or platform-specific file-event code
  is added.
- **An unloadable project pauses new results on the page.** The stream
  shows the last good results until the project loads again instead of
  explaining new results with stale rules.
- **Each new results write costs one project load and suite plan in
  `up`.** It runs on the stream's poll, not a background scanner.
