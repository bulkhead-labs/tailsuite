# 0041: The status page's plan logic is pure and unit-tested with Node in CI

Status: **accepted** (2026-12-21). Settles #30. Amends
[0012](0012-status-page-hosting.md): the parsing and disagreement checks
now have automated tests, and live in a separate pure script. Amends
[0017](0017-local-ui.md) and [0031](0031-the-local-ui-built.md): their
"no Node toolchain" claim is narrowed to the local UI and the release;
the CI/dev shell has Node as a test runner only. Adds a step to the CI in
[0018](0018-go-toolchain-flake-ci.md) and extends its `ci` shell.

## Context

- `docs/assets/app.js` decided what the status page says about the plan:
  `readPlan` parsed `docs/plan.md` and `disagrees` compared a milestone
  with GitHub. #30 asked for tests covering a wrapped current-milestone
  line, every disagreement rule, a milestone on only one side, a current
  milestone that isn't the lowest not done, and a status annotated after
  Done, running in CI once #1 existed. They had only been checked by hand
  in Chromium ([0012](0012-status-page-hosting.md)).
- [0017](0017-local-ui.md) and [0031](0031-the-local-ui-built.md) kept
  Node out of the repository and toolchain so the local UI, CI and release
  need no second ecosystem. The status page is plain browser JavaScript
  with no build step (0012), and its CSP is `script-src 'self'` only.
- CI's "Lint and unit" job runs through the `ci` shell from
  [0018](0018-go-toolchain-flake-ci.md).

## Decision

- **The pure plan logic moves to `docs/assets/plan.js`.** It is a classic
  IIFE script with no imports, eval or build step. It publishes
  `window.TailsuitePlan` (and `module.exports` when Node requires it) with
  `readPlan`, `isDone`, `disagrees`, `expectedCurrent`, `currentProblem`,
  `onlyInPlan`, `milestoneId`, `idNum` and `flag`.
- **`docs/index.html` loads `assets/plan.js` with `defer` before
  `assets/app.js`.** The CSP stays `script-src 'self'`; no inline script
  and no new origin. `app.js` keeps rendering, fallback, startup and the
  GitHub API calls, and uses `TailsuitePlan` instead of duplicating the
  logic. Its DOM-mutating `checkCurrent` now asks the pure
  `currentProblem` for the message and appends the flag only when there is
  one; plan-only milestones come from `onlyInPlan`, and milestone ids from
  `milestoneId`. Behaviour is unchanged.
- **The tests are `tests/statuspage/plan.test.cjs`.** They use Node's
  built-in `node:test` and `node:assert`, require `docs/assets/plan.js`,
  and need no browser, package.json, npm install or build. They cover:
  - a wrapped current-milestone line (synthetic), plus generic parsing
    invariants on the real `docs/plan.md` so plan updates don't break
    the test;
  - each `disagrees` rule, agreement, precedence and case;
  - a milestone on only one side: GitHub-only through `disagrees`, and
    plan-only through `onlyInPlan` in numeric order (M2 before M10);
  - a current milestone that isn't the lowest not done, through
    `expectedCurrent` (numeric order, all done, annotated done, missing
    and blank status) and `currentProblem`'s exact message;
  - a status annotated after Done (`Done (date)`, `DONE`, `Not done`,
    `Done-ish`) across `isDone`, `disagrees` and `expectedCurrent`;
  - an empty or malformed plan (`readPlan("")`, missing lines, malformed
    rows);
  - `docs/index.html` loading `plan.js` before `app.js` under the
    self-only CSP, `app.js` using `TailsuitePlan` rather than duplicating
    the pure functions, and `plan.js` being a classic script.
- **Node is a CI-shell test runner only.**
  - `flake.nix` adds `nodejs` to `ciTools` only. It is not in
    `packages.tailsuite`, the release binary or the status page; there is
    no package.json, npm install or build step. The `ci` and `default`
    shells share `ciTools`, so the dev shell gets the same test runner.
  - `flake.lock` stays as it is: its pinned nixpkgs already provides
    `nodejs` (Node 24, checked 2026-12-21).
- **CI runs the tests in "Lint and unit".** `.github/workflows/ci.yml`
  adds a `Status page tests` step:
  `nix develop .#ci --command node --test tests/statuspage/plan.test.cjs`.
  It adds no action, secret, environment or permission, and follows 0013
  and 0018.

  **Amended by [0057](0057-docs-two-prs-can-change.md):** the step runs
  `tests/statuspage/*.test.cjs`. The second file, `layout.test.cjs`, tests the
  docs' layout and needs `git`.

## Why

- **Pure functions can be tested without a browser**, a new Go
  dependency or a headless browser tier. The built-in Node test runner
  needs no packages or lockfile, so the repository still has no JS
  dependency tree.
- **A separate classic script keeps the page's CSP and no-build setup**
  and makes the boundary between plan logic and DOM rendering explicit.
  `app.js` still runs under `script-src 'self'` with `defer`.
- **Only the shell and CI's "Lint and unit" gain Node**, so the product,
  release artifacts and GitHub Pages stay Node-free, narrowing 0017 and
  0031 rather than abandoning them.

## Evidence (checked 2026-12-21)

- **Local Node 26.15.1:** `node --test tests/statuspage/plan.test.cjs`
  passed all 24 tests. `node --check` parsed `plan.js` and `app.js`. The
  tests use only APIs stable in Node 18+ (`node:test`, `node:assert`,
  CommonJS); CI names the test file explicitly because Node 24 does not
  discover a directory argument the way Node 26 does.
- **Pinned nixpkgs:** `flake.lock` locks nixpkgs rev
  `c555305170f8bdcc9d420912c04cdf3d6d61d08c` (bumped in #50); its
  `pkgs/top-level/all-packages.nix` sets `nodejs = nodejs_24`. CI verifies
  the pinned shell's Node 24 run; the local run above used Node 26.15.1.
- **Workflow:** `ci.yml` still declares `permissions: contents: read`, no
  secrets, the same pinned actions and the same `Lint and unit` job; the
  new step uses the existing `ci` shell through `nix develop`.
- **No product or Pages change:** `packages.tailsuite` and
  `docs/index.html`'s origins and CSP stay as they were; `plan.js` is
  served as a static file beside `app.js`.

## Alternatives

- **Run the JS inside Go** (Goja or another interpreter). Adds a Go
  dependency and a second execution model to keep in step.
- **Playwright or a browser smoke test for the logic.** Heavier and needs
  a browser image; the page's DOM wiring stays on the manual Chromium
  check and script-order assertions, while the pure rules get fast unit
  tests.
- **Reimplement the checks in Go or Python.** Two copies of rules the
  page owns would drift.
- **Keep the logic in `app.js` and evaluate it with a hand-rolled
  parser.** Fragile and more code than the pure script it tests.
- **npm, a package.json and a JS test framework.** Adds a JS dependency
  tree and lockfile for no capability over `node:test`.

## Given up

- **Node joins the dev/CI shell** (not the product or release), with its
  version following the nixpkgs lock.
- **The tests cover the pure logic, not DOM rendering.** The script order,
  CSP and `app.js`'s use of `TailsuitePlan` are asserted in Node; the
  rendered page is still checked by hand in Chromium (0012).
- **`isDone`'s `/^done\b/` rule treats `Done-ish` as done.** The tests
  record that existing behaviour rather than changing the page's meaning
  in a test-only PR.
