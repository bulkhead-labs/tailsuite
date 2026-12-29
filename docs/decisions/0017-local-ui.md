# 0017: The local UI

Status: **accepted** (2026-10-25). Settles #19. The maintainer settled
what users see on 2026-10-25. The stack and the safety measures are this
record's. Its map-first screen and Cytoscape.js in the stack are amended
by [0036](0036-intents-first-verdict-and-map.md). Amended by
[0038](0038-page-runs.md): the page may also start and stop runs of the
project's own suite on the lab `up` holds; it still can't edit a project
file, start or stop a lab, deploy, or reach a real tailnet. Amended by
[0041](0041-status-page-plan-tests.md): "no Node" is narrowed to the local
UI and the release; the CI/dev shell has Node as the status page's test
runner only.

## Context

- **The plan's principle:** "a picture first; live results stream in
  behind it". A lab takes seconds to start, and real traffic a moment
  more.
- **#11's requirements:**
  - `tailsuite up` serves the UI from the binary;
  - it shows the nodes, the paths and results as they stream in;
  - it works offline, in light and dark, and at phone width.
- **The UI shows a map of someone's tailnet**, so it has to be as private
  as the policy itself. Later it will also take a pasted OAuth client
  ([0007](0007-read-only-by-default.md)) and edits (#34).

## Decision

### What users see

- **The first screen is a map of the lab.**
  - The devices and paths are drawn from the policy at once, labelled
    unverified.
  - Each path turns solid as real traffic proves it, allowed or blocked as
    expected.
  - The test list sits beside the map, filling in PASS, FAIL, UNKNOWN or
    REFUSED.
  - M2 adds the headline ([0050](0050-the-headline.md)) and the full map
    of who can reach what (#142).
- **`tailsuite up` opens the browser.**
  - It doesn't when the `CI` environment variable is set, or with
    `--no-browser`.
  - It always prints the link.
  - It opens the browser on a local redirect file, mode 0600, in the
    user's runtime directory, so the secret never appears on a command
    line. Jupyter Server does the same by default.
  - Some browsers can't read that file. Jupyter's docs name WSL and
    Chromebooks, and sandboxed browsers may be affected too. If the page
    hasn't traded its secret within a few seconds, `tailsuite up` prints
    the link and says why. `--no-redirect-file` opens the browser on the
    link directly. Both are covered by the race under Given up.

  **Built and amended by [0031](0031-the-local-ui-built.md):** `up` prints the
  link only when the browser can't be used or hasn't traded it.

- **The UI is read-only in M1.** Editing the policy arrives with #34 (M6),
  behind 0007's gates.

### Keeping it private

Browsers don't separate cookies by port, and treat every port on
`127.0.0.1` as the same site. So no cookie can keep other local listeners
out, and the UI doesn't use one.

- **Localhost only:** served on `127.0.0.1` and `::1`, on a random free
  port.
- **A one-time link, then a secret per session:**
  - The link carries a random secret in its `#fragment`, which browsers
    never send to a server or put in logs.
  - **On first load, the page trades it**, in one POST, for a session
    secret. From then on the server refuses the link's secret. A copy of
    the link is then useless, whether it's in a terminal or in the
    browser's history.
  - The page keeps the session secret in `sessionStorage`, which is per
    port and per tab, so a reload keeps working. After the trade, the page
    drops the fragment from the address bar (`history.replaceState`). On a
    reload, it uses the stored session secret instead of trading again.
  - **Every data, stream and POST request** carries the session secret as
    a header, and the server refuses any without it.
  - **The trade is the one exception.** It carries the link's secret
    instead, and still has to pass the Origin check.
  - **A used link traded again within its unused lifetime** (a few
    minutes) ends the session the first trade made, and the page asks for
    a fresh link. After that, a used link is refused and changes nothing.
  - **The page's shell and its embedded scripts and styles hold no tailnet
    data**, so they're served without the secret. A navigation can't carry
    a custom header.
  - Results stream through `fetch`, which can send that header.
    `EventSource` can't.
- **Origin checks:** every data, stream and POST request must carry the
  UI's own `Origin`, or
  `Sec-Fetch-Site: same-origin`, so a page served from another local port
  can't drive it.
- **Host checks:** the server refuses any `Host` header other than the
  localhost names, which defeats DNS rebinding.
- **An unused link expires** after a few minutes, and a used one is dead
  at once. `tailsuite up` prints a fresh one whenever asked.
- **A strict Content-Security-Policy**, sent as a header:
  - `default-src 'self'`, with no inline scripts;
  - `connect-src 'self'`;
  - `frame-ancestors 'none'`, `base-uri 'none'` and `form-action 'self'`.

### The stack

- **No build step and no Node:**
  - Preact (MIT) and htm (Apache-2.0) as vendored ES modules;
  - Cytoscape.js (MIT) for the map.
- **Vendoring rewrites bare imports to relative paths.** Preact's hooks
  and htm import `preact` by name. With relative paths, no import map is
  needed, and an import map would be an inline script the CSP forbids.
- **Pinned and embedded:**
  - vendored at exact versions under the two-week rule;
  - each file's SHA-256 recorded at vendoring and checked by a unit test;
  - embedded with `go:embed`, so a release's signature covers them.

  That's the status page's approach ([0012](0012-status-page-hosting.md)),
  checked at build time rather than through SRI in the browser.
- **If a later dependency needs bundling**, such as a code editor for #34,
  esbuild runs from Go at generate time. esbuild is written in Go, so
  there's still no Node toolchain.
- **Results stream as Server-Sent Events**, read with `fetch`. Actions,
  such as re-running a test, are plain POST requests.
- **The UI reads the same JSON results as `tailsuite test --json`**
  ([0015](0015-test-file-labels-profiles.md)), so the CLI, CI and the UI
  can't disagree.
- **A Playwright smoke test covers it** (#11).

## Why

- **The map first** makes the first minute show what the product does. A
  results list alone looks like a CI log.
- **Opening the browser** removes a step from that first minute, and the
  CI rule keeps it out of pipelines.
- **A one-time link, a header secret, and the Origin and Host checks**
  keep the map from other local users and from web pages, even ones served
  from another localhost port. A cookie couldn't do that, and a
  long-lived link would leak through command lines and history.
- **No build step** keeps the toolchain Go-only, and the release free of a
  second ecosystem. It's the approach the status page already proved.
- **Preact and htm** give later views (the matrix, the diff, the editor) a
  component model for a few kilobytes. **Cytoscape.js** handles graphs
  from three devices up to thousands, with built-in layouts.
- **Server-Sent Events** fit a one-way stream of results.

## Evidence (checked 2026-10-25, npm registry)

| Library | Latest | Licence | Pinnable today (two weeks old) |
|---|---|---|---|
| preact | 11.0.2 (2026-10-23) | MIT | 11.0.1 (2026-10-08); 11.0.0 was released 2026-09-30 |
| htm | 3.1.1 (2022-04-26) | Apache-2.0 | 3.1.1 |
| cytoscape | 3.34.4 (2026-10-15) | MIT | 3.34.3 (2026-09-07) |

#11 pins the exact versions when it's built.

**Jupyter Server's `use_redirect_file`**, on by default, opens the browser
on a redirect file so that the launch token isn't visible to other users
(`jupyter_server/serverapp.py`, checked 2026-10-25).

## Alternatives

- **A session cookie.** It isn't separated by port, so any other localhost
  listener would receive it.
- **An inline import map**, allowed by hash in the CSP. It works, but
  rewriting the imports removes the inline script altogether.
- **React or Svelte with a Node build.** The larger ecosystem, but Node
  joins the toolchain, CI and the release.
- **Plain JavaScript.** No dependency, but each later view would rebuild a
  component model by hand.
- **Server-rendered HTML with htmx.** Simple, but a live graph fits it
  poorly.
- **React Flow**, which needs React, **or D3**, which is lower-level and
  more code for the same map.
- **WebSockets.** Two-way, but nothing needs pushing from the browser
  beyond plain requests.
- **Printing the link only.** One more step in the first minute.

## Given up

- **Preact's 11.x line is new** (11.0.0 on 2026-09-30). 11.0.1 already
  passes the two-week rule.
- **A new browser tab needs a fresh link.** `sessionStorage` isn't shared
  between tabs.
- **A race of a few seconds, when the link is printed or passed
  directly.** This happens with `--no-browser`, with
  `--no-redirect-file`, when the browser can't read the redirect file, or
  when someone copies the printed link.
  - A local user who reads it from the terminal before the page loads
    could trade it first, and see the map until the real page loads.
  - The real page's trade then ends that user's session, and the page asks
    for a fresh link.
  - The browser `tailsuite up` opens never exposes the link, because it
    gets a redirect file.
- **Until esbuild is wired, only libraries that ship ES modules** can be
  used, and vendoring has to rewrite their imports.
- **Vendored libraries are updated by hand**, as on the status page.
