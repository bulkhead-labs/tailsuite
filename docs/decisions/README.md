# Decisions

One record per choice with trade-offs: the context, the decision, the
evidence, and what is given up. A record is changed only by a new record
that supersedes it. New records take the next number; add them to this
table in the same PR.

| # | Decision | Status |
|---|---|---|
| [0001](0001-truth-over-mocks.md) | Truth over mocks: real traffic, four results, positive controls | Accepted 2026-10-23; amended by 0056 |
| [0002](0002-two-engines.md) | Two engines from M1: headscale and Tailscale throwaway tailnets | Accepted 2026-10-23; refined by 0016 |
| [0003](0003-docker-one-container-per-node.md) | Docker, one container per node, kernel TUN, TLS in the lab | Accepted 2026-10-23; refined by 0016; amended by 0019 |
| [0004](0004-opentofu-owns-config.md) | OpenTofu owns the tailnet config; tailsuite owns the machines | Accepted 2026-10-24; amended by 0014; built in 0032 |
| [0005](0005-go-single-binary-nix.md) | Go, one signed binary, Nix for development | Accepted 2026-10-24; amended by 0045 |
| [0006](0006-apache-2-dco-open-core.md) | Apache-2.0, DCO sign-off, open core later | Accepted 2026-10-24; amended by 0024 |
| [0007](0007-read-only-by-default.md) | Read-only by default; earn each permission; local first | Accepted 2026-10-24 |
| [0008](0008-tests-and-pr-flow.md) | Test tiers, draft PRs, the user-journey suite | Accepted 2026-10-24 |
| [0009](0009-os-mimicry.md) | macOS and Windows mimicked; real only for verify runs | Accepted 2026-10-24 |
| [0010](0010-public-tracking-in-issues.md) | All work tracked in public GitHub issues | Accepted 2026-10-24 |
| [0011](0011-name-tailsuite.md) | The name is tailsuite | Accepted 2026-10-24 |
| [0012](0012-status-page-hosting.md) | The status page: GitHub Pages from `docs/`, no build | Accepted 2026-10-24; context amended by 0013; amended by 0041 |
| [0013](0013-ci-trust-model.md) | Agents write CI; nothing merges or ships without the maintainer | Accepted 2026-10-24; settings in place (#39); amended by 0037, 0045 and 0047 |
| [0014](0014-tailnet-model-and-project-layout.md) | The tailnet model, and which project file owns each fact | Accepted 2026-10-24; `lab.yaml` sketch refined by 0015 and 0016; allow-list amended by 0032; amended by 0044 |
| [0015](0015-test-file-labels-profiles.md) | The test file, labels and profiles | Accepted 2026-10-25; amended by 0049, 0053 and 0056 |
| [0016](0016-engine-interface-capabilities.md) | The engine interface and the capability matrix | Accepted 2026-10-25; amended by 0021, 0025, 0043, 0048, 0053, 0055 and 0056 |
| [0017](0017-local-ui.md) | The local UI: the map first, localhost only, no build step | Accepted 2026-10-25; built and amended by 0031; amended by 0036, 0038 and 0041 |
| [0018](0018-go-toolchain-flake-ci.md) | The Go toolchain, the flake, and CI for lint and unit tests | Accepted 2026-10-25; amended by 0024; extended by 0040; amended by 0041 and 0045; updated 2026-12-29 (every build tag is vetted) |
| [0019](0019-docker-sandbox.md) | The Docker sandbox, and agents controlled through it | Accepted 2026-10-25; amended by 0030, 0042 and 0043 |
| [0020](0020-node-agent.md) | The node agent: it lives with the node, and sessions come and go | Accepted 2026-10-25; amended by 0030 and 0049 |
| [0021](0021-empty-grants-and-the-marker-on-tailscale.md) | An empty `grants` section denies everything, and the marker holds on Tailscale | Accepted 2026-10-25; amended by 0043 |
| [0022](0022-reading-a-project.md) | Reading a project: the policy's edge cases, and strict project files | Accepted 2026-10-25; amended by 0049 and 0056 |
| [0023](0023-subagents-on-opus.md) | Subagents run on Opus, with the effort set by the work | Accepted 2026-10-26; amended by 0028 |
| [0024](0024-merge-commits.md) | Pull requests merge with merge commits, not squash | Accepted 2026-10-26; amended by 0029 |
| [0025](0025-headscale-engine.md) | The headscale engine: its lab, its copy of the policy, and readiness | Accepted 2026-10-26; amended by 0048, 0055 and 0056 |
| [0026](0026-test-runner.md) | The test runner: reading traffic into results | Accepted 2026-10-26; amended by 0048, 0049, 0053 and 0056 |
| [0027](0027-embedded-agent.md) | The tailsuite binary carries the node agent | Accepted 2026-10-26; built into releases by 0045 |
| [0028](0028-review-tiers.md) | Reviews are sized to the PR | Accepted 2026-10-26 |
| [0029](0029-stacked-prs-need-reapproval.md) | A stacked pull request needs a fresh approval once the one below merges | Accepted 2026-10-26; amended by 0037 |
| [0030](0030-the-cli.md) | The CLI, and how its commands share a lab | Accepted 2026-10-26; amended by 0033, 0032, 0038, 0043, 0044, 0048 and 0051; updated 2026-12-27 (the `wide-open` template) |
| [0031](0031-the-local-ui-built.md) | The local UI, as built | Accepted 2026-10-26; amended by 0035, 0036, 0038, 0041 and 0056 |
| [0032](0032-the-opentofu-module.md) | The OpenTofu module, the allow-list, and the run directory | Accepted 2026-10-26; amended by 0043, 0044 and 0045 |
| [0033](0033-up-start-and-stop-options.md) | How `up` starts and stops: detach, clean, and lab.yaml's defaults | Accepted 2026-10-26 |
| [0034](0034-token-economy.md) | Lean agent sessions: one per issue, short prompts and replies | Accepted 2026-10-26 |
| [0035](0035-map-lines-rules-and-lock.md) | The map: one line per direction, rules in words, locked by default | Accepted 2026-11-08; amended in part by 0036, and by 0056 |
| [0036](0036-intents-first-verdict-and-map.md) | The first screen is intents, not a map: verdict first, rows match chips, no Cytoscape | Accepted 2026-12-20; amended by 0038, 0049, 0050 and 0056 |
| [0037](0037-standing-merge-approval.md) | Standing merge approval: the agent merges reviewed PRs through a ruleset bypass | Accepted 2026-12-21 |
| [0038](0038-page-runs.md) | The page runs the tests on the lab that's up: one at a time, through the CLI's own path | Accepted 2026-12-21; amends 0017, 0030, 0031 and 0036; amended by 0039 and 0043 |
| [0039](0039-view-refresh-on-results.md) | The page's view follows the project after a terminal test | Accepted 2026-12-21; amends 0038 |
| [0040](0040-dco-check-in-ci.md) | DCO sign-off checked in CI on pull requests | Accepted 2026-12-21; adds to 0018 |
| [0041](0041-status-page-plan-tests.md) | Status page plan logic in `plan.js`, unit-tested with Node in CI | Accepted 2026-12-21; amends 0012, 0017, 0018 and 0031 |
| [0042](0042-sandbox-isolated-gateway.md) | Isolated lab networks from the host gateway on Docker 28+, with a warning on older engines | Accepted 2026-12-21; amends 0019 |
| [0043](0043-tailscale-engine-and-cleanup.md) | The Tailscale throwaway-tailnet engine and its cleanup job | Accepted 2026-12-21; amends 0016, 0021, 0030, 0032 and 0038; amended by 0048, 0055 and 0056 |
| [0044](0044-tofu-export-and-roundtrip.md) | Exporting tofu and the round-trip check | Accepted 2026-12-21; amends 0014, 0030 and 0032; updated 2026-12-29 (what ran on real Tailscale) |
| [0045](0045-release-pipeline.md) | The release pipeline: GoReleaser, a helper, install script, formula, container, signatures and verification | Accepted 2026-12-22; amends 0005, 0013, 0018, 0027 and 0032; amended by 0047 and 0052 |
| [0046](0046-journey-suite-and-ci-triggers.md) | The user-journey suite, its CI triggers, sanitized fixtures, quarantine and the bare-grants compiled-filter check | Accepted 2026-12-22; amends 0043 and 0044; builds on 0001, 0008, 0013, 0018, 0021, 0045; updated 2026-12-27 (the `wide-open` and diff steps); amended by 0052 and 0055 |
| [0047](0047-github-app-tap-token.md) | The tap token from a GitHub App, its private key in `release`; GHCR stays a classic PAT | Accepted 2026-12-23; revised 2026-12-25; amends 0013 and 0045 |
| [0048](0048-matrix-run.md) | The matrix run: every device pair on every declared port, and what open and closed mean | Accepted 2026-12-27; amends 0016, 0025, 0026, 0030 and 0043; amended by 0049, 0051, 0053 and 0056 |
| [0049](0049-udp-and-icmp-probes.md) | UDP and ICMP probes: what an answer and a silence prove, and a probe that stays on the tailnet | Accepted 2026-12-27; amends 0015, 0020, 0022, 0026, 0036 and 0048; amended by 0056 |
| [0050](0050-the-headline.md) | The headline: open paths counted from the matrix, admin ports, and whether the policy is allow-all | Accepted 2026-12-27; amends 0036; amended by 0053, 0055 and 0056 |
| [0051](0051-the-diff.md) | The diff: which paths a change opens or closes, from two proven matrices | Accepted 2026-12-27; amends 0030 and 0048; amended by 0052 and 0053 |
| [0052](0052-the-github-action.md) | The GitHub Action: the tests and the diff on a pull request, from one verified release | Accepted 2026-12-27; amends 0030, 0045, 0046 and 0051; amended by 0053 |
| [0053](0053-the-baseline-pack.md) | The baseline pack: admin ports, wildcard sources and Funnel, checked after the tests, with stand-in listeners | Accepted 2026-12-27; amends 0015, 0016, 0026, 0048, 0050, 0051 and 0052; settles what 0015 left open; amended by 0056 |
| [0054](0054-the-matrix-on-the-page.md) | The reachability matrix on the page: states, no-table cases, picking a cell | Accepted 2026-12-28; amends 0031 and 0036; points 0050 at it; amended by 0055 and 0056 |
| [0055](0055-port-and-protocol-forms.md) | Ports and protocols: every documented form, what each engine does with it, and what refuses a run | Accepted 2026-12-28; amends 0016, 0025, 0043, 0046, 0050, 0054 and 0056 |
| [0056](0056-names-in-rules.md) | Names in rules: a closed list of what's read, and REFUSED for the rest | Accepted 2026-12-28; amends 0001, 0015, 0016, 0022, 0025, 0026, 0031, 0035, 0036, 0043, 0048, 0049, 0050, 0053 and 0054; amended by 0055 |
