# 0047: The tap token from a GitHub App through Actions OIDC workload federation

Status: **accepted** (2026-12-23). Amends
[0013](0013-ci-trust-model.md) and [0045](0045-release-pipeline.md). Built
in #119 (PR #120).

## Context

- 0045 gave the release job a long-lived `HOMEBREW_TAP_TOKEN` in the
  `release` environment. A PAT belongs to a person or the agent account, so
  either the agent has write on the tap (it temporarily does, the
  maintainer's call) or the maintainer's personal token is stored for a bot
  to use; rotating it breaks releases.
- On 2026-12-18 GitHub added workload federation for GitHub Apps (public
  preview): a private App owned by the organization has a policy naming one
  repository, one workflow file, one branch/ref and event type. A matching
  workflow uses `actions/create-github-app-token` v3.5.0 or later with
  `client-id` and no `private-key`; the action exchanges the run's OIDC
  token (`id-token: write`) for an installation access token that expires
  after an hour and is revoked when the job ends.
- **GHCR still needs a classic PAT.** GitHub Packages supports only legacy
  personal access tokens (or the workflow's own `GITHUB_TOKEN` for a package
  linked to the workflow's repository). Linking the package to this
  repository would give every branch workflow with `packages: write` access
  to it, which 0013 and 0045 reject.

## Decision

1. **A private, org-owned GitHub App** (the "tailsuite release" App),
   installed only on `bulkhead-labs/homebrew-tap-tailsuite`, with Contents:
   Read and write and no other permission. Its **workload federation
   policy** names repository `bulkhead-labs/tailsuite`, workflow file
   `.github/workflows/release.yml`, the `v*` tag ref and the `push` event.
   No other workflow can mint a tap token.
2. `release.yml`'s release job mints the token in one step before Preflight:
   `actions/create-github-app-token` pinned to
   `acaece7d8da19e4b5d04e168913c70a76932682e` (v3.5.0), `client-id` as a
   literal (it is public), no private key, `repositories:
   bulkhead-labs/homebrew-tap-tailsuite`, `permission-contents: write`. Its
   output is passed as `HOMEBREW_TAP_TOKEN` to the Preflight and Publish
   steps, so the scripts are unchanged.
3. **No `HOMEBREW_TAP_TOKEN` secret** in the `release` environment; it is
   deleted. **`GHCR_TOKEN` stays** a classic PAT in `release`: owned by the
   account that pushes tags (the maintainer, because the preflight logs in
   as `github.actor`), with only `write:packages`, created from
   `https://github.com/settings/tokens/new?scopes=write:packages` (the UI
   adds `repo` otherwise). Rotate it on a schedule.

## Given up

- **Public preview.** The action inputs and policy form may change. The
  fallback is the App private key in `release` (one secret, no rotation
  chore) or a fine-grained PAT; both are one step back.
- **One more moving part at the first release.** The App, its installation
  and its policy live in the GitHub UI, not in the repo, and are untested
  until the first tag; preflight and the run will show any mismatch.
- **The client ID is in the workflow.** It is not a secret; the App must be
  private and owned by the organization (a preview restriction).
- **`id-token: write` now also mints the tap token.** The release job
  already holds it for cosign; the policy limits it to `release.yml` on a
  `v*` tag. The agent's `Actions: write` can edit workflows and the OIDC
  subject template, so 0013's rule that the agent has no write on the tap
  and the package remains the boundary; the agent's current write on the
  tap repo is temporary.
- **GHCR keeps a long-lived PAT** until GitHub supports Apps or fine-grained
  tokens for Packages. It is narrow (`write:packages` only) and personal.

## Sources (checked 2026-12-23)

- [GitHub Apps now trust Actions workflows as credentials](https://blog.github.com/changelog/2026-12-18-github-apps-now-trust-actions-workflows-as-credentials):
  public preview, policy fields, `actions/create-github-app-token` v3.5.0,
  `client-id` without `private-key`, up to 10 policies.
- [actions/create-github-app-token README, v3.5.0](https://github.com/actions/create-github-app-token/tree/v3.5.0#create-a-token-using-github-actions-oidc):
  the OIDC inputs and the 1-hour, job-revoked installation token.
- [Working with the Container registry](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry):
  GitHub Packages authenticates with a classic PAT (or `GITHUB_TOKEN` for a
  package linked to the workflow's repository); the `write:packages` scopes
  URL that avoids `repo`.
