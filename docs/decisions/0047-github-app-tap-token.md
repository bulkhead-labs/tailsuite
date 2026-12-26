# 0047: The tap token from a GitHub App, its private key in `release`

Status: **accepted** (2026-12-23); **revised 2026-12-25** before the first
release. Amends [0013](0013-ci-trust-model.md) and
[0045](0045-release-pipeline.md). Built in #119 (PR #120).

## Context

- 0045 gave the release job a long-lived `HOMEBREW_TAP_TOKEN` in the
  `release` environment. A PAT belongs to a person or the agent account, so
  either the agent has write on the tap or the maintainer's personal token
  is stored for a bot to use; rotating it breaks releases.
- On 2026-12-18 GitHub added workload federation for GitHub Apps (public
  preview): a private, org-owned App has a policy naming one repository,
  one workflow file, one branch and one event; a matching workflow exchanges
  its OIDC token (`id-token: write`) for an installation access token that
  expires after an hour and is revoked when the job ends.
- **The preview policy form only accepts a branch** (checked 2026-12-25).
  `release.yml` runs only on tag pushes (`refs/tags/vX.Y.Z`), whose `ref`
  claim can never match a branch, and custom claims only narrow a policy.
  So no workload federation policy can cover the tag release without
  changing the tag-only trigger that 0013 requires.
- **GHCR still needs a classic PAT.** GitHub Packages supports only legacy
  personal access tokens (or the workflow's own `GITHUB_TOKEN` for a package
  linked to the workflow's repository). Linking the package to this
  repository would give every branch workflow with `packages: write` access
  to it, which 0013 and 0045 reject.

## Decision

1. **A private, org-owned GitHub App** (`tailsuite-release`, App ID
   `6393185`), installed only on `bulkhead-labs/homebrew-tap-tailsuite`,
   with Contents: Read and write and no other permission. Its **private
   key** is stored only as `TAILSUITE_RELEASE_APP_PRIVATE_KEY` in the
   `release` environment; no workload federation policy is used.
2. `release.yml`'s release job mints the token in one step before Preflight
   with `actions/create-github-app-token` pinned to
   `f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc` (v3.4.0, published
   2026-11-18; the `app-id`/`private-key` path, not OIDC federation):
   `app-id` as a
   literal (it is public; v3.4.0 still accepts it with a deprecation
   warning in favour of `client-id`), `private-key` from the release
   secret, `repositories: bulkhead-labs/homebrew-tap-tailsuite` and
   `permission-contents: write`. Its output is passed as
   `HOMEBREW_TAP_TOKEN` to the Preflight and Publish steps. Preflight
   checks that the minted token can access exactly
   `bulkhead-labs/homebrew-tap-tailsuite` (`installation/repositories`
   lists the minted token's repos because the mint step's `repositories:`
   input limits it to the tap; no relying on `.permissions.push`), relies
   on the mint step's `permission-contents: write` for write access, and
   fails if the mint step produced no token. The token is short-lived and
   revoked when the job ends.
3. **No `HOMEBREW_TAP_TOKEN` secret** in the `release` environment; it is
   deleted. **`GHCR_TOKEN` stays** a classic PAT in `release`: owned by the
   account that pushes tags (the maintainer, because the preflight logs in
   as `github.actor`), with only `write:packages`, created from
   `https://github.com/settings/tokens/new?scopes=write:packages` (the UI
   adds `repo` otherwise). Rotate it on a schedule.
4. **App private keys do not expire.** Rotate the key at least every 90
   days, and immediately if it may have been exposed: generate a new key
   on the App, store it as `TAILSUITE_RELEASE_APP_PRIVATE_KEY` in
   `release`, and delete the old key. Deleting the installation or the App
   revokes the tap access.

## Given up

- **One stored App private key** instead of a federated credential until
  the preview accepts tag refs. The key does not expire and can push
  commits to the tap (Contents write only) while it is installed; rotation
  is manual, like a PAT, so it must be rotated at least every 90 days and
  immediately if exposed. If workload federation later accepts ref
  patterns, the policy can replace the key without changing the scripts.
- **The App ID is in the workflow.** It is not a secret; the App must be
  private and owned by the organization (a preview restriction for
  federation; the App itself is private either way).
- **One more moving part at the first release.** The App and its
  installation live in the GitHub UI, not in the repo; it was proven on
  v0.1.0 (2026-12-26): the App token was minted in the release run and the
  formula push and verify job passed.
- **GHCR keeps a long-lived PAT** until GitHub supports Apps or fine-grained
  tokens for Packages. It is narrow (`write:packages` only) and personal.

## Sources (checked 2026-12-25)

- [GitHub Apps now trust Actions workflows as credentials](https://blog.github.com/changelog/2026-12-18-github-apps-now-trust-actions-workflows-as-credentials):
  public preview, policy fields, private, org-owned Apps. Rejected context:
  the preview only matches branch refs, so it cannot cover a tag trigger.
- [Creating a workload federation policy for a GitHub App](https://docs.github.com/apps/creating-github-apps/registering-a-github-app/creating-a-workload-federation-policy-for-a-github-app):
  the policy matches one repository, one workflow file and one branch
  against the `ref` claim, and all conditions must match.
- [actions/create-github-app-token README, v3.4.0](https://github.com/actions/create-github-app-token/tree/v3.4.0):
  the `app-id` + `private-key` inputs and the 1-hour, job-revoked
  installation token; pinned at commit
  `f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc` (published 2026-11-18).
- [List repositories accessible to the app installation](https://docs.github.com/en/rest/apps/installations#list-repositories-accessible-to-the-app-installation):
  the `installation/repositories` endpoint Preflight uses to confirm the
  minted token can access exactly the tap repo (the mint step's
  `repositories` input limits it).
- [Working with the Container registry](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry):
  GitHub Packages authenticates with a classic PAT (or `GITHUB_TOKEN` for a
  package linked to the workflow's repository); the `write:packages` scopes
  URL that avoids `repo`.
