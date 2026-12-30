# 0043: The Tailscale throwaway-tailnet engine and its cleanup job

Status: **accepted** (2026-12-21). Settles the engine design for #6 and
amends [0016](0016-engine-interface-capabilities.md),
[0021](0021-empty-grants-and-the-marker-on-tailscale.md),
[0030](0030-the-cli.md), [0032](0032-the-opentofu-module.md) and
[0038](0038-page-runs.md). Amended by [0048](0048-matrix-run.md): IP sets
and app grants are M4 (#144). Amended by
[0055](0055-port-and-protocol-forms.md): a port or protocol in no form
Tailscale's docs give refuses the run. Amended by
[0056](0056-names-in-rules.md): a login that isn't written in full never
becomes one user's tag exactly. Builds on
[research 0006](../research/0006-throwaway-tailnets-spike.md).

## Context

- **0002 and 0016** require two engines from M1: headscale for pull
  requests with no credentials, and Tailscale's API-only throwaway
  tailnets for nightly and real-API proof.
- **Research 0006** proved the flow on the dedicated test organization
  (2026-10-25): creating an API-only tailnet, setting a policy, minting
  tagged ephemeral keys, joining kernel-TUN nodes, pinning IPv4, changing
  the policy, and deleting the tailnet all work. It also found six things
  that shape the engine:
  1. a duplicate tailnet name gets **500**, not the documented 400;
  2. deleting needs a token for that tailnet with the `all` scope; the
     organization's `tailnets`-only client can't ask for one
     (403 or 404), and a killed run leaks its tailnet;
  3. listing tailnets **lags** creates and deletes;
  4. a throwaway tailnet in the test organization is **not permitted to
     use `attrConfig`** (#57 settles whether that is a plan flag or
     API-only tailnets);
  5. joins take 5–14 s and propagation up to 6.3 s, so readiness needs a
     longer bound than headscale's 30 s;
  6. lab nodes should run tailscaled with `--no-logs-no-support`.
- **0021** requires every run whose lowered policy has `{"grants": []}`
  and no `acls` to check Tailscale's reading through `/acl/validate`
  first, failing closed and naming the response.
- **The maintainer's decision** (2026-10-26, on #6): leaked throwaway
  tailnets are deleted by a scheduled cleanup job with a second OAuth
  client (`all` scope) held only in the `nightly` environment. Keeping
  each run's tailnet client on disk for `down` was rejected. This record
  records that trade-off.

## Decision

### The engine (`internal/engine/tailscale`)

- **The engine is `tailscale`**, version `tailscale API-only`; Tailscale
  exposes no control-plane version, and the client image is pinned by
  digest (`tailscale/tailscale:v1.102.5@sha256:c507f3a2a6ab1cabd8d809b98edeb41edbd5c3fb6ad9632ffd098b4c7d0b4065`).
- **One API-only tailnet per run**, named `tailsuite-<runID>`, using the
  test organization's OAuth client (`TAILSCALE_OAUTH_CLIENT_ID/SECRET`,
  scope `tailnets`). Run IDs are validated as 8 lowercase hex digits; a
  create 500 is reported as the name already existing and is never
  retried. The created tailnet's one-time OAuth client stays in memory,
  is never written to disk or logs, and is used for its API calls and
  passed to OpenTofu only through `Run.Env`.
- **Bootstrap policy.** Before nodes join, the engine sets a minimal
  deny-all policy through the API: `tagOwners` maps every plan, device
  and policy tag to `[]` (the tailnet's all-scope client owns them in a
  no-user tailnet), and `acls` is `[]`.
- **0021's empty-grants gate.** When the lowered policy has `grants: []`
  and no `acls`, `Start` sends `/acl/validate` a copy with no `tests` or
  `sshTests`, with `tag:tailsuite-check` in `tagOwners` (refused if the
  policy already defines it), and with one deny test from that tag to
  itself on TCP port 1. Only a valid answer proceeds; a failed test, a
  rejection, an error or no answer makes the run `REFUSED`, naming the
  response, and tears the tailnet down.
- **Nodes.** One network with `Internet: true` (Tailscale's control plane
  and DERP need egress; probes only use tailnet addresses). Each node runs
  the pinned Tailscale image with `control.Entrypoint(name, "tailscaled",
  "--state=mem:", "--tun=tailscale0", "--no-logs-no-support")` and
  `control.AgentFile` (0020). Each joins with its own tagged,
  ephemeral, pre-authorized, single-use auth key (15 minutes), sent only
  on stdin to `tailscale up --auth-key=file:/dev/stdin --hostname=<name>
  --accept-dns=false --accept-routes=false`. Joins run in parallel, are
  bounded at 90 s, then call `sandbox.CheckKernelTUN` on every tailnet
  node (fail the run if it fails, 0019) and verify the agent's hello.
  - **Amended by [0070](0070-subnet-routers-on-tailscale.md):** a router's join
    has `--advertise-routes`, and where any device advertises a route, all have
    `--accept-routes=true`. Each device has the lab's own name server, and a
    guard that keeps what comes from the tailnet inside the lab.
- **Pinned IPv4.** The engine finds each node's device in the API by its
  tailnet IPv4 address, records its ID, and pins a planned address with
  `POST /api/v2/device/{id}/ip`; it waits, bounded, for the node's netmap
  to show the pinned address.
- **Policy through OpenTofu.** The engine prepares its own run directory
  under `.tailsuite/run-<id>/` with the lowered policy plus a fresh
  readiness marker (`NewMarkerPort`/`WithMarker`), the project's checked
  `tailsuite.tf` and values, the shipped lock file, and `lab.tf`. `lab.tf`
  imports `tailscale_acl.policy` (the provider ignores the import ID;
  checked in provider 0.29.2's docs on 2026-12-21) so `tofu apply`
  overwrites the bootstrap ACL. OpenTofu runs with its allow-list
  environment plus the throwaway tailnet's credentials only in
  `TAILSCALE_OAUTH_CLIENT_ID/SECRET`; never the user's `tofu/` and never
  production's credentials.
- **Tag verification.** After `tofu apply`, the engine lists devices and
  checks each node's own recorded device ID has exactly its planned tags
  (the lowered tag for a user, or its tags). This catches a stale
  same-name device (#80 review); a mismatch fails and tears the lab down.
- **Readiness.** `engine.WaitReady` waits, bounded at 60 s and polled
  every 500 ms, after `tofu apply` for every node's filter to hold the
  marker, its own DERP region, and every expected peer online with a DERP
  region. A DERP region comes from the netmap's `HomeDERP` or, on
  Tailscale's cloud control plane where a node's `SelfNode.HomeDERP` can
  stay zero, from magicsock's region code in `tailscale status --json`
  (`Self.Relay` and each peer's `Relay`, matched by tailnet address); the
  engine reads status only when some `HomeDERP` is zero and also accepts
  status's online state. Research 0006's early-probe timeout, #68's
  headscale DERP race and #122's branch-run timeout (netmap
  `SelfNode.HomeDERP` stayed 0 while netcheck and DERP worked, run
  51824650962) are why the wait covers the path as well as the marker.
- **Teardown.** `Teardown` deletes the tailnet with the tailnet's own
  OAuth client (90 s request bound; 404 means gone), removes the tofu run
  directory and tears down the sandbox; it's idempotent. `Start`'s defer
  always runs it on failure. `tailsuite up` holds the lab and tears it
  down on Ctrl-C or when `down` removes the containers. If the process is
  killed outright, or `down` runs after a crash with no holder, the
  tailnet leaks to the cleanup job: the credentials are never on disk, so
  `tailscale down` can't delete it (amend 0016's `down` after a crash).
- **Attach for `test`/UI.** A later `test` on a running Tailscale lab
  attaches read-only through the sandbox, needs no credentials, compares
  the lowered policy hash recorded in `.tailsuite/lab.json`, and uses the
  recorded marker port for `StillHolds`. A changed policy is exit 3 with
  down/up instructions, and so are changed routes (**amended by 0070**). Page
  runs on a Tailscale lab use the same path.
- **SSH servers. Amended by [0067](0067-ssh-logins.md):** a device with
  `ssh: true` runs Tailscale's SSH server here as on headscale (0025).
  - Its first `tailscale up` has `--ssh`, and its tailscaled `--statedir`
    for its host keys.
  - The policy that OpenTofu applies has the SSH marker beside the filter's
    (0016). Readiness and `StillHolds` ask for both.
  - An attached lab learns from the plan which devices are servers.

### Lowering

`Lower` is pure and works on the user's HuJSON bytes through `policy.File`
pointers, applying an RFC 6902 patch which keeps comments:

- **Users become tags.** Every model user, device user and policy user
  becomes a deterministic tag `tag:tu-<slug>-<8 hex of sha256(login)>`,
  added to `tagOwners` with `[]` if missing. Every rule, group expansion,
  `tagOwners` owner and `autoApprovers` user/group is rewritten; every
  rewrite is a `Rewrite` naming the pointer, old and new value, and why.
  **Amended by [0056](0056-names-in-rules.md):** a login that can't be read as
  one person's keeps a tag, but the rewrite says it only holds its place, and
  the tests it could touch are REFUSED.
- **Groups become tags of their member users.** Nested or unresolvable
  groups are `REFUSED` (#21); every `groups` definition is removed after
  its references are expanded. **Amended by 0056:** a member that isn't a login
  at all refuses the run too, and one that `lab.yaml` would take doesn't.
- **Tag owners** that are users, groups or role autogroups become `[]`
  (exact for the lab: tags come from `tofu/` and the engine, and the
  all-scope client owns them). Every tag the lab's devices or policy
  name is defined with `[]`. **Amended by [0065](0065-ssh-rules-change-only-logins.md):**
  one that only an `ssh` rule or a test names isn't.
- **Unsupported features** are removed like headscale's lowering, with a
  `Change` refusing the tests they could touch: `tests`/`sshTests`
  (PolicyTests), IP sets (IPSets), posture sections/conditions (Posture),
  `attrConfig` (AttrConfig; research 0006), `externalTailnets`,
  `nodeAttrs` (Funnel/NodeAttrs), `autoApprovers.services`, SSH recording
  (SSHRecording), and SSH rules in check mode or with `localpart:` logins
  (SSHCheck/SSHLocalpart; Tailscale refuses them from a tagged source).
  **Amended by [0065](0065-ssh-rules-change-only-logins.md):** any other `ssh` rule its
  API may not take is removed too, unless it refuses the run, and each such `Change`
  refuses only logins.
  **Amended by [0067](0067-ssh-logins.md):** SSH accept rules stay in the copy,
  and the `ssh` row is native.
  `app` on a grant is kept as an inexact `Change` (AppGrants). `via` and
  `autogroup:internet` stay in the copy but their capability rows are
  refused until M3, so tests needing them are `REFUSED`. An IPv6 address
  in the tailnet's range is an inexact `Change` (PinnedIPv6); IPv4
  addresses are native.
  **Amended by [0059](0059-what-m3-covers.md):** `via` is refused until M4 (#178).
- **Hard cases are `REFUSED` for #21 (M3):** `autogroup:member`,
  `autogroup:self`, `autogroup:tagged`, role autogroups in rules or
  approvers (**amended by 0070:** such an approver is left out, and refuses
  nothing), nested/unresolvable groups, and users inside application
  payloads the rewrite can't reach. `autogroup:shared` rules are removed
  as a `Change` (AutogroupShared). **Amended by [0065](0065-ssh-rules-change-only-logins.md):**
  in an `ssh` rule, an autogroup or a group nothing defines removes the rule
  instead, as Tailscale's own default rule needs.
  **Amended by [0059](0059-what-m3-covers.md):** #21 is on M4. #169 builds
  `autogroup:member` and `autogroup:self` on headscale only, so they stay
  `REFUSED` on this engine.
- **Refused like headscale:** unknown or duplicate keys, any known
  section written as null (e.g. `acls`, `grants`, `tagOwners`), a rule
  whose source is the readiness marker's address, a port or protocol in
  no form Tailscale's docs give (**added by 0055**), an `ssh` rule
  with a form in 0065's
  [table of refusals](0065-ssh-rules-change-only-logins.md#rules-that-refuse-the-run)
  (**added by 0065**),
  `disableIPv4: true`, non-empty `defaultSrcPosture`, and removals that
  leave no user rule in `acls`/`grants`.
- **Exact settings** (`derpMap`, `oneCGNATRoute`, `disableIPv4: false`)
  are removed as `Rewrite`s; legacy ACL `users`/`ports` are moved to
  `src`/`dst` as `Rewrite`s.

### Capabilities

The Tailscale engine declares the 0016 matrix, with a milestone and note
on every row. Native in M1: `grants-acls` basics (**amended by 0055:**
every documented port and protocol form, proven there 2026-12-29), `pinned-ipv4`,
`compiled-filter-dump`. Lowered: `users-groups` (one user to one tag).
Refused with targets: posture/attr-config (M4; #57 settles `attrConfig`
in API-only tailnets), IP sets/app-grants/Funnel (M2; **amended by
0048:** IP sets and app grants are M4, #144), routing/SSH/
recording/node-attrs (M3). Refused for M1 hard cases: `autogroup:member`/
`self`/`tagged`, `autogroup:shared`, role autogroups, SSH `localpart` and
check, services, external tailnets, pinned IPv6, `disableIPv4` and the
policy's own tests. A capability with no row is refused.

**Amended by [0059](0059-what-m3-covers.md):** routing's M3 is subnet routes and
exit nodes, and `via` is M4. Recording isn't planned, and no milestone has the
other node attributes, so neither has a target.

**Amended by [0066](0066-tofus-list-says-which-routes-are-on.md):** `routing` is five
capabilities now, each refused: `subnet-routes`, `exit-nodes`, `via`,
`ipv6-routes` and `overlapping-routes`.

### API/OAuth

- **Stdlib only** (`net/http`), no new module. The OAuth token source
  uses the client-credentials form (`client_id`, `client_secret`,
  `grant_type=client_credentials`, and `tailnet` when an organization
  client asks for a tailnet), caches tokens, refreshes before expiry
  (60 s skew), invalidates and retries once on 401, and never retries a
  5xx, 429 or transport error (creating a tailnet isn't idempotent). A
  token lock serialises refreshes.
- **Endpoints** are centralised in `api.go`: create/list tailnets
  (`/api/v2/organizations/-/tailnets`), delete (`DELETE
  /api/v2/tailnet/{id}`), policy get/set and `/acl/validate`, auth keys
  (`/tailnet/{id}/keys`), devices, device IP and device tags.
- **Errors** carry the method, path, status, bounded redacted body and
  message; they never contain a token, auth key or client secret. Logic
  uses status codes, never alpha error text.
- **Bounds:** 60 s for ordinary requests, 90 s for tailnet deletion;
  joins 90 s; `CheckKernelTUN`/pin waits are bounded; readiness 60 s.

### Cleanup (`internal/cleanup`, `cmd/tailsuite-cleanup`)

- **Environment, from the nightly environment only:**
  `TS_CLEANUP_OAUTH_CLIENT_ID` and `TS_CLEANUP_OAUTH_CLIENT_SECRET` for
  the second OAuth client in the organization's original tailnet, with
  `all` scope (and `tailnets:read` for the list);
  `TS_CLEANUP_PROTECTED_TAILNET_ID` and/or
  `TS_CLEANUP_PROTECTED_TAILNET_NAME` naming the organization's original
  tailnet (comma-separated lists allowed), at least one of which is
  required so cleanup refuses to run (exit 3) rather than rely on the
  name prefix alone; and optionally `TS_CLEANUP_MIN_AGE`, a positive
  duration (default **6 hours**, `DefaultMinAge`).
- **Candidates** must match the strict name `^tailsuite-[0-9a-f]{8}$`,
  have a parseable non-zero `createdAt`, be older than the minimum age
  (6 h by default), and not be protected by ID or name from the required
  environment configuration. The original tailnet also normally never
  matches the strict prefix, but explicit ID/name protection is the
  guard.
- **The minimum age is not a bound on lab lifetime.** `up` holds a lab
  until Ctrl-C and can run indefinitely, and the organization API gives
  no reliable active-lab signal. A live lab's tailnet older than the
  minimum age can therefore be deleted by a cleanup run unless its ID or
  name is protected or `TS_CLEANUP_MIN_AGE` is raised. The default of
  6 hours is a trade-off that cleans leaked nightly/CI tailnets the same
  day; it is not claimed to outlast every lab run.
- **Before each delete**, the cleaner re-lists tailnets, requires the
  candidate to still be present and unchanged, gets a token for it from
  the organization's all-scope client through the token endpoint's
  `tailnet` parameter, and deletes it. An absent or changed candidate is
  skipped; a 404 from the delete is already gone. List lag is tolerated:
  the initial list is only a candidate set; a missed leak is caught on a
  later run. Per-tailnet errors are recorded while cleanup continues, and
  the command exits nonzero if any failed. Logs contain counts and IDs,
  no secrets.
- **`.github/workflows/cleanup.yml`** runs on a daily schedule and by
  `workflow_dispatch` (no inputs), only on `refs/heads/main`, in the
  `nightly` environment, with `contents: read` and SHA-pinned actions. It
  runs `nix develop .#ci --command go run ./cmd/tailsuite-cleanup` with
  only the two cleanup-client secrets and the two protected-tailnet
  values (stored as secrets, since jobs with an environment never read
  `vars`, 0013) in the step environment; no event text reaches `run:`.
  Only this job holds the cleanup client and the protection values.
  After the cleanup command, the same job runs
  `TestCleanupDeletesCreatedTailnet` (#110) via `nix develop .#ci --
  command go test -count=1 -tags tailscale -run
  '^TestCleanupDeletesCreatedTailnet$' -v ./internal/engine/tailscale`
  with the `TAILSCALE_OAUTH_*` and `TS_CLEANUP_OAUTH_*` client secret
  pairs (no protected values; the test protects every existing tailnet
  itself and deletes only the one it creates, with `MinAge` set to 1 ns).
  A first credential-guard step fails if any of the four OAuth variables
  is missing instead of letting the test skip green (0001). The guard and
  the test wiring are in place; cleanup run 51834479298 on 2026-12-25
  passed `TestCleanupDeletesCreatedTailnet` (5.52 s) and listed 0
  candidates (#110).

### CLI wiring

- **Engine selection** is a factory keyed by name: `headscale` (default)
  and `tailscale`. Unknown engines name both. `capabilities` prints both
  matrices.
- **`up` and a `test` that starts its own lab** on `tailscale` require
  `TAILSCALE_OAUTH_CLIENT_ID/SECRET`, pass the project directory and
  `tofu` binary, and create the run directory. `test` on an existing
  Tailscale lab attaches read-only without credentials, refusing a
  different policy with exit 3 and down/up instructions. Profiles keep
  choosing the engine on the CLI; per-PR profiles stay on headscale. The
  UI's view and page runs use the held lab's engine: a page run overrides
  the profile's engine with the lab's (as `--engine` does on the CLI),
  profiles whose declared engine differs stay disabled unless no profile
  names the lab's engine (`up --engine`), when all are offered on the lab's
  engine (amends 0038).

### Given up

- **No cross-process `down` delete on Tailscale.** Credentials never
  touch disk (0014), so a killed run leaks its tailnet until the cleanup
  job (at most the 9-tailnet limit, one original included). Normal Ctrl-C
  and `down` while `up` holds the lab delete it.
- **A standing `all`-scope credential exists in the `nightly`
  environment.** It reaches only the dedicated test organization, whose
  original tailnet holds nothing; `branch-run`, PR jobs and agents other
  than the nightly cleanup job don't get it. The maintainer creates the
  client and stores it, and the original tailnet's ID/name protection, as
  secrets in `nightly`.
- **Cleanup uses age, not liveness.** The organization API gives no
  reliable active-lab signal, and credentials never touch disk; a live
  lab older than the minimum age (6 h default) can be deleted by a
  cleanup run unless its tailnet is protected (`TS_CLEANUP_PROTECTED_TAILNET_ID/NAME`)
  or the age is raised (`TS_CLEANUP_MIN_AGE`). `up` is not capped in
  lifetime.
- **Lowered users lose login semantics.** One user is one tag, so rules
  depending on login, `autogroup:member/self/tagged`, role autogroups and
  SSH check/localpart are refused until #21. Users are not reproduced,
  only their device sets.
- **The alpha API is unstable.** Error statuses vary (403/404), names
  can't be reused after a 500, listing lags, and `attrConfig` is
  restricted (#57). The structural tests use `httptest` and prove our
  request shapes, not Tailscale's server.
- **The tailnet network has Internet egress** for Tailscale's control
  plane and DERP; probes only target tailnet IPs, and nodes run with
  `--no-logs-no-support`, but there is no egress firewall on the lab
  network in M1. **Amended by [0070](0070-subnet-routers-on-tailscale.md):**
  probes also go to machines on the lab's own LANs. Each device's routing
  rules reject what would leave for a LAN's or the tailnet's addresses, and
  what it would pass on from the tailnet to anywhere but its LANs.
- **Version is client-only.** Tailscale exposes no control-plane
  version; results carry `tailscale API-only` and the pinned client
  image digest.
- **Small `tofu`/OpenTofu dependency remains.** The engine applies the
  policy with OpenTofu (0032); a missing `tofu` binary or provider
  download fails the start with exit 3.

## Evidence (checked 2026-12-21)

- **Structural unit tests (per-PR, no credentials or Docker):**
  - `internal/engine/tailscale/lower_test.go` covers lowering, rewrites,
    refused hard cases/features, patch round-trip and a fuzz test;
  - `api_test.go` covers token exchange shapes (including the cleanup
    `tailnet` parameter), caching/expiry, 401 retry, 500/429/timeout
    behaviour, redaction, bounded error bodies, `/acl/validate` answers,
    policy/keys/devices/IP/tags request shapes, and that a GET or token
    404 isn't treated as a delete-404;
  - `tailscale_test.go` covers the 0021 gate decision table, validate
    copy, capability rows, entrypoint and join arguments, the 60 s
    readiness default, and netmap/wait/DERP/marker/StillHolds behaviour
    over a fake sandbox;
  - `internal/cleanup/tailnets_test.go` covers strict prefix, minimum
    age, original-tailnet protection, re-list/change/lag, 404 and
    continuing after errors; `cmd/tailsuite-cleanup/main_test.go` runs
    the command against a fake API server and covers the required
    protected-tailnet env wiring, comma-separated protection and
    `TS_CLEANUP_MIN_AGE`;
  - CLI tests cover engine selection, unknown-engine errors, both
    capability matrices, Tailscale attach's recorded policy-hash and
    marker refusal, teardown guidance, and page runs using the held lab's
    engine; `internal/tofu` checks `lab.tf`'s import block;
  - `tailscale_test.go` also covers `verifyTags` mismatches, `Attach`
    marker/node refusals and netmap attach; lowers on null sections in
    both engines refuse; API tests cover token-endpoint and
    `/acl/validate` redaction.
- **What is not proven here:** this development VM has no Tailscale test
  organization credentials, so the real alpha API, `/acl/validate`,
  auth keys, IPv4 pinning, the provider's import/apply with the real
  service, real compiled-filter/DERP readiness, `CheckKernelTUN` with
  the real image, and real cleanup deletion were **not** run. Those are
  the build-tagged `tailscale` integration tests
  (`internal/engine/tailscale/integration_test.go`), which skip when
  `TAILSCALE_OAUTH_CLIENT_ID/SECRET` (or, for cleanup,
  `TS_CLEANUP_OAUTH_CLIENT_ID/SECRET`; cleanup also needs the protected
  original tailnet values) are absent. Research 0006 is the evidence for
  the real API flow; a credentialed run needs a `branch-run` approval or
  the nightly tier (#13), and the cleanup workflow needs the maintainer's
  second OAuth client, protected-tailnet values and secrets.

  **Update 2026-12-25:** the cleanup OAuth client, protected-tailnet
  values and secrets are in `nightly` (confirmed by the maintainer), and a
  manual cleanup run on `main` listed 0 candidates (run 51804509726). The
  Tailscale journey and bare-grants check passed in branch-run 51832008572
  (2026-12-25). The `branch-run` job now also runs the full
  `tailscale`-tagged engine integration suite, and `cleanup.yml` runs
  `TestCleanupDeletesCreatedTailnet`. Both passed on 2026-12-25: branch-run
  51834494559 (`TestTailscaleEngineEndToEnd`, `TestCreateTailnetNameCollision500`,
  `TestEmptyGrantsValidateRealAnswers`, `TestBareGrantsCompiledFilter`)
  and cleanup run 51834479298 (`TestCleanupDeletesCreatedTailnet` 5.52 s),
  completing #110.
- **Provider import ID:** `terraform-provider-tailscale` v0.29.2 docs
  for `tailscale_acl` say "ID doesn't matter" for import and the import
  reads the current policy; `lab.tf` uses `id = "acl"`.
- **Checklist status:** `go build ./...`, `go vet ./...`, `go test ./...`
  and the `tailscale`-tagged compile/skip run pass locally; YAML
  linting (`actionlint`, `zizmor`) wasn't available locally and runs in
  CI.

## Alternatives

- **Store each run's tailnet client on disk** so `down` could delete a
  crashed run's tailnet. Rejected by the maintainer: it breaks 0014's
  credentials-never-touch-disk rule and still loses the credential if the
  runner dies.
- **Cleanup by hand with a temporary all-scope client.** Leaks could
  fill the organization's 10-tailnet limit and break nightly.
- **A separate Go dependency for the Tailscale API client.** The stdlib
  client is small, centralises alpha endpoints, and has no version to
  pin; the official client doesn't expose the alpha tailnet APIs anyway.
- **Lowering users to one shared tag.** Refused: it would collapse
  distinct users' device sets and prove the wrong policy.
- **Deriving tailnet names without a run ID and reusing names.** A name
  exists gets 500; unique names are required and the run ID is the safe
  cleanup key.
- **Deleting every old tailnet in the organization.** Strict
  `tailsuite-<8 hex>` filtering, the minimum age and required explicit
  protection keep the original tailnet and unrelated tailnets out of
  reach; this favors never deleting the original over deleting every
  possible leak immediately.

## Amends

- **[0016](0016-engine-interface-capabilities.md):** the Tailscale
  engine is built with the M1 capability rows below; `down` after a crash
  can't delete a leaked Tailscale tailnet, which the cleanup job handles.
- **[0021](0021-empty-grants-and-the-marker-on-tailscale.md):** the
  cleanup question it left open is settled by the scheduled cleanup job;
  `down` after a crash still can't delete a Tailscale tailnet.
- **[0030](0030-the-cli.md):** both engines are built; Tailscale
  `test`/page runs attach read-only by recorded hash and marker; `down`
  can't delete a leaked Tailscale tailnet, and failure guidance points at
  the cleanup job.
- **[0032](0032-the-opentofu-module.md):** the run directory is now
  applied by the Tailscale engine; `lab.tf` carries an import for
  `tailscale_acl.policy`.
- **[0038](0038-page-runs.md):** page runs use the held lab's engine and
  offer all profiles on it when no profile names that engine.
- **[0019](0019-docker-sandbox.md):** both engines call
  `CheckKernelTUN` on every tailnet node, as 0019 required.
