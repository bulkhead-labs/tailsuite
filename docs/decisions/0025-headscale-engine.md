# 0025: The headscale engine: its lab, its copy of the policy, and readiness

Status: **accepted** (2026-10-26). Built in #5. Builds on
[0016](0016-engine-interface-capabilities.md) and
[0021](0021-empty-grants-and-the-marker-on-tailscale.md), and amends
0016's matrix twice:

- **Role autogroups are lowered on headscale from M1**, not M4.
- **Pinned IPv4 addresses are refused on headscale** until #67, not
  native.

Amended by [0048](0048-matrix-run.md): #67 is on M4, not M2. Amended by
[0055](0055-port-and-protocol-forms.md): a port or protocol in no form
Tailscale's docs give refuses the run. Amended by
[0056](0056-names-in-rules.md): an owner's pairs are refused when an
`autogroup:admin` rule is left out, since the owner may be in it.

It also settles 0021's open point: the readiness marker's source is
`192.0.2.77/32`, outside the tailnet's range.

## Context

- **0016** set the engine interface: a pure `Lower`, and a `Start` that
  returns only when every node shows the applied policy, waiting on a
  marker rule.
- **#5** asked for headscale 0.29.x with TLS from a per-run lab CA and
  DERP over TLS ([0003](0003-docker-one-container-per-node.md)); users,
  keys and policy applied in database mode without a restart; pinned node
  addresses, or the gap documented; the compiled filter; the
  capabilities; the node agent as every node's entrypoint; and the two
  checks 0021 left to headscale.
- **headscale rejects a whole policy** over any key or feature it lacks,
  one error at a time ([research 0005](../research/0005-tailnet-model-trial.md)).
- **What headscale 0.29.6 offers** (its source at the `v0.29.6` tag,
  checked 2026-12-20; its policy schema and capabilities are the same as
  0.29.5's, checked 2026-10-26 at the `v0.29.5` tag):
  - a policy schema that's a subset of Tailscale's: groups, hosts,
    `tagOwners`, `acls`, `grants` (with `app` and `via`), `nodeAttrs`,
    `autoApprovers` (routes and exit nodes), `ssh`, `tests`, `sshTests`
    and `randomizeClientPort`, read with unknown fields rejected;
  - autogroups `internet`, `member`, `nonroot`, `tagged`, `self` and
    `danger-all`, and no role autogroups;
  - a login in a policy matches a user's email or name;
  - pre-auth keys with tags and no user, which make a tagged node;
  - no API or command that sets a node's address. Its allocator hands
    addresses out in order (or at random) from `prefixes`, and it keeps
    nodes in memory, so editing its database needs a restart.

## Decision

### The interface, in code

`internal/engine` holds 0016's interface, with what 0016 left to the
code:

- **`LabPlan`** lists the devices the lab rebuilds: name, user or tags,
  pinned address. `PlanEveryDevice` takes the whole model; the planner
  (#8, then #22) will choose.
- **`Lowering`** is the engine's copy and the record of how it differs:
  - `Patch`: RFC 6902 operations in the file's own spelling, each with a
    `note` saying why. RFC 6902 has receivers ignore members it doesn't
    define, so the patch stays standard;
  - `Rewrites`: exact changes. The tests they touch still run;
  - `Changes`: places the copy leaves out (`removed`), or keeps but
    can't reproduce (`inexact`). Each names its capability and the
    identities it touches: its rule's `src` and `dst`, or `targets`
    whatever the rule. #8 refuses every test a change could touch;
  - `Refusals`: the whole run is REFUSED on this engine, and `Start`
    refuses too.
- **Capabilities are data**: each row has what the engine does today,
  and where it's going (`target`, `milestone`). A capability with no row
  is refused.
- **Readiness helpers** every engine uses: `WithMarker`, `NewMarkerPort`
  and `WaitReady`, below.

### The lab

- **headscale 0.29.6, pinned by digest** (2026-12-20; #68). It was
  released 2026-10-24, so the two-week rule allowed it from 2026-11-07.
  It's a security release: built with Go 1.27.3 to reject certificate
  chains with the compromised eMudhra intermediates, container bases
  whose CA bundles drop `emSign ECC Root CA - G3`, and updated
  `golang.org/x/net`, `x/text` and gRPC. None of those fixes applies to
  a lab, whose TLS chain is its own CA and whose networks are internal.
  It keeps the two 0.29.5 fixes a lab relies on (0.29.5 was pinned a day
  early, on 2026-10-26, for them):
  - "a rejected policy leaving its packet filter active";
  - "clients uploading logs to Tailscale Inc. while `logtail.enabled` is
    `false`" (CLAUDE.md rule 3).
- **One internal network.** The control plane is the node
  `tailsuite-headscale`, which no device may be named.
- **TLS from the run's own CA** (0003):
  - an ECDSA P-256 CA is made in memory, name-constrained to the control
    plane's name;
  - it signs headscale's certificate, and its key is then dropped, so
    nothing can issue another;
  - nodes trust it through `SSL_CERT_FILE`, which replaces Go's system
    roots. tailscaled also falls back to its own baked-in Let's Encrypt
    roots, for any host (`net/tlsdial`, v1.102.5), so a node trusts the
    lab CA and those. What keeps a node's TLS inside the lab is the
    internal network, not the trust store.
- **DERP is headscale's embedded server only**, over the same TLS. No
  DERP map comes from Tailscale (`derp.urls: []`).
- **Nothing leaves the lab:** no update checks, `logtail` off, no DNS
  pushed to nodes, and tailscaled runs with `--no-logs-no-support`.
- **Users** are created with the login as their email, which is what a
  policy's login matches. Their headscale names are tailsuite's
  (`tailsuite-user-1`…), so no policy names one.
- **Keys** are single-use and expire in 10 minutes: a user's device gets
  one for its user, a tagged device one carrying its tags and no user.
  A key reaches its node only on stdin (`--auth-key=file:/dev/stdin`).
- **Every tailnet node** runs real tailscaled under the node agent
  (`control.Entrypoint`, 0020), in kernel mode with `--state=mem:`.
  Nodes join in parallel. Each then passes `CheckKernelTUN` (0019), and
  its agent must answer as that node.

  **Amended by [0067](0067-ssh-logins.md):**
  a device the plan gives an SSH server joins with `--ssh`. Its tailscaled
  also gets `--statedir`, for its host keys: with none, the server takes
  connections and never answers.
- **The control plane runs without the agent.** It's a service, not a
  tailnet node, and its image has no shell.
- **The policy is applied in database mode** through headscale's CLI,
  run through the sandbox's exec channel, with the policy on stdin. No
  change restarts headscale. headscale still serves its REST API on its
  listener and gRPC on its own loopback, behind API keys, but the lab
  never makes a key: the CLI needs none.
- **A policy headscale rejects is REFUSED**, naming headscale's message,
  but only when headscale is otherwise healthy. A CLI that can't reach the
  server fails the same way, and that's an error (exit 3).
- **If `Start` fails**, it tears down what it made.

### Headscale's copy of the policy

`Lower` is pure, and works on the user's file through the typed copy's
references, in the file's own spelling (0014, 0022):

| In the user's policy | In headscale's copy | Recorded as |
|---|---|---|
| A key the typed copy doesn't understand, or a duplicate key | The run is REFUSED, naming the key: headscale rejects unknown fields | Refusal |
| `defaultSrcPosture` | The run is REFUSED: it applies to every rule (0016). An empty list is removed, exactly | Refusal, or Rewrite |
| `acls` or `grants` written as `null` | The run is REFUSED: headscale reads it as absent (allow-all), Tailscale's reading isn't checked, and the marker would make the lab deny everything | Refusal |
| An `ssh` rule with a form in 0065's [table of refusals](0065-ssh-rules-change-only-logins.md#rules-that-refuse-the-run), such as `"action": "deny"` | The run is REFUSED, naming the place and what to write (**added by [0065](0065-ssh-rules-change-only-logins.md)**) | Refusal |
| A rule whose source is exactly the marker's address, `192.0.2.77` or `192.0.2.77/32`, or a host for it | The run is REFUSED: the wait couldn't tell the rule from the marker. Wider prefixes and destinations, such as an exit node's `0.0.0.0/0`, are different rules. An `ssh` rule isn't one of these (**amended by 0065**) | Refusal |
| `disableIPv4: true` | The run is REFUSED: the lab's probes are IPv4 | Refusal |
| A port or protocol in no form Tailscale's docs give, such as `tcp:80,443` in a grant | The run is REFUSED, naming the place and the form to use: headscale takes some of these (**added by 0055**) | Refusal |
| `tests`, `sshTests` | Removed: tailsuite runs them itself (0015) | Change, touching no test |
| `ipsets`, and every rule that names an IP set | Removed | Change: the rule's tests REFUSED |
| A rule that names a range by its first and last address, such as `10.20.0.10-10.20.0.20`, or a host for one | Removed: headscale rejects the whole policy (**added by 0066**) | Change: the rule's tests REFUSED |
| A host that is such a range | Removed, used or not (**added by 0066**) | Rewrite |
| The approvers of routes, a range written like that included | Removed: the lab turns on what `tofu/` lists, and headscale would turn one back on that it no longer does (**added by 0066, amended by 0069**) | Rewrite |
| A rule naming `autogroup:shared` | Removed | Change |
| `postures`; a rule's `srcPosture` | Removed: the condition, not the rule (0016). An empty `srcPosture` is removed, exactly | Change: the rule's tests REFUSED; or Rewrite |
| Any other `ssh` rule headscale may not take, such as one from `*` or a host | Removed (**added by 0065**) | Change: only logins REFUSED |
| SSH `recorder`, `enforceRecorder` | Removed | Change: only logins REFUSED (**amended by 0065**) |
| `nodeAttrs` | Removed, each entry recorded | Change: tests from or to its targets REFUSED |
| `attrConfig`, `externalTailnets` | Removed | Change: tests on the devices they name REFUSED |
| `autoApprovers.services` | Removed | Change |
| A grant's `app` | Kept | Change, inexact |
| An address inside the tailnet's range, short of the whole range | Kept | Change, inexact: headscale can't give a device production's address. The change names `*` in its place: headscale decides which lab device holds the address, so it could be any |
| `derpMap`, `oneCGNATRoute`, `disableIPv4: false` | Removed: they don't change who reaches what | Rewrite |
| An ACL's legacy `users` and `ports` | Moved to `src` and `dst` | Rewrite |
| Role autogroups as tag owners | The lab's admin, `lab-admin@tailsuite.invalid` | Rewrite |
| `autoApprovers.exitNode` (**amended by 0071**) | Removed: an exit node is on when `tofu/` says so | Rewrite |
| A grant to `0.0.0.0/0` or another `/0` (**amended by 0071**) | Removed: headscale rejects the whole policy over it. It takes the same in an ACL, and as a host | Change |
| Role autogroups in rules and exit node approvers (**amended by 0069**, and by 0071: in rules alone) | The users lab.yaml gives that role (below) | Rewrite, or Change |

- **If removals leave no rule in `acls` and `grants`** that the user had,
  and some were removed because headscale can't do them, the run is
  REFUSED: the lab would deny everything (0016). Rules removed because
  they match no lab device don't count: then the lab denies what
  production denies too.
- **Comments survive**, except inside what's removed. Lists that change
  are replaced whole, so a comment inside one is lost.

### Role autogroups, from M1 (amends 0016)

0016 put role autogroups on headscale at M4. They come now, because a
common policy can't run on headscale without them: headscale rejects
`"tag:prod": ["autogroup:admin"]`, and with it the whole policy.

- **As tag owners**, every role autogroup becomes the lab's admin. Tags
  come from `tofu/` and the engine, never from a device asking, so a
  tag's owners can't change who reaches what. That's exact.
- **In rules and exit node approvers**, `autogroup:<role>` becomes the users
  lab.yaml gives that role (0022). Route approvers did too, until
  [0069](0069-what-proves-a-path-behind-a-router.md) left them all out. That's exact only when the lab knows
  every role, so it happens only when:
  - **every user has their roles listed.** A user with none could be an
    admin in production;
  - **for `autogroup:admin`, no user is an owner without also being an
    admin.** Tailscale's docs describe `autogroup:admin` as users "who
    [have] the role of Admin", and don't say whether that includes the
    owner (policy syntax reference, checked 2026-10-26).

  Otherwise the rule is removed, and its tests are REFUSED. **Amended by
  [0056](0056-names-in-rules.md):** for an unclear name, not for something
  headscale can't do.

  **Amended by [0071](0071-exit-nodes-and-a-stand-in-internet.md):** headscale's copy
  has no exit node approvers either, so this is about rules alone.
- **A role no lab user holds** matches no lab device. A rule whose
  source or destination is left empty by that matches nothing in the
  lab, and is removed, exactly.

### Pinned addresses: refused on headscale (amends 0016)

0016 called pinned IPv4 "native (allocation, #5)" on headscale. headscale
0.29.6 can't do it: no API sets an address, and an edit to its database
needs a restart. So:

- **pinned IPv4 is refused on headscale**, and a device's `ip:` in
  lab.yaml isn't honoured there;
- **an address in the tailnet's range in a rule** is recorded as inexact,
  and every test it could touch is REFUSED on headscale. The whole range,
  and addresses outside it, aren't devices' addresses, and aren't marked;
- **tests name devices**, and the runner probes each device's lab
  address, so a device's address matters only where a rule names it;
- #67 (M2) restores it, likely by one restart during `Start`.
  **Amended by 0048:** #67 is on M4.

### Readiness

- **The marker's source is `192.0.2.77/32`** (TEST-NET-1, RFC 5737). On
  headscale, a source outside the tailnet's range and one inside
  (`100.99.99.99/32`) both survived beside an allow-all rule, as rules of
  their own, as they did on Tailscale (0021). The outside one is chosen:
  no node holds or can be given it, on either engine, and no rule of the
  user's in the tailnet's range can cover it.
- **The marker's port is random** in 41000–60999, and never one a node's
  current filter already has a marker on. With none left, `Apply` fails
  (exit 3) rather than waiting. So a wait can't be satisfied by
  an earlier apply's filter, even one another tailsuite process made.
- **The default is made explicit only for a policy with neither section**
  (0016, 0021). `"grants": []` and `"acls": []` get the marker alone.
- **`WaitReady` waits, bounded, until every node:**
  - has the marker in its compiled filter;
  - knows its own DERP region (`HomeDERP` in its netmap is non-zero);
  - has every peer its filters call for: a node whose filter admits
    traffic from another, or whose traffic another's filter admits;
  - has each of those peers online with a DERP region.

  Peers are judged from the filters only once every filter shows this
  apply. Extra peers are fine (**amended by
  [0065](0065-ssh-rules-change-only-logins.md):** an SSH rule adds none). A filter
  source it can't read admits everything, so it expects more peers, never
  fewer: a wrongly expected peer stops the run at the bound (exit 3); a
  wrongly missing one could let a probe start before the path exists.
  Knowing one's own DERP region, and seeing each expected peer online
  with one, cover the path as well as the policy: a peer listed before
  headscale has learned and propagated its preferred DERP region (or
  while it's offline) isn't reachable yet (see Evidence, 2026-12-20).

  **Amended by [0067](0067-ssh-logins.md):**
  a node that runs an SSH server must also hold the SSH marker (0016) in
  its compiled SSH policy.
  - The filter's marker isn't enough. headscale sends an empty SSH policy
    when it can't compile the rules, and the server then refuses everyone.
  - An SSH policy that's empty, has no marker or can't be read keeps the
    wait going, and ends it at the bound (exit 3).
  - `NewMarkerPort` skips the ports of the SSH markers that nodes hold, and
    `StillHolds` asks for both markers.
  - With the wait taken out, 7 of 10 logins made right after a change got
    the old policy's answer, on headscale 0.29.6. With it, none did
    (`TestNoLoginBeforeTheSSHPolicy`).
- **headscale's bound is 30 s**, polled every 250 ms. headscale took up to
  2.5 s for a policy to reach traffic ([research 0004](../research/0004-benchmark-2026-10-23.md)).

### 0021's check on headscale

An integration test reads headscale's reading of `{"grants": []}` with
no `acls`, as 0021 says: from a known state, where an allowed port
answers and the filter holds its rule, it sets the bare shape with no
marker, waits for the filter to change, and expects it empty and the
port closed.

### What a deny looks like

Measured here, and for the runner (#8): **a deny has two forms.**

- **Between peers** (the policy allows something between the two nodes),
  a port it doesn't allow is dropped: the probe times out.
- **Between nodes with no path either way**, they aren't peers.
  Tailscale and headscale send a node only the peers it has a path with,
  so the sender has no route at all: the probe is an `error`, "network is
  unreachable".

Both are the policy denying. The runner turns either into a deny only
with its positive control (0001).

## Why

- **The CLI through exec** needs no API key, no listener and no network
  path to the control plane, like the agent's control (0019).
- **A name-constrained CA whose key is gone** can't be used to vouch for
  anything else, even by someone holding a lab's files.
- **`SSL_CERT_FILE`** makes the lab CA the nodes' system root, so the
  control plane's certificate needs no public CA.
- **Refusing on any unknown key** follows from headscale's own
  behaviour: it would reject the policy anyway, and a refusal from
  `Lower` names the key before anything starts.
- **Lowering role autogroups only when exact**, and refusing otherwise,
  is 0016's rule for rewrites.
- **Judging peers from the filters** works on both engines without a
  model of peer visibility of tailsuite's own.

## Evidence (2026-10-26, updated 2026-12-20)

- **Pinned headscale 0.29.6 (2026-12-20, #68):** its multi-arch index
  digest is
  `sha256:cabe84f0699913dbca9320f0883dca7565dd08df3c5be29edfabbebeff763966`
  (the `0.29.6` tag). Its policy schema and capabilities are unchanged
  from 0.29.5.
  - **Readiness flake found and fixed (2026-12-20).** On 0.29.6,
    `TestHeadscaleTakesTheLoweredEverything` timed out on its first
    probe (`laptop → web:443`) in 2 of 4 full-suite runs and 2 of 6
    isolated runs, while 0.29.5 had 0 failures in 29 runs. Diagnostics
    showed the sender's netmap listed the target peer with its address
    but `HomeDERP` 0, while the target's own netmap also had
    `HomeDERP` 0; after a few hundred milliseconds headscale propagated
    the preferred region and both showed 999. `WaitReady` had returned
    as soon as the filter marker and peer addresses appeared, so the
    first probe's WireGuard handshake ran before the peer's path was
    known; the next initiation waited for the rekey timeout (~5 s),
    beyond the probe's 3 s timeout, and a retry succeeded once the
    region was set. `WaitReady` now also requires each node's
    `HomeDERP` and each expected peer to be online with a `HomeDERP`;
    unit tests cover missing and late reachability fields. On 0.29.6,
    after the fix, the full integration suite passed 5 times
    (`TestHeadscaleTakesTheLoweredEverything` 30 times, all seven
    tests 5 times) and unit tests, build and vet pass; the tests ran
    against Docker 26.1.5. `TestHeadscaleTakesTheLoweredEverything`
    also passed 10 of 10 with the fix on 0.29.5 as a control.
  - The integration tests first passed on 0.29.6 before the race was
    found; the repeated runs above are the reliable result.
- **A spike** (docker CLI, headscale 0.29.5 and tailscale v1.102.5, a
  throwaway lab, torn down): TLS from a lab CA, the embedded DERP, a
  user's node and a tagged node joining, the policy set from stdin, the
  markers beside an allow-all rule, and the bare `{"grants": []}`
  emptying the filter and closing the port.
- **Integration tests observed on 0.29.5 (2026-10-26)** (`go test -tags
  integration ./internal/engine/headscale/`), against Docker 26.1.5,
  all seven pass:
  - the startup lab (alice's laptop, a web server, a database): every
    node has its addresses and the marker; the allowed paths answer, each
    naming its peer; a port the policy doesn't allow between peers times
    out; a node with no path gets no route; the tag owners'
    `autogroup:admin` was lowered;
  - both markers survive beside an allow-all rule, as rules of their own,
    on every node;
  - `{"grants": []}`: the filter empties and the port closes, from a
    known state where it answered;
  - a node without the lab CA can't join
    (`TestNodesWithoutTheLabCACantJoin`), and tailscaled says
    `x509: certificate signed by unknown authority`;
  - a policy headscale rejects at parsing (an unknown field) is REFUSED,
    and the last good policy stays in force: what it denied is still
    denied, beside its positive control, and every filter keeps the last
    apply's marker. A policy rejected after it's installed, which
    0.29.5's fix covers, isn't tested;
  - research 0005's third policy, lowered, is accepted by headscale, and
    its surviving grant carries traffic;
  - a refused lowering isn't started.
- **The tests fail when the code is broken.** Nine faults were planted,
  one at a time, and each made a test fail:
  - no marker added;
  - IP sets kept in the copy;
  - role autogroups kept as tag owners;
  - nodes not given the lab CA;
  - peers not checked by the wait;
  - an unreadable filter source admitting nothing;
  - the default not made explicit for a policy with neither section;
  - a posture condition removing its whole rule;
  - the owner-versus-admin ambiguity ignored.
- **Fuzzing** `Lower` (parse, lower, re-apply the patch, re-parse, and
  check no role autogroup, IP set, test or unknown key is left) ran
  10.2 million inputs. The first runs found two inputs, a group named
  `ipset:` and a role autogroup as a group member; both are invalid in
  Tailscale too, headscale refuses them at `Start`, and they stay as
  regression cases.

## Alternatives

- **headscale's gRPC or REST API.** It needs an API key, and a listener
  reachable from the host, which an internal network doesn't give.
- **The official image's `containerboot`.** It takes the auth key in the
  environment, where `docker inspect` shows it.
- **Adding the lab CA to the system store.** Nodes would trust every
  public root too.
- **An address in the certificate rather than a name.** The address is
  known only after the node starts, and the files go in before.
- **Pinning addresses by a restart and a database edit now.** It needs a
  sandbox stop, copy and start, and a way to edit SQLite in a distroless
  image: #67.
- **A marker source inside the tailnet's range.** It survived too, but a
  user's rule on the range could cover it.
- **A counter for the marker's port.** A second process would start from
  the same number.
- **Role autogroups at M4, as 0016 had it.** Policies with role
  autogroups as tag owners couldn't run on headscale before then.
- **Lowering `autogroup:admin` to admins and owners.** Tailscale's docs
  don't say the owner is included.

## Given up

- **Pinned IPv4 on headscale**, until #67. Rules naming a device's
  address are REFUSED there.
- **Role autogroups in rules need every user's roles in lab.yaml.**
- **A policy with any key the typed copy doesn't understand is REFUSED
  on headscale**, even one headscale might accept.
- **A comment inside a list the lowering replaces is lost** in the
  engine's copy. The user's file is never changed.
- **The CA's certificate is valid for a year**, so a lab `up` leaves
  running keeps working. Its key is gone, so it can't sign anything else.
- **The control plane has no agent**, so nothing probes from it.
- **headscale 0.29.5 was pinned a day early**, for two fixes that apply.
