# 0066: OpenTofu's list says which routes are on

Status: **accepted** (2026-12-30). Built in #232, the first of three parts of
[#171](https://github.com/bulkhead-labs/tailsuite/issues/171). Amends
[0014](0014-tailnet-model-and-project-layout.md): the model has LANs, and a route
only an approver turns on isn't on in the lab;
[0015](0015-test-file-labels-profiles.md): what a test's `to` can be;
[0016](0016-engine-interface-capabilities.md) and
[0043](0043-tailscale-engine-and-cleanup.md): the rows for routing;
[0025](0025-headscale-engine.md): two more things headscale's copy leaves out;
[0032](0032-the-opentofu-module.md) and [0045](0045-release-pipeline.md): what a
change to the module commits; [0036](0036-intents-first-verdict-and-map.md): two
cause codes; [0044](0044-tofu-export-and-roundtrip.md): what an export writes;
[0053](0053-the-baseline-pack.md): one more rule that isn't clean; and
[0056](0056-names-in-rules.md) and [0063](0063-unreadable-is-never-nobody.md): the
one reader also reads approvers and machines behind a router.

## Context

Many tailnets have a subnet router: a device that leads to a network whose
machines run no Tailscale, such as an office with a printer. A project had no
place for one, and what tailsuite said beside one was wrong or missing. On
2026-12-29 and 30:

| What a project had | What happened |
|---|---|
| A rule to `10.20.0.10-10.20.0.20` | headscale rejected the policy, so the run ended with exit 3 |
| `routes` in `tofu/tailnet.auto.tfvars` | The project didn't load. OpenTofu on its own dropped them without a word |
| A changed `tailsuite.tf` in a new release | Every existing project would be REFUSED, since its own copy is one "no release shipped" |
| `via`, exit nodes and subnet routes | One capability, `routing`. Building subnet routes would have let the other two through |

**No lab builds a LAN yet.** This record settles what a project says, which routes
count as on, and which rules name a machine. Until the next part, every path to a
machine behind a router is REFUSED on both engines.

**Amended by [0069](0069-what-proves-a-path-behind-a-router.md):** on headscale,
labs build IPv4 LANs now, and paths to their machines are proven. So `subnet-routes`
is native there, below, and the other four capabilities are still refused on both.

## Decision

### A project describes the LAN, and `tofu/` turns the route on

```yaml
# lab.yaml (synthetic)
devices:
  office-router: { os: linux, routes: [10.20.0.0/24] }   # what it advertises
lans:
  office:
    range: 10.20.0.0/24
    router: office-router
    hosts:
      printer: { ip: 10.20.0.15, listen: [{ tcp: 9100 }] }
```

```hcl
# tofu/tailnet.auto.tfvars (synthetic)
devices = {
  office-router = { tags = ["tag:router"], routes = ["10.20.0.0/24"] }
}
```

- **Each fact is where 0014 puts it.** A device advertises a route itself, and no
  provider resource sets that, so it's in `lab.yaml`. Turning it on goes through
  the API, so it's in `tofu/`. The LAN is never exported or deployed.
- **Machines and devices share one set of names**, since tests, results and the
  page name both the same way.
- **`lab.yaml` is checked as a whole**, and each problem says what to write. A
  range has to be one the lab can build, so none that meets the addresses the
  lab's own devices have. That leaves out a
  [4via6](https://tailscale.com/docs/features/subnet-routers/4via6-subnets) route,
  whose addresses are all in `fd7a:115c:a1e0:b1a::/64`: production can have one,
  and the lab can't build it. The router has to advertise a route to each host.
- **`tofu/` takes any valid range**, IPv6, 4via6 and exit routes included, because
  it's production's. One that `lab.yaml` doesn't advertise gives a warning, which
  says to add it there only when the lab can have it. **No message says to take a
  route out of `tofu/`**, since the next apply would turn it off in production.

  **Amended by [0071](0071-exit-nodes-and-a-stand-in-internet.md):** for `0.0.0.0/0` and
  `::/0` it says to write `exit_node: true` in `lab.yaml`, which takes neither among a
  device's `routes`.

### Which routes are on

**A route is on when `lab.yaml` advertises it and `tofu/` lists exactly that range
for that device.** Nothing else turns one on in the lab.

`autoApprovers` can't decide it, because the engines act on it differently:

| | headscale 0.29.6 (measured) | Tailscale (its docs and its provider's) |
|---|---|---|
| An approver is added after the route is advertised | Turned on at once | "does not retroactively approve existing unapproved routes" |
| The approver is removed | The route stays on | Not said |
| OpenTofu's list doesn't have the route | Off, then on again at the next policy change | Its next apply turns it off: the provider wants auto-approved routes listed too |

- **A path over a route that isn't on is UNKNOWN**, with the cause
  `route-not-enabled`, whatever the test expects. It's no deny: the policy didn't
  say no. The reason gives the line to add to `tofu/`. It says when another
  router's route may lead there in production, and when an approver may have turned
  this one on there, or nobody can tell. No run shows this cause yet, because
  REFUSED comes first.
- **Approvers are read by the one reader**, `Resolver.Approves` in
  `internal/suite`. **Amended by [0069](0069-what-proves-a-path-behind-a-router.md):**
  a broken one is warned of when a project is read.

### The module, and the released one beside it

- **`tailsuite.tf` takes `routes`** and sets them with
  `tailscale_device_subnet_routes`, after the tags. The resource for tags keeps its
  address, so an upgrade changes nothing in production by itself.
- **It leaves a device with no `routes` alone.** Taking a device's last route out
  of the list turns it off, once.
- **A pull request that changes the module commits the released one** as
  `internal/tofu/shipped/<tag>/`, with its lock file. The release adds only the tag
  it builds, so a project with an older copy would be REFUSED otherwise. A test
  holds the released files' hashes.
- **The Tailscale engine applies them too**, to its throwaway tailnet, also a route
  that the lab's device doesn't advertise. Tailscale's API takes a route before
  it's advertised, and it then leads nowhere (Evidence).
- **Routes beside a module that ignores them are REFUSED**, and the message says to
  run `tailsuite upgrade tofu`.
- **In production the client that runs OpenTofu also needs the `devices:routes`
  scope.**

### Which rules name a machine behind a router

A machine has no tags and no user. Read as a device, `autogroup:member` would
name it. So `internal/suite/machines.go` has a closed list of its own, for a rule's
`dst`:

| In `dst` | Names a machine at `10.20.0.15`? | Why |
|---|---|---|
| `*`, `10.20.0.15`, `10.20.0.0/24`, `10.0.0.0/8`, or a host for one | Yes | Each opened the path on headscale. Tailscale's docs call `*` "any destination" |
| `10.20.0.0/29` | No | The probe timed out |
| A tag, a login, a group, a role, `autogroup:self`, `member` or `tagged` | No | They name devices. A router's tag covers only its own addresses |
| `autogroup:internet` | No. Can't tell for a public address | It opened nothing in a private range. Tailscale's docs say it has every public address, and no lab has shown whether a rule for it opens a subnet route to one (**amended by 0071**) |
| An IPv6 range | No. Beside an IPv4 one it changes nothing | It holds no IPv4 address |
| `10.20.0.5/24`: a range with a host's address in it | Can't tell | headscale reads the whole /24, and Tailscale's docs don't say |
| `10.20.0.10-10.20.0.20`, `::ffff:10.20.0.15` | Can't tell | headscale rejects the first, and the second opened nothing |
| An IP set, or any other form | Can't tell | As for a device (0056) |

- **Can't tell is REFUSED**, as in 0056.
- **A machine is only ever a destination.** A test from one can't load, and is
  UNKNOWN in the policy's own tests. `from: "*"` is every device.
- **A test can name one** by its name, its address, a range or a host.
- **A rule never names one by its name in `lab.yaml`**, which the policy has never
  heard of. A host that the policy defines is that host, in its rules and in its own
  `tests`, whatever a LAN calls its machines. Only a suite's test of a name that both
  have can't load, and a policy's test of a host that's nothing in the lab is
  UNKNOWN (`lan-conflict`).
- **A router is never tested against its own LAN**: what it sends there never
  meets the tailnet. The cause is `own-lan`.

### A LAN changes nothing of a test that isn't about it

`*` and a range name machines too, so describing a LAN gives a test like
`to: "*"` more paths. Each is REFUSED, and so is the test when none of its other
paths fails: a PASS would say that the printer was tried. Nothing else changes:

- **The suite still loads.** Only a test that names one machine, by its name or its
  own address, needs that machine to listen on its port. One that `*` or a range takes
  in keeps its path, with nothing to probe. It will be UNKNOWN (`no-listener`) on an
  engine that builds LANs, since silence there would look like a deny.

  **Amended by [0067](0067-ssh-logins.md#servers-and-accounts-in-the-lab):** a login to
  one machine can't load, whatever listens there, and one that `*` or a range takes in
  will be UNKNOWN as `no-ssh-server`.
- **The devices decide the protocol** of a test that has no `probe:`. When it's about
  machines alone and they differ, it's about TCP and UDP, each for the machines that
  listen for it.
- **The devices decide its labels** too, so no profile leaves out a test for what a
  LAN needs. A test of machines alone has theirs.

### `routing` becomes five capabilities

| Capability | What needs it |
|---|---|
| `subnet-routes` | Every path to a machine behind a router, **also when no rule names it**, so that an engine without routes never proves a deny |
| `exit-nodes` | `autogroup:internet`, and `autoApprovers.exitNode` |
| `via` | `via` on a grant |
| `ipv6-routes` | A path to a machine on an IPv6 LAN. The lab's probes are IPv4 |
| `overlapping-routes` | A path to a machine when two devices' routes to it are on. Which one carries the traffic can change, and with it whose filter decides |

All five are refused on both engines. Each has a test of its own, so that building
one can't let another through. A rule's IPv6 range needs none of them: Tailscale's
own example of a rule for subnet routers has one beside two IPv4 ranges, and it
opens no path the lab could try.

### A first-last range

**headscale's copy leaves out every rule with a range such as
`10.20.0.10-10.20.0.20`**, each host that is one, used or not, and the approvers of
a route written as one. headscale 0.29.6 rejects the whole policy over any of them,
wherever the addresses are. An approver changes no path, so nothing is REFUSED for
one that's left out. For a rule, only the paths that the rule may touch are REFUSED,
unless it was the policy's only rule or no other is left. Then the whole run is, as
[0016](0016-engine-interface-capabilities.md) has it for any rule: with none left,
headscale would deny everything. Tailscale's docs give such a range only for an IP
set. Its copy keeps the range as written, and nobody has asked its API about one.
**Amended by [0069](0069-what-proves-a-path-behind-a-router.md):** headscale's copy
leaves out every route's approvers, however the route is written.

### What a run says of a LAN

The matrix, the headline, the baseline checks and the diff are about devices alone
until [#173](https://github.com/bulkhead-labs/tailsuite/issues/173),
[#174](https://github.com/bulkhead-labs/tailsuite/issues/174) and
[#146](https://github.com/bulkhead-labs/tailsuite/issues/146). So for a project
with a LAN, and only for one:

- **`up`, `test` and `diff` warn of it.** Without that, a change that opens a
  printer to everyone would read as no change.
- **Their sentences say "between devices"**, or "on a device", where they'd
  otherwise count every path or port the project declares.
- **A `*` rule that leads to a LAN alone is UNKNOWN** in the wildcard check, since
  nothing tried it there. One that opens a device is judged by that device.
- **A machine isn't called a device.** "A device" in a sentence is one that runs
  Tailscale.

## Rejected

- **Turning a route on when an approver would.** The engines differ, above. And
  production's next apply goes by the list, so the lab would prove paths that are
  about to close.
- **Loading a route that isn't on as an error.** A project may well describe one
  that production is still to approve, and the rest of it should run.
- **FAIL for a path over a route that isn't on.** It would blame the policy.
- **Machines as devices with a flag.** Every reader of a device's tags and user
  would have to remember it, and the one that forgot would open or close a path.
- **Keeping `routing` for whatever isn't built.** Its name says nothing about what
  is missing, and one row can't be native for one part and refused for the rest.
- **Asking every machine that `*` takes in for a listener.** A project would stop
  loading the day it described its printer, and the way out would be a listener that
  the printer doesn't have.

## Evidence

- **headscale 0.29.6, clients 1.102.5** (2026-12-29 and 30), in throwaway labs with
  made-up ranges: the engines' table above, and each form in the table of names.
- **What headscale rejects** (`headscale policy check`, 2026-12-30): a first-last
  range as a source or a destination, in a grant or an ACL, inside the tailnet's
  range or outside it, IPv4 or IPv6, as an unused host, and as a route in
  `autoApprovers`. There it also rejects a bare address, a host's name and `*`:
  Tailscale's docs give only prefixes. (**Amended by
  [0069](0069-what-proves-a-path-behind-a-router.md):** its copy has no route approvers
  now, so none of these stops a run. tailsuite warns of them.) An integration test
  gives headscale the copy of a policy with several, on every pull request.
- **The module**, with the pinned provider and lock file, against a stand-in for the
  API on localhost, which shows only the calls: tags are sent first, then routes;
  a second apply changes nothing; an upgrade from the released module changes
  nothing; a route taken out sends an empty list for that device and leaves its tags
  alone. **No run has turned a route on in a real tailnet.** The third part of #171
  has to.
- **The released module** is the same in v0.1.0, v0.2.0 and v0.2.1.
- **A route that isn't advertised yet** (read 2026-12-30). Tailscale's
  [API reference](https://tailscale.com/api#tag/devices/POST/device/{deviceId}/routes)
  and the provider's page on `tailscale_device_subnet_routes` (0.29.2) both say that
  routes can be enabled before they're advertised, and "are not available for routing
  until the device in question" advertises them. No run has tried it.
- **Tailscale's docs** (read 2026-12-30): the
  [policy file](https://tailscale.com/docs/reference/syntax/policy-file) for `*`
  and for approvers, the
  [subnet routers](https://tailscale.com/docs/features/subnet-routers) page for the
  rule with an IPv6 range, and the provider's own page on
  `tailscale_device_subnet_routes` (0.29.2).

## Consequences

- A project can describe its LANs today. Its suite loads as before, and each result
  between two devices is what it was. A test of a LAN is REFUSED, and so is one that
  takes a LAN in with `*`, so they can't pass.
- `refusals[].capability` no longer says `routing` in the results.
- Nothing says when a project loads that `autoApprovers` may turn on a route that
  `tofu/` doesn't list. That's
  [#44](https://github.com/bulkhead-labs/tailsuite/issues/44).

  **Since #44 (2026-12-31)** a warning does. It names each route that `lab.yaml`
  advertises, `tofu/` doesn't list and `autoApprovers` may turn on in production, or
  says that tailsuite can't tell. It never says that the route is on there: by
  Tailscale's docs an approver acts when a route is first advertised. It's a warning
  and no error, for the reason under [Rejected](#rejected).

- The Tailscale engine still refuses a run for an approver its copy can't carry,
  such as `autogroup:admin`. The third part of #171 changes that.
