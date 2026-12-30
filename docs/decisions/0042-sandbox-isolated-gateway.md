# 0042: Isolated lab networks from the host gateway on Docker 28+, with a warning on older engines

Status: **accepted** (2026-12-21). Settles #54. Amends
[0019](0019-docker-sandbox.md).

## Context

- **0019 made lab networks internal:** no route out of the host, and on
  the Docker Engines the sandbox accepts, no DNS out either.
- **Docker still gave an internal bridge an address on the host**, the
  network's gateway. Its internal-network rules drop only forwarded
  traffic, so a node could connect to a host service listening on all
  interfaces, such as a resolver or a proxy. That's a way out of the lab
  (CLAUDE.md rule 3). Nothing tailsuite runs sends traffic there, and
  tailscaled doesn't on its own; it was still a gap, found in the third
  review of #51.
- **Docker Engine 28.0 (API 1.48) added**
  `com.docker.network.bridge.gateway_mode_ipv4=isolated` (and
  `..._ipv6`), for internal bridge networks. The bridge gets no address on
  the host, so there is no host address to reach (moby/moby#49262).
- **Some users and tests still run Docker 26** (this development VM has
  26.1.5, API 1.45); CI runners have Docker 28+.
- **Podman's compatible API is not Docker.** Its network-create options
  don't include Docker's gateway modes; it passes bridge options to
  netavark, which doesn't implement this one.

## Decision

- **Detect support from the engine, once per sandbox.**
  - Podman's engine component (`Podman Engine`) means no isolated gateway
    support.
  - Otherwise the Docker server's API version decides: 1.48 or later has
    the option. If the API version can't be parsed, the engine version is
    the fallback: 28.0.0 or later, with 28.0.0 prereleases treated as
    before 28.0.0, as `checkEngineVersion` does for 26.0.0. (A Docker 28
    prerelease reports API 1.48, which decides it.)
  - The capability is stored on the sandbox (`NewFor` and `Attach`), not
    looked up per network.
- **Only internal lab networks get the option, and only where it's
  supported.**
  - `CreateNetwork` sets `Options["com.docker.network.bridge.gateway_mode_ipv4"] = "isolated"`
    for a network without `Internet` on a supporting Docker Engine.
  - A network with `Internet` (the Tailscale engine's WAN) keeps its
    gateway: it needs a route out.
  - Lab networks are IPv4-only today, so there is no IPv6 gateway to
    isolate and no `gateway_mode_ipv6` is set. If lab networks get IPv6,
    they get `gateway_mode_ipv6=isolated` too.
  - On an older engine or Podman the option is never sent: engines that
    don't support it may reject a network create. Existing networks are
    left unchanged by `Attach`; a lab created before this change keeps
    its host gateway until `tailsuite down` and `up` recreate it.

  **Amended by [0068](0068-a-lan-in-the-lab.md):** in a lab with a LAN, the internal networks
  are `macvlan` ones, which the host isn't on, on every Docker version. They can't be made
  on Podman.

- **Don't refuse older engines.** Docker 26 and 27 and Podman keep
  running, as they did before; tailsuite warns where a lab starts instead.
  - `up`, and `test` when it starts its own lab, print one warning to
    stderr per lab start:
    `tailsuite: warning: internal lab networks on Docker <28 still let nodes reach host services through the bridge gateway; Docker 28+ (API 1.48+) isolates it (this engine is <version>)`.
  - Podman's warning says Podman doesn't support Docker 28's isolated
    gateway option and internal lab networks still let nodes reach host
    services through the bridge gateway.
  - The warning is on stderr, not part of the run's results: stdout and
    `tailsuite test --json` keep their shape. `test` attaching to `up`'s
    lab doesn't repeat it; that lab's start warned already.
  - With `up --detach` the detached holder records the warning in the lab
    state instead of its log, and the `up` that started it prints it once
    on its own stderr. The holder's log is copied to that `up`'s stdout,
    so keeping the warning out of the log preserves stdout's shape.
- **Decision 0019 is amended, not rewritten:** its "Given up" and
  "one way out" now point here.

## Why

- **Rule 3 wants no way out of the lab.** On Docker 28+, isolated gateway
  mode makes that a property of the network even for traffic tailsuite
  doesn't send.
- **Refusing older engines outright would break existing users and
  tests** on Docker 26 for a gap tailsuite doesn't use. Running with a
  clear warning keeps them working without hiding the gap.
- **Not sending the option on Podman or older engines avoids network
  creations that fail** on an option the engine doesn't implement.
- **A stderr warning keeps machine-readable output stable** while still
  stating the gap where the lab starts.

## Evidence (checked 2026-12-21)

- **Docker Engine 28.0.0** release notes and moby/moby#49262 (merged
  2025-02-05, released in 28.0.0 on 2025-02-20): bridge driver options
  `com.docker.network.bridge.gateway_mode_ipv4` and
  `..._ipv6` accept `isolated` only on an internal network, and the
  bridge gets no address on the host. API 1.48 is Docker 28.
- **Podman's `network create` documentation** lists only `vlan`,
  `isolate` and the `com.docker.network.bridge.name` and
  `com.docker.network.driver.mtu` Docker-compatible options; it has no
  gateway mode. Netavark rejects unknown bridge options in strict-
  isolation mode. Tailsuite's Podman warning matches: the gap remains and
  no unsupported option is sent.
- **Unit tests** cover the support boundaries: Docker 26/27/28 and
  28 prereleases, API 1.47/1.48/1.49/1.48.0/2.0, the API version taking
  precedence with version fallback, Podman with API 1.48 and 1.56, the
  option set only on internal networks of supporting engines, the
  warning text, its stderr helper, the detached holder leaving it to the
  starting `up` once through the lab state, and the state round-trip.
- **Integration test**
  `TestInternalNetworkIsolatedFromHostGateway`, in
  `internal/sandbox/docker/integration_test.go`: on Docker 28+ it creates
  an internal lab network and checks the option, starts a node on it and
  on a network with Internet, listens on the host on all interfaces,
  proves the same listener answers the host and that the node reaches it
  through the non-isolated network's gateway (the positive control), and
  checks the node can't reach it through the internal network's gateway
  address. It fails, rather than passing as a deny, if the node lacks
  `nc` or `timeout` or the probe can't run (status 125-127). On an engine
  without isolated gateway mode it skips with the warning as its reason.
  Against local Docker 26.1.5 (API 1.45) it skips as intended; CI's
  runners have Docker 28+.
- **CLI integration tests** check the warning streams on older engines:
  `test`'s own lab and `up` (foreground and `--detach`) print the
  warning once on stderr, never on stdout, and `test` attaching to a lab
  doesn't repeat it; a detached holder's log stays clean.

## Alternatives

- **Refuse Docker < 28 and Podman.** Fail-closed, but breaks existing
  Docker 26 users and tests for a gap tailsuite doesn't use, and leaves
  no warning path for intentionally running on Podman.
- **Send the option unconditionally and ignore a failed create.** Hides
  failures and can leave a lab with no network; sending only on detected
  support is explicit.
- **Use `com.docker.network.bridge.inhibit_ipv4=true` on older engines.**
  It removes the IPv4 host address on some older Docker Engines but is IPv4-only
  and not what #54 asks for; older engines keep the gap and the warning
  instead. If tailsuite later wants to narrow old-engine gaps, that's a
  separate change with its own evidence.
- **Put the warning in the run's warnings (`test --json`, text report).**
  That changes machine-readable results for a property of the host, not
  the tests; stderr is where startup messages already go.

## Given up

- **Docker Engines older than 28.0 (API 1.48) and Podman still let nodes
  reach host services through the internal bridge gateway.** `up` and
  `test` state the gap where a lab starts.
- **Existing lab networks aren't changed.** Docker can't change gateway
  mode on an existing network, and `Attach` leaves it alone; a lab needs
  `tailsuite down` and `up` (or a new `test` lab) to get isolation.
- **IPv6 isn't isolated yet**, because lab networks don't enable IPv6
  today. Adding IPv6 to lab networks needs the matching
  `gateway_mode_ipv6=isolated` option.
- **Podman isn't checked for an equivalent isolation option**; its
  internal networks keep the host gateway gap.
