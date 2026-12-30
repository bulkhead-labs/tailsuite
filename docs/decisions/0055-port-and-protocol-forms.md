# 0055: Ports and protocols: what's read, proven and refused

Status: **accepted** (2026-12-28). Built in #141. Amends
[0016](0016-engine-interface-capabilities.md) (the row for grants, ACLs and
ports), [0025](0025-headscale-engine.md) and
[0043](0043-tailscale-engine-and-cleanup.md) (what refuses a run),
[0046](0046-journey-suite-and-ci-triggers.md) (what the nightly and branch jobs
run), [0050](0050-the-headline.md) (a grant of `0-65535` is unclear),
[0054](0054-the-matrix-on-the-page.md) (what the one reader takes) and
[0056](0056-names-in-rules.md) (a `null` in place of an ACL's `dst`, or in it,
refuses the run).

## Context

- **Both engines passed ports and protocols on unread.** headscale 0.29.6 took
  every form Tailscale documents. Nothing had proven what each one opens, on
  either engine.
- **headscale also takes spellings Tailscale documents nowhere**, such as
  `"ip": ["80,443"]`, and opens both ports. Tailscale rejects that one
  (2026-12-29, below). A test could pass on a policy Tailscale wouldn't save.
- **The agent sends TCP, UDP and pings** ([0049](0049-udp-and-icmp-probes.md)).
  Tailscale documents nine more protocol names, and any number from 1 to 255.

## Decision

1. **A run starts only when every port and protocol in the policy's grants and
   ACLs is in a form Tailscale's docs give.** Any other spelling refuses the
   whole run on both engines, before a lab starts, and names the place in the
   file. Leaving out only that rule would answer for a policy nobody wrote.

   **Amended by [0063](0063-unreadable-is-never-nobody.md):** an ACL's `action` is held
   to the same, and `accept` is the only one the docs give.

2. **One reader decides** (`internal/model/policy/ports.go`): the engines, the
   allow-all line, the wildcard check and the page all use it.
3. **A form is proven by traffic where the lab has a probe**: TCP, UDP and
   ping. For any other protocol, the lab proves that TCP and UDP stay
   closed on the ports it tries, and that a ping passes. **A test or a path over that protocol
   itself is UNKNOWN**, and says there's no probe for it.
4. **One table in Go holds every form** (`internal/engine/portforms`), and both
   engines' `TestPortForms` run it.

## The forms

From the [grants](https://tailscale.com/docs/reference/syntax/grants) page
(last validated 2026-01-05) and the
[policy file](https://tailscale.com/docs/reference/syntax/policy-file) page
(2026-04-08), both checked 2026-12-28.

**headscale** is what 0.29.6 did in a lab on 2026-12-28. "Proven" means its
compiled filter held exactly what the last column says, and TCP and UDP probes
on eight ports, and a ping, agreed.

**Tailscale** is what its service, with 1.102.5 clients, did with the same test
on a throwaway tailnet on 2026-12-29
([run 52433323334](https://github.com/bulkhead-labs/tailsuite/actions/runs/52433323334),
on `90a248e`). It took every form, and all 61 cases passed, each at the first
try. So the headscale column holds for Tailscale too, in every row but A8.

| # | Form | headscale 0.29.6, and Tailscale | What it opens |
|---|---|---|---|
| G1 | Grant `*` | Proven | Every port over TCP and UDP, and ping |
| G2 | `8080`. A bare `47` is port 47, not GRE | Proven | That port over TCP and UDP, and ping |
| G3 | `8080-8090`, `1-65535` | Proven | Those ports over TCP and UDP, and ping |
| G4 | `tcp:*`, `udp:*` | Proven | Every port of that protocol, and ping |
| G4 | `icmp:*` | Proven | Ping. No TCP or UDP port |
| G4 | `sctp:*`, `igmp:*`, `ipv4:*`, `ip-in-ip:*`, `egp:*`, `igp:*`, `gre:*`, `esp:*`, `ah:*` | Filter, closed TCP and UDP, and ping proven. The protocol's own traffic: UNKNOWN | That protocol, and ping |
| G5, G6 | `tcp:8080`, `udp:8080-8090` | Proven | Those ports of that protocol, and ping |
| G5, G6 | `sctp:8080`, `sctp:8080-8090` | As `sctp:*` | Those SCTP ports, and ping |
| G7 | By number: `6:8080`, `17:8080-8090`, `1:*` | Proven | The same as by name |
| G7 | `47:*`, `132:8080`, `16:*`, `255:*` | As `gre:*` | That protocol, and ping |
| G8 | Several entries | Proven | All that each one opens |
| G9 | `app` with no `ip` | The filter opens no port. A test that such a grant could affect is still REFUSED (#144) | No port |
| A1, A4 | ACL `host:*` with no `proto` | Proven | Every port over TCP and UDP, and ping |
| A2, A3 | `proto` by name or number (`"6"`), for TCP, UDP and ICMP | Proven | The same as in a grant |
| A2, A3 | The other names, `"47"`, `"132"`, `"16"`, `"255"` | As in a grant | The same as in a grant |
| A5, A7 | `host:8080`, `host:8080-8090` | Proven | Those ports |
| A6 | `host:8080,8090`, and with a range: `host:47,8080-8090` | Proven | Each one listed |
| A8 | Only TCP, UDP and SCTP take ports; the rest take only `*` | headscale rejects an ACL that breaks it, and takes a grant that does. Tailscale takes both | REFUSED by tailsuite |
| A9 | The older `users` and `ports` | Proven, moved to `src` and `dst` (0025) | The same |

- **`icmp` is in neither page's list of names.** The grants page uses `icmp:*`,
  and the policy file page uses it in `tests`, so it counts as documented.
- **`"ip": ["*:*"]` is in one example** ([subnet
  routers](https://tailscale.com/docs/features/subnet-routers), checked
  2026-12-29), and no page says what it means. headscale 0.29.6 rejects `*` as a
  protocol, and no lab has run it on Tailscale, so it refuses the run. The refusal
  says that, and to write `*`.
- **A list that mixes ports and ranges isn't shown in the docs.** It's read as
  A6 and A7 together. Tailscale takes it, and it opens just that (2026-12-29).
- **Every rule here lets a ping through**, apart from an app grant: the client
  matches a ping by its two addresses alone (`wgengine/filter/match.go`,
  v1.102.5). The docs say the same: "If traffic is allowed for a given pair of
  IP addresses, then ICMP will also be allowed."
- **The pings are IPv4.** That a rule with no protocol also covers ICMPv6 is
  read in the filter, not proven by traffic.
- **What the test doesn't prove, on either engine:** that traffic over SCTP, GRE
  or any other protocol but TCP, UDP and ICMP gets through, or is stopped. For
  those, the filter holds the rule, and that's all. TCP and UDP are tried on
  eight ports, not on all of them. For an app grant (G9) only the filter is
  read, and no traffic is sent.

## What refuses a run

headscale's answers are from `headscale policy check`, 0.29.6, 2026-12-28.
Tailscale's answers to the same rules are in the next section.

| Written | headscale takes | headscale rejects |
|---|---|---|
| Commas in a grant | `80,443`, `tcp:80,443` | `*,80` |
| Port 0 | `0-90`, `0-65535` | `0`, `tcp:0` |
| A malformed port or range | `80--90`, `+80`, `080`, `:80` | `80-`, `-80`, `90-80`, `80-90-100`, `65536`, `" 80"`, empty, `http`, `*:80`, `tcp`, `tcp:`, `tcp:80:90` |
| A protocol the docs don't name | `fc:*`, `ipv6-icmp:*` | `quic:*`, `dccp:*`, `0:*`, `256:*`, `06:80`, `TCP:80` |
| Ports on a protocol that takes none | Grants: `icmp:80`, `gre:80`, `47:80`, `16:1-65535` | ACLs: `icmp` with `host:80`, `gre` with `host:1-65535` |
| An ACL's `proto` | `""`, `TCP`, `06`, `fc`, `ipv6-icmp` | `0`, `256`, `*`, `quic`, `null` |
| An ACL's ports | `0-90`, `0-65535`, `80--90`, `+80`, `080` | `0`, `80-`, `-80`, `90-80`, `65536`, `80,`, `,80`, `"80, 443"`, `*,80`, `80,*`, `http`, none |
| Nothing there | An ACL with `"dst": null` | A grant with neither `ip` nor `app`: `"ip": []` or `"app": {}` alone; `"ip": null`; a `null` in a grant's `ip` or an ACL's `dst` |

**Three rules with nothing in them don't refuse the run**: an ACL with no `dst`,
one with `"dst": []`, and an ACL that is itself `null`. headscale takes all
three, and there's no port or protocol in them to read. Only `"dst": []` names
nobody: for the other two, every pair the rule could be about is REFUSED
([0056](0056-names-in-rules.md)).

### What Tailscale answers

**Tailscale takes 17 of the 77 rules tailsuite refuses**, and rejects the other
60. That's what its `/acl/validate` said on 2026-12-29, in the run above
(`TestPortFormsRefused`). A refusal by tailsuite says only that the docs give no
such form, never that Tailscale refuses it.

| Tailscale takes | headscale takes it too | headscale rejects it |
|---|---|---|
| In a grant's `ip` | `080`, `ipv6-icmp:*`, `icmp:80`, `gre:80`, `47:80`, `16:1-65535` | `" 80"`, `*:80`, `TCP:80` |
| An ACL's `proto` | `""`, `TCP`, `ipv6-icmp` | `null` |
| An ACL's ports | `080` | `icmp` with `host:80`, `gre` with `host:1-65535` |
| Nothing there | `"dst": null` | |

- **Taken says only that the policy is valid.** No lab ran these rules, so what
  each one opens on Tailscale isn't known.
- **Tailscale rejects 14 that headscale takes**: in a grant, `80,443`,
  `tcp:80,443`, `0-90`, `0-65535`, `80--90`, `+80`, `:80` and `fc:*`; as an
  ACL's `proto`, `06` and `fc`; as an ACL's ports, `0-90`, `0-65535`, `80--90`
  and `+80`. On these a headscale lab would have answered for a policy Tailscale
  won't save.
- **One answer isn't about the port.** The rule with port 0 under the older
  `ports` is written with `src`, and Tailscale rejected it for mixing old names
  and new.

## How it's proven

- **Six nodes: four sources, a target and a control.** Each round applies one
  policy with four forms, one for each source.
- **Each form is checked twice**: what the target's compiled filter opens for
  that source, and what gets through. The traffic is TCP and UDP to eight ports
  (below, at both ends of, inside and above the range, 1, 47 and 65535), and a
  ping.
- **Each closed port has two positive controls**, over the same protocol: the
  control node reaches it, and the target reaches its own listener. A closed
  ping is the one from the target back to each source, which no rule allows.
- **One odd answer costs one case.** A form that the control plane rejects, or
  that opens nothing, is reported, and its traffic left out. What a round can't
  settle (a policy that isn't saved or never arrives, a tunnel that never comes
  up, a lost result, a positive control that isn't answered) is tried once more,
  alone, after every round, and **fails if it isn't settled then**. Each step
  gets at most its share of the time left. Unit tests check this on a fake
  engine that answers oddly.
- **Traffic is judged only while the target's filter holds the round's own
  marker**, before the probes and after them. If the wait for the lab to be ready
  runs out, a case can still pass: the target and its source must both hold the
  policy, and every probe and control must do as it should.
- **The refused rules are asked about on a tailnet of their own on Tailscale**
  (`TestPortFormsRefused`), and before the cases on headscale. The test logs the
  answers and fails on none of them, so a change in one shows only in the log.
- **The table can fail.** With seven of its entries changed, the five that
  stated something false each failed, and the true one still passed. The
  seventh was a protocol headscale doesn't know: it was reported, and the other
  forms still ran.
- **On headscale it runs on every pull request that is ready for review.** On
  Tailscale it runs nightly and in each `branch-run`.

## Considered and rejected

- **Leaving it to the engine.** headscale takes 25 of the spellings above, none of
  which the docs give a form for.
- **Reading as Tailscale's open-source parser does.** Its errors match
  answers from the service in headscale's test data, which suggests that the
  service uses it. But it reads one grant entry, and knows no ACL lists.
- **An SCTP probe.** It needs a kernel module on the user's own machine.
- **Calling an unprobed protocol open because the filter holds it.** That's
  reading the policy back, not proving it
  ([0001](0001-truth-over-mocks.md)).

## Consequences

- A policy with an undocumented spelling can't be tested until it's rewritten,
  even where Tailscale takes it, as it does 17 of those above. The refusal says
  how to write it.
- When Tailscale documents a new form, tailsuite refuses it until the reader
  and the table have it.
