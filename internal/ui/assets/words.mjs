// What the page's outcomes, lines, rules and causes mean, in plain English
// (#89, #93). The outcomes say what docs/architecture.md's Results section
// says. Causes are keyed by the runner's and suite's cause codes, never
// parsed out of the runner's prose.

export const MEANING = {
  PASS: "Passed: the traffic did what the test expects, whether that's getting through or being blocked.",
  FAIL: "Failed: the traffic didn't do what the test expects. The policy and the test disagree.",
  UNKNOWN: "Unknown: the lab couldn't set up something the test depends on, such as a device it names, so the result can't be trusted either way.",
  REFUSED: "Not run: the lab's engine can't do something this test depends on, such as copy a rule of the policy or run an SSH check, so a result here could be wrong. It's neither a pass nor a fail.",
  skipped: "Skipped: a profile or flag left this test out of the run. It's still counted, so nothing goes missing.",
  unverified: "From the policy only: its rules allow this, but no test has sent traffic to prove it.",
};

// CAPABILITY says what a capability is, for "it uses …". This is the only
// copy: the page never shortens it.
export const CAPABILITY = {
  "grants-acls": "grants or ACLs", "users-groups": "users or groups",
  "autogroup-member": "autogroup:member or autogroup:self", "autogroup-tagged": "autogroup:tagged",
  "autogroup-shared": "autogroup:shared or synced groups", "role-autogroups": "a role autogroup such as autogroup:admin",
  posture: "a device posture condition", "ip-sets": "an IP set", routing: "routing (via, exit nodes or subnet routes)",
  ssh: "SSH rules", "ssh-localpart": "SSH logins tied to the user's name", "ssh-check": "SSH check mode",
  "ssh-recording": "SSH session recording", funnel: "Funnel", "node-attrs": "node attributes", "attr-config": "attrConfig",
  services: "services", "external-tailnets": "external tailnets", "app-grants": "app capabilities",
  "pinned-ipv4": "a fixed IPv4 address", "pinned-ipv6": "a fixed IPv6 address",
  "compiled-filter-dump": "a dump of each device's filter", "disable-ipv4": "disableIPv4", "policy-tests": "the policy's own tests",
};

export const up = (s) => String(s).toUpperCase();
export const unique = (xs) => [...new Set(xs)];
export const andList = (xs) => (xs.length < 2 ? xs.join("") : xs.slice(0, -1).join(", ") + " and " + xs[xs.length - 1]);
export const stop = (s) => String(s || "").replace(/\.$/, "");
export const capFirst = (s) => (s ? s[0].toUpperCase() + s.slice(1) : "");

// The protocols the planner knows by name (internal/model/policy).
const NAMED_PROTOCOLS = new Set(["tcp", "udp", "icmp", "igmp", "ipv4", "ip-in-ip", "egp", "igp", "gre", "esp", "ah", "sctp"]);

// protoName reads a protocol as the planner does: "tcp", "udp", another
// name it knows, or its IANA number 1 to 255; "" when none is given;
// null when it isn't one the planner can read, so the page can't claim it.
export function protoName(p) {
  if (p === undefined || p === null) return "";
  const s = String(p).trim().toLowerCase();
  if (!s) return "";
  if (s === "6") return "tcp";
  if (s === "17") return "udp";
  if (NAMED_PROTOCOLS.has(s)) return s;
  if (/^\d+$/.test(s)) {
    const n = Number(s);
    if (n >= 1 && n <= 255) return s;
  }
  return null;
}

// protocols is what a test asserts: its own list, or TCP.
export function protocols(t) {
  return t.protocols && t.protocols.length > 0 ? t.protocols : ["tcp"];
}

// onWords is the port a test is about: "TCP 5432", or
// "port 80 (TCP and UDP)". A policy test whose selector is "*" or a
// range has no single port to probe (port 0), so say that instead of
// printing "port 0".
export function onWords(t) {
  const ps = protocols(t);
  if (!t.port) {
    return ps.length === 1
      ? `a ${up(ps[0])} port that can't be probed`
      : `a port that can't be probed (${ps.map(up).join(" and ")})`;
  }
  return ps.length === 1 ? `${up(ps[0])} ${t.port}` : `port ${t.port} (${ps.map(up).join(" and ")})`;
}

// portLabel says a policy port in words: "tcp:80" is TCP 80, a bare
// port is any protocol on it, "*" every port. An open port whose TCP or
// UDP was proven (see untested) is the protocols other than those.
export function portLabel(o) {
  const p = o.port;
  if (p === "app") return "an app capability";
  if (p === "*") return "every port";
  const i = p.indexOf(":");
  if (i < 0) return o.except ? `protocols other than ${o.except.map((x) => up(protoName(x) || x)).join(" and ")} on ${p}` : "any protocol on " + p;
  const raw = p.slice(0, i), port = p.slice(i + 1);
  const proto = up(protoName(raw) || raw);
  return proto + " " + (port === "*" ? "every port" : port);
}

// shortPort is portLabel for a line on the map, where space is short.
export function shortPort(o) {
  const p = o.port;
  if (p === "*") return "all";
  const i = p.indexOf(":");
  if (i < 0) return p === "app" ? p : (o.except ? "other " : "any ") + p;
  const raw = p.slice(0, i);
  return up(protoName(raw) || raw) + " " + (p.slice(i + 1) === "*" ? "all" : p.slice(i + 1));
}

const list = (xs, all) => xs.map((x) => (x === "*" ? all : x)).join(", ");

// ruleSays is a rule in a sentence: who may reach what, on which ports,
// over an ACL's protocol when it names one.
export function ruleSays(r) {
  const on = r.ports && r.ports.length ? " on " + r.ports.map((p) => portLabel({ port: p })).join(", ") : "";
  const over = r.proto ? " over " + up(protoName(r.proto) || r.proto) : "";
  return `${list(r.src, "anyone")} can reach ${list(r.dst, "anything")}${over}${on}.`;
}

// ruleRef names a rule in a sentence: its author's words, or what it says.
export function ruleRef(r) {
  return r.comment ? `${r.id} (“${r.comment.replace(/\.$/, "")}”)` : `${r.id} (${ruleSays(r).replace(/\.$/, "")})`;
}

// ruleAt is the view's rule a results pointer, such as /grants/2, is in.
export function ruleAt(view, ptr) {
  // The engine's copy names the file's spelling (/ACLs/0), the view the
  // typed one (/acls/0).
  const p = (ptr || "").toLowerCase();
  return p && (view.rules || []).find((r) => p === r.pointer || p.startsWith(r.pointer + "/"));
}

// probed is what the run proved, from → to, as "tcp:5432": only a PASS
// or a FAIL proves anything, for each protocol its test asserts.
export function probed(from, to, run) {
  const seen = new Set();
  for (const t of (run && run.tests) || []) {
    if (t.skipped) continue;
    if (!(t.pairs || []).some((p) => p.from === from && p.to === to && (p.result === "PASS" || p.result === "FAIL"))) continue;
    for (const proto of protocols(t)) {
      const p = protoName(proto);
      if (p) seen.add(p + ":" + t.port);
    }
  }
  return seen;
}

// untested is a policy path's ports nothing proved, as {port, except}: a
// result on one port and protocol proves nothing about the others. A
// bare port is every protocol, so proving its TCP or UDP leaves the rest.
export function untested(ports, seen) {
  const out = [];
  for (const p of ports) {
    const i = p.indexOf(":");
    const n = i < 0 ? p : p.slice(i + 1);
    if (!/^\d+$/.test(n)) { out.push({ port: p }); continue; }
    if (i >= 0) {
      const proto = protoName(p.slice(0, i)) || p.slice(0, i).toLowerCase();
      if (!seen.has(proto + ":" + n)) out.push({ port: p });
      continue;
    }
    const done = ["tcp", "udp"].filter((x) => seen.has(x + ":" + n));
    out.push(done.length > 0 ? { port: p, except: done } : { port: p });
  }
  return out;
}

// sideSelector is the selector of the side an unresolved identity names:
// the test's `to` when the cause says the destination is unresolved, else
// its `from`. The map's ghost and the cause text both use this helper.
export function sideSelector(row) {
  const t = row.test || {};
  const to = row.side === "to";
  return (to ? t.to : t.from) || (to ? row.to : row.from) || "";
}

// refusalList is the pair's distinct refusal reasons, each with the
// policy rule its pointer names. Two entries for one rule and capability
// are one reason; two different rules or capabilities both show.
function refusalList(row) {
  if (row.refusals && row.refusals.length) return row.refusals;
  if (row.refusal) return [{ refusal: row.refusal, rule: row.rule || null }];
  return [];
}

// CAUSE says, for each cause code, the group's headline, why it stopped
// the row, and what would prove it. A code with no entry falls back to the
// runner's free text in the model.
export const CAUSE = {
  waiting: {
    title: () => "Not run yet",
    text: () => "The lab is up, and nothing has sent traffic for this yet.",
    prove: () => "Press Run, or use tailsuite test in this folder.",
  },
  notrun: {
    title: () => "Not in the last run",
    text: () => "The last run didn't include this test.",
    prove: () => "Run the tests again.",
  },
  skipped: {
    title: () => "Left out of this run",
    text: (row) => {
      const by = row.test.skippedBy;
      const profile = row.profile ? ` (the ${row.profile} profile)` : "";
      if (by && by.flag === "test") return `This run only runs the test “${by.value}”; the other tests are left out.`;
      if (by && by.flag === "skip") return `This run skips tests labelled ${by.value}${profile}.`;
      if (by && by.flag === "only") return `This run only runs tests labelled ${by.value}${profile}.`;
      if (by && by.flag === "run") return `This run's --run filter (${by.value}) left it out.`;
      return `This run left it out: ${row.test.skipped || row.detail || "a filter"}.`;
    },
    prove: (row) => {
      if (row.test.skippedBy && row.test.skippedBy.flag === "test") return "Run the tests to run every test again.";
      return "Run the tests without that filter, or under another profile.";
    },
  },
  unresolved: {
    title: (row) => {
      const id = sideSelector(row), kind = row.identity;
      if (kind === "no-device") return `No device for ${id} in this lab`;
      if (kind === "not-a-group") return `${id} isn't a group in the policy`;
      if (kind === "unbuildable") return `No lab device can stand in for ${id}`;
      if (kind === "conflict") return `${id} is both a device and a host`;
      return `${id} names nobody in this lab`;
    },
    text: (row) => {
      const id = sideSelector(row), kind = row.identity, side = row.side || "from";
      if (kind === "no-device") {
        return side === "to"
          ? `lab.yaml gives ${id} no device, so there's nowhere for this traffic to go on that side.`
          : `lab.yaml gives ${id} no device, so there's nothing to send this traffic from on that side.`;
      }
      if (kind === "not-a-group") return `The policy has no group named ${id}, so the test names nobody.`;
      if (kind === "unbuildable") return `${id} isn't something the lab builds, such as an IP set or autogroup:internet.`;
      if (kind === "conflict") return `${id} names a lab device and a policy host whose address isn't the device's, so it's ambiguous.`;
      return `lab.yaml has no device ${id}, and the policy doesn't use it as a user, group, tag or host.`;
    },
    prove: (row) => {
      const id = sideSelector(row), kind = row.identity, side = row.side || "from";
      if (kind === "no-device" || !kind) return `Add a device for ${id} to lab.yaml, or fix the test's ${side}.`;
      if (kind === "not-a-group") return `Add a group for ${id} to the policy, or fix the test's ${side}.`;
      if (kind === "unbuildable") return "Test a device, user, group or tag this lab has.";
      if (kind === "conflict") return "Make the host's address the device's, or rename one of them.";
      return `Add a device for ${id} to lab.yaml, or fix the test's ${side}.`;
    },
  },
  "no-port": {
    title: () => "The port can't be probed",
    text: () => "A test needs one port number to send traffic to.",
    prove: () => "Give the test one port, such as port: 443.",
  },
  "same-device": {
    title: () => "Same device on both sides",
    text: () => "Its source and destination are the same device, whose traffic to itself never meets a filter.",
    prove: () => "Name two different devices, or an identity that resolves to another one.",
  },
  "no-listener": {
    title: () => "Nothing listens on that port in the lab",
    text: () => "lab.yaml declares no listener on the port, so a blocked probe couldn't tell a deny from a dead service.",
    prove: () => "Add the listener to the target device in lab.yaml.",
  },
  tofu: {
    title: () => "This project can't be stood in for",
    text: () => "The project's tofu/ applies more than tailsuite's module, so the lab couldn't prove anything here.",
    prove: () => "Use tailsuite's module in tofu/, or test a project that does.",
  },
  unproved: {
    title: () => "The results were withdrawn",
    text: () => "The lab couldn't vouch for this run's results, so they're marked UNKNOWN rather than trusted.",
    prove: () => "Run the tests again.",
  },
  engine: {
    title: (row) => {
      const es = refusalList(row), r = (es[0] && es[0].refusal) || row.refusal || {};
      const rules = unique(es.map((e) => e.rule && e.rule.id).filter(Boolean));
      const caps = unique(es.filter((e) => !e.rule)
        .map((e) => CAPABILITY[e.refusal.capability] || e.refusal.capability).filter(Boolean));
      const parts = [];
      if (rules.length) parts.push(`can't copy ${andList(rules)}`);
      if (caps.length) parts.push(`doesn't support ${andList(caps)}`);
      if (!parts.length) return `${r.engine} refused this`;
      return `${r.engine} ${parts.join(" and ")}`;
    },
    text: (row) => {
      const es = refusalList(row), r = (es[0] && es[0].refusal) || row.refusal || {};
      const phrases = es.map(({ refusal: x, rule }) => {
        const what = CAPABILITY[x.capability] || x.capability;
        if (rule) {
          const how = x.change === "can't reproduce" ? `can only copy ${ruleRef(rule)} approximately` : `can't copy ${ruleRef(rule)}`;
          return { rule: true, s: `${how}, because it uses ${what}` };
        }
        return { rule: false, s: `doesn't support ${what}` };
      });
      if (phrases.length <= 1) {
        const p = phrases[0] || { rule: false, s: `doesn't support ${CAPABILITY[r.capability] || r.capability}` };
        if (p.rule) {
          const rule = es[0].rule, x = es[0].refusal;
          const how = x.change === "can't reproduce" ? `can only copy ${ruleRef(rule)} approximately` : `can't copy ${ruleRef(rule)}`;
          return `This lab runs on ${r.engine}, which ${how}, because it uses ${CAPABILITY[x.capability] || x.capability}. That rule could change what ${row.from} can reach on ${row.to}, so the lab's answer might not match your real tailnet.`;
        }
        return `This lab runs on ${r.engine}. It ${p.s}, which this needs.`;
      }
      const rulesCount = phrases.filter((p) => p.rule).length;
      const saying = phrases.map((p, i) => (i === 0 ? p.s : `it also ${p.s}`)).join("; ");
      let text = `This lab runs on ${r.engine}, which ${saying}.`;
      if (rulesCount) {
        text += ` ${rulesCount > 1 ? "Those rules" : "That rule"} could change what ${row.from} can reach on ${row.to}, so the lab's answer might not match your real tailnet.`;
      } else {
        text += " This needs them.";
      }
      return text;
    },
    prove: (row) => {
      const es = refusalList(row), r = (es[0] && es[0].refusal) || row.refusal || {};
      const caps = unique(es.map((e) => CAPABILITY[e.refusal.capability] || e.refusal.capability).filter(Boolean));
      const what = caps.length ? andList(caps) : CAPABILITY[r.capability] || r.capability;
      return `This needs an engine that takes ${what}. tailsuite capabilities lists what each one takes.`;
    },
  },
  moved: {
    title: () => "Listeners changed during the run",
    text: () => "A listener moved under the probes, so the result can't be vouched for.",
    prove: () => "Run the tests again, with nothing else changing the lab's listeners.",
  },
  "out-of-time": {
    title: () => "There was no time left for this path",
    text: (row) => (row.detail ? capFirst(stop(row.detail)) + "." : "There was no time left for this path."),
    prove: () => "Run the tests again.",
  },
  "needs-ssh": {
    title: () => "tailsuite can't check an SSH login yet",
    text: () => "This test expects an SSH check, and the lab can't complete one yet.",
    prove: () => "Waits on #59, the SSH probe.",
  },
  "no-probe": {
    title: (row) => `tailsuite can't probe ${up(row.half ? row.half.protocol : "that")} yet`,
    text: (row) => {
      const h = row.half || {}, proto = up(h.protocol);
      const ps = protocols(row.test).map(up);
      const halfs = (row.pair && row.pair.halves) || [];
      const seen = halfs.find((x) => x !== h && x.saw && x.saw !== "unknown");
      let on = "";
      if (seen) {
        const c = seen.control && seen.control.alive
          ? ` (${row.to} was up: it answered ${seen.control.from === row.to ? "itself" : seen.control.from})` : "";
        on = ` On ${up(seen.protocol)}, ${row.from} was ${seen.saw === "blocked" ? "blocked" : "let through"}${c}.`;
      }
      return `The test covers ${andList(ps)}.${on} ${proto} couldn't be probed, so the test isn't proven.`;
    },
    prove: (row) => {
      const h = row.half || {};
      return `Waits on #${h.issue || 56}, the ${up(h.protocol || "that")} probe.`;
    },
  },
  "probe-error": {
    title: () => "The probe couldn't run",
    text: () => "The probe failed before the target could answer, so the traffic proves nothing.",
    prove: () => "Run the tests again; if it keeps failing, the lab's nodes need a look.",
  },
  "other-peer": {
    title: () => "Something else answered",
    text: () => "A different device answered than the one that was probed, so the result can't be trusted.",
    prove: () => "Check the lab's addresses and listeners, then run the tests again.",
  },
  silent: {
    title: () => "The connection opened, then went quiet",
    text: () => "The target accepted the connection but never answered, so the result is unknown.",
    prove: () => "Check the listener the target serves, then run the tests again.",
  },
  "target-refused": {
    title: () => "The target refused the connection",
    text: () => "Nothing listened on that port, even though lab.yaml declares a listener there, so a block can't be told from a dead service.",
    prove: () => "Check the listener starts on that device, then run the tests again.",
  },
  "filter-may-admit": {
    title: () => "The target's filter may admit the source",
    text: () => "The probe was blocked, but the target's compiled filter has a rule that might let the source in, so the block may be the lab's fault rather than the policy's.",
    prove: () => "Run the tests again, after the lab's peers have settled.",
  },
  "filter-unreadable": {
    title: () => "The target's filter couldn't be read",
    text: () => "The probe was blocked, but the target's compiled filter couldn't be read to rule out a lab fault, so the block isn't proven.",
    prove: () => "Run the tests again; if it keeps failing, check the engine's filter dump.",
  },
  "control-dead": {
    title: () => "The target couldn't be shown alive",
    text: () => "The probe was blocked, but the positive control didn't show the target up on that port, so a dead service can't be ruled out.",
    prove: () => "Check the target's listener, then run the tests again.",
  },
};
