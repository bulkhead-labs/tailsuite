// What the page's outcomes, lines and rules mean, in plain English (#89).
// The outcomes say what docs/architecture.md's Results section says.

export const MEANING = {
  PASS: "Passed: the traffic did what the test expects, whether that's getting through or being blocked.",
  FAIL: "Failed: the traffic didn't do what the test expects. The policy and the test disagree.",
  UNKNOWN: "Unknown: the lab couldn't set up something the test depends on, such as a device it names, so the result can't be trusted either way.",
  REFUSED: "Not run: the lab's engine can't do something this test depends on, such as copy a rule of the policy or run an SSH check, so a result here could be wrong. It's neither a pass nor a fail.",
  skipped: "Skipped: a profile or flag left this test out of the run. It's still counted, so nothing goes missing.",
  unverified: "From the policy only: its rules allow this, but no test has sent traffic to prove it.",
};

// CAPABILITY says what a capability is, for "it uses …".
const CAPABILITY = {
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

// portLabel says a policy port in words: "tcp:80" is TCP 80, a bare
// port is any protocol on it, "*" every port. An open port whose TCP or
// UDP was proven (see untested) is the protocols other than those.
export function portLabel(o) {
  const p = o.port;
  if (p === "app") return "an app capability";
  if (p === "*") return "every port";
  const i = p.indexOf(":");
  if (i < 0) return o.except ? `protocols other than ${o.except.map((x) => x.toUpperCase()).join(" and ")} on ${p}` : "any protocol on " + p;
  const proto = p.slice(0, i).toUpperCase(), port = p.slice(i + 1);
  return proto + " " + (port === "*" ? "every port" : port);
}

// shortPort is portLabel for a line on the map, where space is short.
export function shortPort(o) {
  const p = o.port;
  if (p === "*") return "all";
  const i = p.indexOf(":");
  if (i < 0) return p === "app" ? p : (o.except ? "other " : "any ") + p;
  return p.slice(0, i).toUpperCase() + " " + (p.slice(i + 1) === "*" ? "all" : p.slice(i + 1));
}

// protocols is what a test asserts: its own list, or TCP.
function protocols(t) {
  return t.protocols && t.protocols.length > 0 ? t.protocols : ["tcp"];
}

// probeLabel is what a test asserts, as "TCP 5432" or "UDP 53"; an HTTP
// probe of TCP says HTTP.
export function probeLabel(t, p) {
  const ps = protocols(t);
  const proto = p.probe === "http" && ps.length === 1 && ps[0] === "tcp" ? "HTTP" : ps.map((x) => x.toUpperCase()).join("+");
  return t.port ? proto + " " + t.port : proto;
}

const list = (xs, all) => xs.map((x) => (x === "*" ? all : x)).join(", ");

// ruleSays is a rule in a sentence: who may reach what, on which ports.
export function ruleSays(r) {
  const on = r.ports && r.ports.length ? " on " + r.ports.map((p) => portLabel({ port: p })).join(", ") : "";
  return `${list(r.src, "anyone")} can reach ${list(r.dst, "anything")}${on}.`;
}

// ruleRef names a rule in a sentence: its author's words, or what it says.
export function ruleRef(r) {
  return r.comment ? `${r.id} (“${r.comment.replace(/\.$/, "")}”)` : `${r.id} (${ruleSays(r).replace(/\.$/, "")})`;
}

// ruleAt is the view's rule a results pointer, such as /grants/2, is in.
function ruleAt(view, ptr) {
  // The engine's copy names the file's spelling (/ACLs/0), the view the
  // typed one (/acls/0).
  const p = (ptr || "").toLowerCase();
  return p && (view.rules || []).find((r) => p === r.pointer || p.startsWith(r.pointer + "/"));
}

// refused says why a pair didn't run, from its refusals' fields: one
// sentence per rule and capability, since a rule the engine leaves out
// is often refused for its capability too.
function refused(p, view) {
  const seen = new Set(), rs = (p.refusals || []).filter((r) => {
    const k = (r.rule || "").toLowerCase() + " " + r.capability;
    return !seen.has(k) && seen.add(k);
  });
  if (rs.length === 0) return p.reason || MEANING.REFUSED;
  const why = rs.map((r) => {
    const what = CAPABILITY[r.capability] || r.capability;
    const rule = ruleAt(view, r.rule), name = rule ? ruleRef(rule) : r.rule ? `the policy's ${r.rule.slice(1)}` : "";
    if (!name) return `this lab runs on ${r.engine}, which doesn't support ${what}, and the test needs it.`;
    const how = r.change === "can't reproduce" ? `can only copy ${name} approximately` : `can't copy ${name}`;
    return `this lab runs on ${r.engine}, which ${how}, because it uses ${what}. That rule could change what ${p.from} can reach on ${p.to}, so the lab's answer might not match your real tailnet.`;
  });
  return why.join(" ") + " Another engine may run it: tailsuite capabilities lists them.";
}

// whyNot is a test's reason in short, for the test list: a refused
// pair's in plain words, or the reason as it is.
export function whyNot(t, view) {
  const p = (t.pairs || []).find((x) => x.result === "REFUSED" && (x.refusals || []).length);
  if (t.result !== "REFUSED" || !p) return t.reason || t.skipped || "";
  const r = p.refusals.find((x) => x.rule) || p.refusals[0], rule = ruleAt(view, r.rule);
  return `${p.from} → ${p.to} wasn't run: this lab runs on ${r.engine}, which can't copy ${rule ? rule.id : "a feature it needs"} (it uses ${CAPABILITY[r.capability] || r.capability}). Select the test for more.`;
}

// control is a blocked pair's positive control, in words, or "".
function control(p) {
  for (const half of p.halves || []) {
    const c = half.control;
    if (!c || !c.alive) continue;
    return `, and ${p.to} was shown to be up (it answered ${c.from === p.to ? "itself" : c.from}), so the block is real`;
  }
  return "";
}

// provesPair is what one test's result on one pair proves.
export function provesPair(t, p, view) {
  const how = probeLabel(t, p), deny = t.expect === "deny";
  const reason = p.reason || t.reason;
  switch (p.result) {
    case "PASS":
      return deny ? `Blocked, as expected: ${p.from} couldn't connect to ${p.to} on ${how}${control(p)}.`
        : `Allowed, as expected: ${p.from} connected to ${p.to} on ${how}.`;
    case "FAIL":
      return deny ? `Failed: the test expects ${p.from} to be blocked from ${p.to} on ${how}, but it got through.`
        : `Failed: the test expects ${p.from} to reach ${p.to} on ${how}, but it couldn't.` + (reason ? " " + reason + "." : "");
    case "REFUSED":
      return `Not run on ${how}: ` + refused(p, view);
    default:
      return `Not proven either way on ${how}: ${reason || MEANING.UNKNOWN}`;
  }
}

// probed is what the run proved, from → to, as "tcp:5432": only a PASS
// or a FAIL proves anything, for each protocol its test asserts.
export function probed(from, to, run) {
  const seen = new Set();
  for (const t of (run && run.tests) || []) {
    if (t.skipped) continue;
    if (!(t.pairs || []).some((p) => p.from === from && p.to === to && (p.result === "PASS" || p.result === "FAIL"))) continue;
    for (const proto of protocols(t)) seen.add(proto + ":" + t.port);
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
      if (!seen.has(p.slice(0, i).toLowerCase() + ":" + n)) out.push({ port: p });
      continue;
    }
    const done = ["tcp", "udp"].filter((x) => seen.has(x + ":" + n));
    out.push(done.length > 0 ? { port: p, except: done } : { port: p });
  }
  return out;
}

// lines is the map's lines: one per direction, from → to, holding every
// test result on it and the policy's ports nothing has proven. Each says
// what the policy and tests expect: something allowed (an arrow) or all
// of it blocked (a bar), whatever the traffic did; how far it's proven, and a label with a mark per port:
// ✓ allowed, ✕ blocked, then ? not proven or ! failed.
export function lines(view, run) {
  const by = new Map();
  const get = (from, to) => {
    const k = from + ">" + to;
    if (!by.has(k)) by.set(k, { from, to, tests: [], open: [], rules: [] });
    return by.get(k);
  };
  for (const t of (run && run.tests) || []) {
    if (t.skipped) continue;
    for (const p of t.pairs || []) get(p.from, p.to).tests.push({ t, p });
  }
  for (const path of view.paths || []) {
    const l = get(path.from, path.to);
    l.rules = path.rules || [];
    l.open = untested(path.ports || [], probed(path.from, path.to, run));
  }
  const out = [];
  for (const l of by.values()) {
    const marks = [];
    const mark = (m) => { if (!marks.includes(m)) marks.push(m); };
    for (const { t, p } of l.tests) {
      mark(probeLabel(t, p) + (t.expect === "deny" ? " ✕" : " ✓") + (p.result === "PASS" ? "" : p.result === "FAIL" ? "!" : "?"));
    }
    // A port a test tried, whatever its result, is marked by the test.
    const tried = new Set(l.tests.flatMap(({ t }) => protocols(t).map((x) => x + ":" + t.port)));
    for (const o of l.open) if (o.except || !tried.has(o.port.toLowerCase())) mark(shortPort(o) + " ✓?");
    const results = l.tests.map(({ p }) => p.result);
    l.label = marks.join("\n");
    l.allows = l.open.length > 0 || l.tests.some(({ t }) => t.expect !== "deny");
    l.state = results.includes("FAIL") ? "fail"
      : results.some((r) => r !== "PASS") ? "unproven"
        : l.open.length > 0 ? "unverified" : "proven";
    out.push(l);
  }
  return out.sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to));
}

// provesLine is everything one line says: which way it goes, the rules
// behind it, what each test found, and what's left unproven.
export function provesLine(l, view, all) {
  const back = all.some((x) => x.from === l.to && x.to === l.from);
  const out = [{ text: `One way: what ${l.from} can open on ${l.to}. Replies come back on the same connection. `
    + (back ? `${l.to} → ${l.from} is its own line.` : `There's no line back: no rule on the map or test covers ${l.to} → ${l.from}.`) }];
  const rules = l.rules.map((id) => (view.rules || []).find((r) => r.id === id)).filter(Boolean);
  if (rules.length === 0) out.push({ text: `No rule on the map lets ${l.from} reach ${l.to}.` });
  for (const r of rules) out.push({ rule: r, text: `${r.comment ? r.comment + " " : ""}${ruleSays(r)}` });
  for (const { t, p } of l.tests) out.push({ test: t.name, result: p.result, text: provesPair(t, p, view), detail: p.result === "REFUSED" && p.refusals ? p.reason : "" });
  if (l.open.length > 0) {
    out.push({ result: "unverified", text: `The policy lets ${l.from} reach ${l.to} on ${l.open.map(portLabel).join(", ")}, but no test has sent traffic to prove it.` });
  }
  return out;
}

// provesRule is what one rule says, and where the map draws it.
export function provesRule(r, ls) {
  const on = ls.filter((l) => l.rules.includes(r.id)).map((l) => l.from + " → " + l.to);
  const out = [];
  if (r.comment) out.push({ text: `Its author wrote: “${r.comment}”` });
  out.push({ text: ruleSays(r) });
  out.push({ text: on.length ? `On the map, that's ${on.join(", ")}.` : "It draws no line on the map." });
  for (const m of r.missing || []) out.push({ text: `Not on the map: ${m}.` });
  return out;
}
