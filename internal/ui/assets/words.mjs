// What the page's outcomes, lines, rules and causes mean, in plain English
// (#89, #93). The outcomes say what docs/architecture.md's Results section
// says. Causes are keyed by the runner's and suite's cause codes, never
// parsed out of the runner's prose.

export const MEANING = {
  PASS: "Passed: the traffic did what the test expects, whether that's getting through, being blocked or being asked for a check.",
  FAIL: "Failed: the traffic didn't do what the test expects. The policy and the test disagree.",
  UNKNOWN: "Unknown: the lab couldn't set up something the test depends on, such as a device it names, so the result can't be trusted either way.",
  REFUSED: "Not run, because a result here could be wrong: the lab can't do something this depends on, such as copy a rule of the policy, or tailsuite can't tell who a name in the policy or the test means. It's neither a pass nor a fail.",
  skipped: "Skipped: a profile or flag left this test out of the run. It's still counted, so nothing goes missing.",
  unverified: "From the policy only: its rules allow this, but no test has sent traffic to prove it.",
};

// CAPABILITY says what a capability is, for "it uses …". This is the only
// copy: the page never shortens it.
export const CAPABILITY = {
  "grants-acls": "grants or ACLs", "users-groups": "users or groups",
  "autogroup-member": "autogroup:member or autogroup:self", "autogroup-tagged": "autogroup:tagged",
  "autogroup-shared": "autogroup:shared or synced groups", "role-autogroups": "a role autogroup such as autogroup:admin",
  posture: "a device posture condition", "ip-sets": "an IP set",
  "subnet-routes": "subnet routes", "exit-nodes": "exit nodes or autogroup:internet", via: "via, which picks the router to go through",
  "ipv6-routes": "IPv6 subnet routes", "overlapping-routes": "two routers with a route to the same place",
  ssh: "SSH servers and logins", "ssh-localpart": "SSH logins tied to the user's name", "ssh-check": "SSH check mode",
  "ssh-recording": "SSH session recording", funnel: "Funnel", "node-attrs": "node attributes", "attr-config": "attrConfig",
  services: "services", "external-tailnets": "external tailnets", "app-grants": "app capabilities",
  "pinned-ipv4": "a fixed IPv4 address", "pinned-ipv6": "a fixed IPv6 address",
  "compiled-filter-dump": "a dump of each device's filter", "disable-ipv4": "disableIPv4", "policy-tests": "the policy's own tests",
};

// up is a protocol as the page writes it.
export const up = (s) => (s === "ip-in-ip" ? "IP-in-IP" : String(s).toUpperCase());
export const unique = (xs) => [...new Set(xs)];
export const andList = (xs) => (xs.length < 2 ? xs.join("") : xs.slice(0, -1).join(", ") + " and " + xs[xs.length - 1]);
export const orList = (xs) => (xs.length < 2 ? xs.join("") : xs.slice(0, -1).join(", ") + " or " + xs[xs.length - 1]);
export const stop = (s) => String(s || "").replace(/\.$/, "");
export const capFirst = (s) => (s ? s[0].toUpperCase() + s.slice(1) : "");
export const lowFirst = (s) => (s ? s[0].toLowerCase() + s.slice(1) : "");

// protocols is what a test asserts: its own list, or TCP.
export function protocols(t) {
  return t.protocols && t.protocols.length > 0 ? t.protocols : ["tcp"];
}

// isPing says whether a test is a ping, which has no port and is never one
// of two protocols.
export const isPing = (t) => protocols(t).includes("icmp");

// isLogin says whether a test tries an SSH login, which is never a test of the
// port alone. An entry of the policy's sshTests is one even when it names no
// login (0065).
export const isLogin = (t) => !!t.ssh || (t.source === "policy" && /^\/sshTests\//i.test(t.where || ""));

// isSSH says whether a half or a cell was about Tailscale's SSH server, whether
// a login was tried on it or only its first line was read.
export const isSSH = (h) => !!h && h.probe === "ssh";

// verb is what the test's source does to its destination. A login that's to be held
// up by a check isn't one that should get in (0075).
export const verb = (t) => (t.expect === "check" ? "need a check to log in to" : isLogin(t) ? "log in to" : isPing(t) ? "ping" : "connect to");

// verbs is verb for every row of one map line: a line can hold pings,
// connections and logins, and then it says each.
export function verbs(rows, deny) {
  const vs = unique((rows || []).map((r) => r.verb)).sort();
  return vs.length > 0 ? (deny ? orList : andList)(vs) : "connect to";
}

// onWords is the port a test is about: "TCP 5432", or
// "port 80 (TCP and UDP)", and "" for a ping. A policy test whose selector
// is "*" or a range has no single port to probe (port 0), so say that
// instead of printing "port 0".
export function onWords(t) {
  const ps = protocols(t);
  if (isPing(t)) return "";
  if (!t.port) {
    return ps.length === 1
      ? `a ${up(ps[0])} port that can't be probed`
      : `a port that can't be probed (${ps.map(up).join(" and ")})`;
  }
  return ps.length === 1 ? `${up(ps[0])} ${t.port}` : `port ${t.port} (${ps.map(up).join(" and ")})`;
}

// tail ends a test's sentence: " on TCP 5432", " as root" for a login, or "" for
// a ping.
export function tail(t) {
  if (isLogin(t)) return t.ssh ? ` as ${t.ssh}` : "";
  const on = onWords(t);
  return on && ` on ${on}`;
}

// chipPort is onWords for a line on the map, where space is short. A bare
// number is TCP, or TCP and UDP.
export function chipPort(t) {
  if (isLogin(t)) return t.ssh ? `ssh ${t.ssh}` : "ssh";
  if (isPing(t)) return "ping";
  if (!t.port) return "no port";
  return protocols(t).join() === "udp" ? `UDP ${t.port}` : String(t.port);
}

// otherThan is the protocol of a bare port that `except` leaves: no
// protocol means TCP and UDP.
const otherThan = (except) => ["tcp", "udp"].filter((x) => !except.includes(x)).map(up).join(" and ");

// isPingPort says whether a policy port, as the view spells it, is ICMP's,
// which has no ports: a ping covers it.
export const isPingPort = (p) => p.startsWith("icmp:");

// portLabel says a policy port in words, as the view spells it: "tcp:80" is
// TCP 80, a bare port is TCP and UDP on it, "*" every port. A bare port one
// of whose protocols was proven (see untested) is the other one.
export function portLabel(o) {
  const p = o.port;
  if (p === "app") return "an app capability";
  if (p === "*") return "every port";
  if (p === "icmp:*") return "ICMP";
  const i = p.indexOf(":");
  if (i < 0) return o.except ? `${otherThan(o.except)} ${p}` : `port ${p} (TCP and UDP)`;
  const port = p.slice(i + 1);
  return up(p.slice(0, i)) + " " + (port === "*" ? "every port" : port);
}

// shortPort is portLabel for a line on the map, where space is short.
export function shortPort(o) {
  const p = o.port;
  if (p === "*") return "all";
  if (isPingPort(p)) return "ping";
  const i = p.indexOf(":");
  if (i < 0) return o.except ? `${otherThan(o.except)} ${p}` : p;
  return up(p.slice(0, i)) + " " + (p.slice(i + 1) === "*" ? "all" : p.slice(i + 1));
}

// list is one side of a rule tailsuite reads: "*" is `all`, and only that is.
const list = (xs, all) => xs.map((x) => (x === "*" ? all : x)).join(", ");

// written is one side as the file has it, for a rule that isn't read or opens
// nothing. An empty list is `none`.
const written = (xs, none) => xs.join(", ") || none;

// emptyLists is the lists a rule gives with nothing in them. An ACL has no
// ports of its own.
const emptyLists = (r) => [
  !r.src.length && "sources", !r.dst.length && "destinations", r.ports && !r.ports.length && "ports",
].filter(Boolean);

// onlyIf is a rule's condition, which the page never says is met.
const onlyIf = (r) => (r.condition ? `, if its ${r.condition} condition is met` : "");

// ruleSays is a rule in a sentence: who may reach what, on which ports, over
// an ACL's protocol when it names one. A rule tailsuite can't read says so,
// and never what it allows. One with an empty list allows nothing, and says
// which list.
export function ruleSays(r) {
  const sides = `From ${written(r.src, "nobody")} to ${written(r.dst, "nothing")}`;
  if (r.unread) return `${sides}: tailsuite can't read ${r.unread}, so it can't say what this allows.`;
  const on = r.ports && r.ports.length ? " on " + r.ports.map((p) => portLabel({ port: p })).join(", ") : "";
  const over = r.proto ? " over " + up(r.proto) : "";
  const empty = emptyLists(r);
  if (empty.length) {
    return `${sides}${over}${on}: its ${empty.length > 1 ? "lists" : "list"} of ${andList(empty)} ${empty.length > 1 ? "are" : "is"} empty, so this allows nothing.`;
  }
  return `${list(r.src, "anyone")} can reach ${list(r.dst, "anything")}${over}${on}${onlyIf(r)}.`;
}

// ruleRef names a rule in a sentence: its author's words, or what it says. An
// ssh rule has only its place: the page doesn't list them yet (#174).
export function ruleRef(r) {
  if (r.ssh) return r.id;
  return r.comment ? `${r.id} (“${r.comment.replace(/\.$/, "")}”${onlyIf(r)})` : `${r.id} (${ruleSays(r).replace(/\.$/, "")})`;
}

// ruleAt is the view's rule a results pointer, such as /grants/2, is in.
export function ruleAt(view, ptr) {
  // The engine's copy names the file's spelling (/ACLs/0), the view the
  // typed one (/acls/0).
  const p = (ptr || "").toLowerCase();
  return p && (view.rules || []).find((r) => p === r.pointer || p.startsWith(r.pointer + "/"));
}

// sshRuleAt is the ssh rule a results pointer, such as /ssh/2, is in, as far as
// the page knows it: by its place.
export function sshRuleAt(ptr) {
  const m = /^\/ssh\/(\d+)(?:\/|$)/i.exec(ptr || "");
  return m ? { id: `SSH rule ${Number(m[1]) + 1}`, ssh: true } : null;
}

// probed is what the run proved, from → to, as "tcp:5432": only a PASS
// or a FAIL proves anything, for each protocol its test asserts. A login proves
// nothing of a rule for port 22: it can be refused after getting through.
export function probed(from, to, run) {
  const seen = new Set();
  for (const t of (run && run.tests) || []) {
    if (t.skipped || isLogin(t)) continue;
    if (!(t.pairs || []).some((p) => p.from === from && p.to === to && (p.result === "PASS" || p.result === "FAIL"))) continue;
    for (const proto of protocols(t)) seen.add(proto + ":" + t.port);
  }
  return seen;
}

// untested is a policy path's ports nothing proved, as {port, except}: a
// result on one port and protocol proves nothing about the others. A
// bare port is TCP and UDP, so proving one leaves the other. ICMP has no
// ports, so one ping covers all of it, and it's listed once.
export function untested(ports, seen) {
  const out = [];
  for (const p of ports) {
    if (isPingPort(p)) {
      if (![...seen].some(isPingPort) && !out.some((o) => isPingPort(o.port))) out.push({ port: p });
      continue;
    }
    const i = p.indexOf(":");
    const n = i < 0 ? p : p.slice(i + 1);
    if (!/^\d+$/.test(n)) { out.push({ port: p }); continue; }
    if (i >= 0) {
      if (!seen.has(p)) out.push({ port: p });
      continue;
    }
    const done = ["tcp", "udp"].filter((x) => seen.has(x + ":" + n));
    if (done.length < 2) out.push(done.length > 0 ? { port: p, except: done } : { port: p });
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

// halfWords names what a half is about: "UDP 5432", or "a ping".
function halfWords(row) {
  const h = row.half || {};
  return h.protocol === "icmp" ? "a ping" : `${up(h.protocol)} ${row.port}`;
}

// refusalList is the pair's distinct refusal reasons, each with the
// policy rule its pointer names. Two entries for one rule and capability
// are one reason; two different rules or capabilities both show.
function refusalList(row) {
  if (row.refusals && row.refusals.length) return row.refusals;
  if (row.refusal) return [{ refusal: row.refusal, rule: row.rule || null }];
  return [];
}

// PING_RULE is why a ping gets through a policy that never mentions one. The
// sentence ends with who to whom.
export const PING_RULE = "Tailscale lets a ping through when any rule opens anything from";

// UNCLEAR is the capability of a refusal that isn't the engine's: a name in
// the policy or the test could be one of the pair's devices, and tailsuite
// can't tell. Its reason is the sentence to show, and the rule its subject.
const UNCLEAR = "unclear-name";

const unclearSays = ({ refusal, rule }) => {
  const subject = rule ? ruleRef(rule) + " " : refusal.rule ? `rule ${refusal.rule} ` : "";
  return `${capFirst(subject + stop(refusal.reason))}.`;
};

const FIX_NAME = "Do what it says about the name, then run the tests again.";

// NEW_LAB is how a device that needs another SSH setting gets it: a node joins
// with its server or without.
const NEW_LAB = "start a new lab: tailsuite down, then tailsuite up.";

// routerOf is the router in front of a row's target, when that's a machine behind
// one, or "". The filter that decides is then the router's (0069).
export const routerOf = (row) => (row.pair && row.pair.through ? row.pair.through.router : "");
const whoseFilter = (row) => `${routerOf(row) || "the target"}'s`;

// FIX_SERVER is what to do about an SSH server that doesn't answer.
const FIX_SERVER = `Run the tests again. If something turned Tailscale SSH off on that device, ${NEW_LAB}`;

// engineRefusals are a row's refusals that are the engine's own.
const engineRefusals = (row) => refusalList(row).filter((e) => e.refusal.capability !== UNCLEAR);

// uncopied says whether a refusal is for a rule that the engine's copy of the
// policy doesn't hold as it's written. An ssh rule can be in the copy, and still
// ask for what the engine can't do.
const uncopied = ({ refusal, rule }) => !!rule && (!rule.ssh || !!refusal.change);

// cantDo is what an engine can't do, for one refusal.
function cantDo(e) {
  const { refusal, rule } = e, what = CAPABILITY[refusal.capability] || refusal.capability;
  if (!rule) return `doesn't support ${what}`;
  if (!uncopied(e)) return `doesn't support ${what}, and ${ruleRef(rule)} uses it`;
  const how = refusal.change === "can't reproduce" ? `can only copy ${ruleRef(rule)} approximately` : `can't copy ${ruleRef(rule)}`;
  return oddlyWritten(e) ? `${how} as it's written` : `${how}, because it uses ${what}`;
}

// oddlyWritten says whether all an ssh rule needs is SSH: then it's the way it's
// written that the engine's copy doesn't take, and not something it lacks.
const oddlyWritten = ({ refusal, rule }) => !!rule && !!rule.ssh && refusal.capability === "ssh";

// refusedCause says whether a cause code is one whose reasons are refusals:
// what the engine can't do, or only a name nobody can tell.
export const refusedCause = (code) => code === "engine" || code === UNCLEAR;

// INTERNET is what the policy calls whatever is behind an exit node.
const INTERNET = "autogroup:internet";

// tofuSays is the run's reason for a tofu/ that no lab can use. It has every problem,
// each from "tofu/" on, and a team's own folder can have dozens: the first few are
// enough to read here, and the technical detail has the rest.
const TOFU_SHOWN = 3;

// What taking a refused thing out of tofu/ can do in production, by the words of
// the reason (internal/tofu/check.go). OpenTofu destroys what its state has and its
// files don't. Its docs, for 1.13.1, have the removed and moved blocks.
const TOFU_RISKS = [
  [/: a (resource|module) block /,
    "Move a resource's state out of there before you take its block out: otherwise OpenTofu's next apply destroys it in production."],
  [/: a (removed|moved) block /,
    "Before you take a removed or a moved block out, make sure that it has been applied in production: until then, taking it out can make OpenTofu's next apply destroy the resource it names. Read the plan before you apply one: a removed block with destroy = true destroys its resource."],
  [/: OpenTofu would load it beside or instead of tailsuite\.tf/,
    "If a tailsuite file beside tailsuite.tf has a resource that tailsuite.tf doesn't, move that resource's state out before you take the file out: otherwise OpenTofu's next apply destroys it in production."],
  [/ is an override file, |, which lives only in tailnet\.auto\.tfvars/,
    "Taking out an override file, or values that tailsuite.tf reads, can make OpenTofu's next apply destroy a resource in production: read its plan first."],
];

function tofuSays(detail) {
  const all = stop(detail).split("; tofu/"), more = all.length - TOFU_SHOWN;
  const shown = capFirst(all.slice(0, TOFU_SHOWN).join("; tofu/"));
  return more > 0 ? `${shown}; and ${more} more. The technical detail lists them all.` : `${shown}.`;
}

// CAUSE says, for each cause code, the group's headline, why it stopped
// the row, and what would prove it. A code with no entry falls back to the
// runner's free text in the model. A row with `cell` set is a path of the
// matrix (matrix.mjs), which has no test to speak of.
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
      if (kind === "lan-conflict") return `${id} is both a machine on a LAN and a host`;
      if (kind === "lan-source") return `The lab sends nothing from ${id}`;
      if (kind === "no-host") return `No machine on that LAN is at ${id}`;
      if (kind === "unclear") return `tailsuite can't tell who ${id} names`;
      return `${id} names nobody in this lab`;
    },
    text: (row) => {
      const id = sideSelector(row), kind = row.identity, side = row.side || "from";
      if (kind === "no-device") {
        return side === "to"
          ? `lab.yaml gives ${id} no device, so there's nowhere for this traffic to go on that side.`
          : `lab.yaml gives ${id} no device, so there's nothing to send this traffic from on that side.`;
      }
      if (kind === "not-a-group") return `The policy has no group named ${id}, so tailsuite can't tell who the test means.`;
      if (kind === "unbuildable" && id === INTERNET) {
        return side === "from"
          ? `${id} is only ever a destination: the lab sends nothing from there.`
          : `${id} is behind an exit node, and lab.yaml has none.`;
      }
      if (kind === "unbuildable") return `${id} isn't something the lab builds, such as an IP set.`;
      if (kind === "conflict") return `${id} names a lab device and a policy host whose address isn't the device's, so it's ambiguous.`;
      if (kind === "lan-conflict") return `In the policy's own tests, ${id} is the policy's host, and nothing in the lab has that host's address. The machine that lab.yaml calls ${id} is another one.`;
      if (kind === "lan-source") return `${id} is behind a subnet router, and the lab sends nothing from there.`;
      if (kind === "no-host") return `${id} is on one of lab.yaml's LANs, and none of its hosts is there.`;
      if (kind === "unclear") return row.detail ? capFirst(stop(row.detail)) + "." : `${id} names nothing in the lab for sure, and may name something.`;
      return `lab.yaml has no device ${id}, and the policy doesn't use it as a user, group, tag or host.`;
    },
    prove: (row) => {
      const id = sideSelector(row), kind = row.identity, side = row.side || "from";
      // Only a to can be a machine behind a router.
      const add = `Add a device for ${id} to lab.yaml, ${side === "to" ? "or a host on one of its LANs, " : ""}or fix the test's ${side}.`;
      if (kind === "no-device" || !kind) return add;
      if (kind === "not-a-group") return `Add a group for ${id} to the policy, or fix the test's ${side}.`;
      if (kind === "unbuildable" && id === INTERNET) {
        return side === "from"
          ? "Test what a device can reach. The internet can only be the test's to."
          : "Write exit_node: true in lab.yaml under the device that is an exit node.";
      }
      if (kind === "unbuildable") return "Test a device, user, group or tag this lab has.";
      if (kind === "conflict") return "Make the host's address the device's, or rename one of them.";
      if (kind === "lan-conflict") {
        return side === "to"
          ? `Add a device with that host's address to lab.yaml, or a host on one of its LANs. If the policy means the machine, correct the machine's ip in lab.yaml.`
          : `Add a device with that host's address to lab.yaml. The lab sends nothing from a LAN's machine.`;
      }
      if (kind === "lan-source") return "Test what a device can reach. A LAN's machine can only be the test's to.";
      if (kind === "no-host") return `Add a host there to its LAN in lab.yaml, or fix the test's ${side}.`;
      if (kind === "unclear") return `Write the test's ${side} another way, such as by a name lab.yaml has, then run the tests again.`;
      return add;
    },
  },
  "two-spellings": {
    title: () => "The policy's test gives one field twice",
    text: (row) => capFirst(stop(row.detail)) + ".",
    prove: () => "Leave one of the two out of the policy's test, then run the tests again.",
  },
  incomplete: {
    title: () => "The policy's test doesn't say enough to try it",
    text: (row) => capFirst(stop(row.detail)) + ".",
    prove: () => "Write what the policy's test leaves out, or remove the test, then run the tests again.",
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
  // The three below are of a machine behind a subnet router (0066), or of the
  // internet behind an exit node (0071). The runner's reason names the route, the
  // router and what to write. It starts with a device's name, which keeps its own
  // case.
  "own-lan": {
    title: () => "The source is the router of that LAN",
    text: (row) => (row.detail ? stop(row.detail) + "." : "A router reaches its own LAN without the tailnet, so no rule decides it."),
    prove: () => "Test from another device.",
  },
  "own-exit": {
    title: () => "The source is an exit node",
    text: (row) => (row.detail ? stop(row.detail) + "." : "What an exit node sends to the internet never goes through the tailnet, so no rule decides it."),
    prove: () => "Test from a device that isn't an exit node.",
  },
  "route-not-enabled": {
    title: (row) => `The route to ${row.to} isn't on`,
    text: (row) => (row.detail ? stop(row.detail) + "." : `tofu/ doesn't turn on the route to ${row.to}, so nobody reaches it through its router, whatever the policy says.`),
    prove: () => "Turn the route on in tofu/, then run the tests again.",
  },
  // The route is on in tofu/, and nothing shows that the lab's router carried
  // it (0069). Which of the two it was is the runner's to say.
  "route-down": {
    title: (row) => `Nothing shows that ${routerOf(row)} was carrying traffic to its LAN`,
    text: (row) => `The ${row.half.protocol === "icmp" ? "ping" : "probe"} was blocked, and that may not be the policy's doing: in the lab, the router of ${row.to} didn't serve the route, or the check that it forwards to its LANs and nowhere else failed. The technical detail says which.`,
    prove: () => `Run the tests again. If it stays so, ${NEW_LAB}`,
  },
  // Either the whole test has no listener, or one protocol of a policy's
  // test does: then the row has a half.
  "no-listener": {
    title: (row) => (row.half ? `Nothing listens on ${row.to}'s ${halfWords(row)} in the lab` : "Nothing listens on that port in the lab"),
    text: (row) => {
      if (!row.half) return "lab.yaml declares no listener on the port, so a blocked probe couldn't tell a deny from a dead service.";
      const proto = up(row.half.protocol);
      const covers = row.cell ? "" : `The test covers ${andList(protocols(row.test).map(up))}. `;
      return `${covers}lab.yaml declares no ${proto} listener on that port, so ${proto} wasn't probed: silence couldn't tell a deny from a dead service.`;
    },
    prove: (row) => {
      if (!row.half) return "Add the listener to the target in lab.yaml.";
      const other = protocols(row.test).find((p) => p !== row.half.protocol);
      const by = row.pair && row.pair.through;
      const say = row.test.source === "policy" ? `the policy's test "proto": "${other}"` : `the test probe: ${other}`;
      return `Add { ${row.half.protocol}: ${row.port} } to ${by ? `lans.${by.lan}.hosts` : "devices"}.${row.to}.listen in lab.yaml`
        + (other ? `, or give ${say} if only ${up(other)} matters.` : ".");
    },
  },
  // Something more in tofu/, or a tailsuite.tf that's missing, edited or too old:
  // only the run's reason knows which, and what to do about it.
  tofu: {
    title: () => "This project can't be stood in for",
    text: (row) => (row.detail ? tofuSays(row.detail) : "A lab can't use the project's tofu/ as it is, so nothing here was proven."),
    // Taking out what's refused is the obvious fix, and it can destroy things.
    prove: (row) => ["Fix that in tofu/, then run the tests again.",
      ...TOFU_RISKS.filter(([why]) => why.test(row.detail || "")).map(([, risk]) => risk)].join(" "),
  },
  unproved: {
    title: () => "The results were withdrawn",
    text: () => "The lab couldn't vouch for this run's results, so they're marked UNKNOWN rather than trusted.",
    prove: () => "Run the tests again.",
  },
  // Only names: no engine could prove it, so none is spoken of. With a reason
  // of the engine's too, the code is engine, which says both.
  // A whole test has it, with no refusal, for a login that isn't one account.
  [UNCLEAR]: {
    title: (row) => (refusalList(row).length ? "tailsuite can't tell who a name means" : "The lab can't try this login"),
    text: (row) => (refusalList(row).length
      ? unique(refusalList(row).map(unclearSays)).join(" ")
      : capFirst(stop(row.detail)) + "."),
    prove: () => FIX_NAME,
  },
  engine: {
    title: (row) => {
      const es = engineRefusals(row), r = (es[0] && es[0].refusal) || row.refusal || {};
      const copied = es.filter((e) => !uncopied(e));
      const rules = unique(es.filter(uncopied).map((e) => e.rule.id));
      const caps = unique(copied.map((e) => CAPABILITY[e.refusal.capability] || e.refusal.capability).filter(Boolean));
      const parts = [];
      if (rules.length) parts.push(`can't copy ${andList(rules)}`);
      if (caps.length) parts.push(`doesn't support ${andList(caps)}`);
      if (!parts.length) return `${r.engine} refused this`;
      return `${r.engine} ${parts.join(" and ")}`;
    },
    text: (row) => {
      const es = engineRefusals(row);
      const names = unique(refusalList(row).filter((e) => e.refusal.capability === UNCLEAR).map(unclearSays)).join(" ");
      const also = names && ` ${names}`;
      const r = (es[0] && es[0].refusal) || row.refusal || {};
      const phrases = es.length ? es.map(cantDo) : [`doesn't support ${CAPABILITY[r.capability] || r.capability}`];
      const rules = es.map((e) => e.rule).filter(Boolean);
      let end = es.length > 1 ? " This needs them." : "";
      if (rules.length) {
        // An ssh rule opens no path (0065): it only says who may log in.
        const could = unique(rules.map((x) => (x.ssh ? "who may log in" : `what ${row.from} can reach on ${row.to}`)).sort());
        const many = unique(rules.map((x) => x.id)).length > 1;
        end = ` ${many ? "Those rules" : "That rule"} could change ${andList(could)}, so the lab's answer might not match your real tailnet.`;
      }
      if (phrases.length > 1 || rules.length) {
        return `This lab runs on ${r.engine}, which ${phrases.map((p, i) => (i === 0 ? p : `it also ${p}`)).join("; ")}.${end}${also}`;
      }
      return `This lab runs on ${r.engine}. It ${phrases[0]}, which this needs.${also}`;
    },
    prove: (row) => {
      const es = engineRefusals(row), fix = es.length < refusalList(row).length ? FIX_NAME : "";
      const r = (es[0] && es[0].refusal) || row.refusal || {};
      const odd = unique(es.filter(oddlyWritten).map((e) => e.rule.id));
      const rewrite = odd.length ? `Write ${andList(odd)} another way: the technical detail says what the engine's copy can't have.` : "";
      const caps = unique(es.filter((e) => !oddlyWritten(e))
        .map((e) => CAPABILITY[e.refusal.capability] || e.refusal.capability).filter(Boolean));
      const what = caps.length ? andList(caps) : rewrite ? "" : CAPABILITY[r.capability] || r.capability;
      return [what && `This needs an engine that takes ${what}. tailsuite capabilities lists what each one takes.`, rewrite, fix]
        .filter(Boolean).join(" ");
    },
  },
  moved: {
    // They changed, the device stopped answering, or its session was lost: only
    // the reason knows which, so the advice has to fit them all.
    title: () => "The device's listeners can't be vouched for",
    text: (row) => (row.detail ? capFirst(stop(row.detail)) + "." : "The device's listeners can't be vouched for."),
    prove: () => "Run the tests again, with nothing else changing the lab's listeners. If the device has stopped answering, start a new lab first: tailsuite down, then tailsuite up.",
  },
  "out-of-time": {
    title: () => "There was no time left for this path",
    text: (row) => (row.detail ? capFirst(stop(row.detail)) + "." : "There was no time left for this path."),
    prove: () => "Run the tests again.",
  },
  // The rest of what can stop a login (#221). None says whether the policy lets
  // it in: the server's words can be the same either way.
  "no-ssh-server": {
    title: () => "No Tailscale SSH server there in this lab",
    // For a whole test, only the reason knows which of its devices has none.
    text: (row) => {
      if (!row.half) return `${stop(row.detail).replaceAll("`", "")}.`;
      const by = row.pair && row.pair.through;
      return by
        ? `${row.to} is behind ${by.router} and runs no Tailscale, so it has no Tailscale SSH server to log in to, whatever the policy says.`
        : `${row.to} runs no Tailscale SSH server in this lab, so nobody can log in there, whatever the policy says.`;
    },
    prove: (row) => {
      if (!row.half) return `Do what it says. If that changes lab.yaml, ${NEW_LAB}`;
      return row.pair && row.pair.through
        ? "Test a login to a device, or who reaches port 22 there, with no login."
        : `Check that lab.yaml has ssh: true under devices.${row.to}, then ${NEW_LAB}`;
    },
  },
  "no-account": {
    title: (row) => `${row.to} has no account ${row.test.ssh} in this lab`,
    text: () => "A server without the account can refuse a login that the policy allows, in the policy's own words. So nothing here shows what the policy does.",
    prove: () => "Run the tests again: each run makes the accounts its logins need. If this one can't be made, the technical detail says why.",
  },
  "ssh-may-accept": {
    title: () => "The server's SSH rules may let this login in",
    text: () => "The SSH server refused the login, but the rules it holds have one that might let it in. So the refusal may be the lab's fault rather than the policy's.",
    prove: () => "Run the tests again.",
  },
  "ssh-unreadable": {
    title: () => "The server's SSH rules can't be vouched for",
    text: () => "The SSH server answered, but nothing shows that the rules it holds are this policy's: they couldn't be read, or they're another run's.",
    prove: () => "Run the tests again, with nothing else changing the lab's policy.",
  },
  "ssh-rules-differ": {
    title: () => "The server's answer isn't what the SSH rules say",
    text: () => "The SSH server let the login in, refused it or asked for a check, and the policy's ssh rules, as tailsuite reads them, say something else. So the lab may not hold what the policy says, and the answer isn't proven.",
    prove: () => "Run the tests again. If the answer stays, the lab's engine takes one of those rules for more or less than it says, and only a change to tailsuite can prove this.",
  },
  "no-probe": {
    title: (row) => `tailsuite has no ${up(row.half.protocol)} probe`,
    text: (row) => (row.cell
      ? `tailsuite sends TCP, UDP and pings, so ${up(row.half.protocol)} wasn't probed.`
      : `The test covers ${andList(protocols(row.test).map(up))}. tailsuite sends TCP, UDP and pings, so ${up(row.half.protocol)} wasn't probed and the test isn't proven.`),
  },
  "probe-error": {
    title: (row) => (isSSH(row.half) ? "The SSH server gave no answer that counts" : "The probe couldn't run"),
    // An SSH server can have answered: with words that are only like a check, or with
    // one while nobody could say whose address it is.
    text: (row) => (isSSH(row.half)
      ? "Nothing that came back shows what the policy does. The technical detail says what happened."
      : "The probe failed in a way that's neither an answer nor a block, so it proves nothing."),
    prove: () => "Run the tests again; if it keeps failing, the lab's nodes need a look.",
  },
  "other-peer": {
    title: () => "Something else answered",
    text: () => "An answer came back that couldn't be shown to be from the target, so the result can't be trusted.",
    prove: () => "Check the lab's addresses and listeners, then run the tests again.",
  },
  silent: {
    title: () => "The connection opened, then went quiet",
    text: () => "The target accepted the connection but never answered, so the result is unknown.",
    prove: (row) => (isSSH(row.half) ? FIX_SERVER : "Check the listener the target serves, then run the tests again."),
  },
  "target-refused": {
    title: (row) => (row.half.protocol === "udp" ? "Port unreachable came back" : "The target refused the connection"),
    text: (row) => `Nothing listened on that port, even though lab.yaml ${isSSH(row.half) ? "gives the device an SSH server" : `declares a ${row.half.protocol === "udp" ? "UDP " : ""}listener there`}, so a block can't be told from a dead service.`,
    prove: (row) => (isSSH(row.half) ? FIX_SERVER : "Check the listener starts on the target, then run the tests again."),
  },
  "filter-may-admit": {
    title: (row) => `${routerOf(row) ? whoseFilter(row) : "The target's"} filter may admit the source`,
    text: (row) => `The ${row.half.protocol === "icmp" ? "ping" : "probe"} was blocked, but ${whoseFilter(row)} compiled filter has a rule that might let the source in, so the block may be the lab's fault rather than the policy's.`
      + (row.half.protocol === "icmp" ? ` ${PING_RULE} the source to the target.` : ""),
    prove: () => "Run the tests again, after the lab's peers have settled.",
  },
  "filter-unreadable": {
    title: (row) => `${routerOf(row) ? whoseFilter(row) : "The target's"} filter couldn't be read`,
    text: (row) => `The probe was blocked, but ${whoseFilter(row)} compiled filter couldn't be read to rule out a lab fault, so the block isn't proven.`,
    prove: () => "Run the tests again; if it keeps failing, check the engine's filter dump.",
  },
  "control-dead": {
    title: () => "The target couldn't be shown alive",
    text: (row) => (row.half.protocol === "icmp"
      ? "The ping was blocked, but the target didn't answer the positive control's ping either, so a target that answers none can't be ruled out."
      : isSSH(row.half)
        ? "The probe was blocked, but nothing showed the target's SSH server running, so a dead one can't be ruled out."
      : `The probe was blocked, but the positive control didn't show the target up on that ${row.half.protocol === "udp" ? "UDP " : ""}port, so a dead service can't be ruled out.`),
    prove: (row) => (isSSH(row.half) ? FIX_SERVER
      : `Check ${row.half.protocol === "icmp" ? "that the target answers pings" : "the target's listener"}, then run the tests again.`),
  },
};
