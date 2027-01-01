// The page's model (#93): every test is an intent, and every row is one
// device pair on one port, from one test. A row and a chip on the map are
// the same thing. Verdicts are held, failed or untested (UNKNOWN, REFUSED,
// skipped, waiting); nothing unproven ever becomes held (0001).
import {
  CAUSE, refusedCause, MEANING, PING_RULE, protocols, onWords, isPing, isPingPort, verb, up, unique, andList, stop, capFirst, lowFirst,
  orList, ruleAt, sshRuleAt, portLabel, untested, sideSelector, isLogin, isSSH, tail, routerOf,
} from "./words.mjs";

const VERDICT = { PASS: "held", FAIL: "failed", UNKNOWN: "untested", REFUSED: "untested" };

export const STATE_WORD = {
  held: "held", failed: "failed", untested: "not tested",
  skipped: "left out of this run", waiting: "not run yet",
};

const JOB_RANK = { idle: 0, running: 1, stopping: 2, done: 3, stopped: 3, failed: 3 };

// mergeJob keeps the newest state of one run: a response can arrive after
// a stream event for the same run, so never move a run backwards.
export function mergeJob(prev, next) {
  if (!next || !next.status) return prev;
  if (!prev) return next;
  if (next.id < prev.id) return prev;
  if (next.id > prev.id) return next;
  const p = JOB_RANK[prev.status] || 0, n = JOB_RANK[next.status] || 0;
  if (n < p) return prev;
  if (n === p && next.status === prev.status) {
    if (next.done < prev.done || next.total < prev.total) return prev;
    if (n === 3) return prev;
  }
  return next;
}

// pickProfile keeps the user's runnable choice, or falls back to a
// runnable default and then the first runnable profile. Empty means none.
export function pickProfile(profiles, chosen) {
  const ok = (p) => !!(p && p.runnable);
  if ((profiles || []).some((p) => p.name === chosen && ok(p))) return chosen;
  if ((profiles || []).some((p) => p.name === "default" && ok(p))) return "default";
  const first = (profiles || []).find(ok);
  return first ? first.name : "";
}

// runPhase is what the Run bar says while a run is on. Total -1 means the
// listeners aren't declared yet; 0 means ready with no pairs to probe.
export function runPhase(job) {
  if (!job) return "";
  switch (job.status) {
    case "running":
      if (job.total < 0) return "Getting the lab ready";
      if (job.done >= job.total) return "Checking the results still hold";
      return `Probing ${job.done} of ${job.total}`;
    case "stopping": return "Stopping…";
    default: return "";
  }
}

// runAnnounce is the phase-only text for role=status, so a screen reader
// hears phase changes and not every count.
export function runAnnounce(job) {
  if (!job) return "";
  switch (job.status) {
    case "running":
      if (job.total < 0) return "Getting the lab ready";
      if (job.done >= job.total) return "Checking the results still hold";
      return "Probing the lab";
    case "stopping": return "Stopping the run";
    case "done": return "The run finished";
    default: return "";
  }
}

export function verdictWords(row) {
  const word = row.word;
  switch (row.state) {
    case "held": return `The ${word} held.`;
    case "failed": return `The ${word} failed.`;
    case "untested": return "Couldn't be tested here.";
    case "skipped": return "Left out of this run.";
    case "waiting": return "Not run yet.";
    default: return "Couldn't be tested here.";
  }
}

export function sentence(row) {
  return `${row.from} should ${row.deny ? "not " : ""}${row.verb} ${row.to}${row.tail}`;
}

// opensOf is what the view reads each rule as opening on t's port, from one
// device to another, for any protocol t names. Go reads the policy
// (policy.Ports); the page only compares numbers and names. A ping has no
// port, and whatever a rule opens lets one through (0049). None is named for a
// login: it's an ssh rule that lets one in, and the view has none yet (#174).
function opensOf(view, from, to, t) {
  if (isLogin(t)) return [];
  const read = (view.reads || []).find((r) => r.from === from && r.to === to);
  const opens = (read && read.opens) || [];
  if (isPing(t)) return opens;
  const port = Number(t.port), ps = protocols(t);
  return opens.filter((o) =>
    o.first <= port && port <= o.last && (!o.protocols || o.protocols.some((p) => ps.includes(p))));
}

const rulesOf = (view, ids) => unique(ids).map((id) => (view.rules || []).find((r) => r.id === id)).filter(Boolean);

// mayAllow is the rules that might let t through, but tailsuite can't say:
// they have a condition, or something in them can't be read.
export function mayAllow(view, from, to, t) {
  const opens = opensOf(view, from, to, t);
  const sure = opens.filter((o) => !o.unsure).map((o) => o.rule);
  return rulesOf(view, opens.map((o) => o.rule).filter((id) => !sure.includes(id)));
}

// noneAllows ends a sentence about traffic that got through with no rule
// that surely allows it. It says "No rule" only when that's sure too.
function noneAllows(view, from, to, t) {
  const may = mayAllow(view, from, to, t).map((r) => r.id);
  return may.length ? ` tailsuite can't say whether ${orList(may)} allows it.` : " No rule on the page explains it.";
}

// policyRules is the rules that open all of a policy-only port ({port,
// except}) from one device to another, and whether every one of them has a
// condition. For ICMP it's every rule that lets a ping through.
function policyRules(view, path, pp) {
  if (pp.port === "app") {
    const rules = rulesOf(view, path.rules || []).filter((r) => (r.ports || []).includes("app"));
    return { rules, maybe: rules.every((r) => r.condition) };
  }
  if (isPingPort(pp.port)) {
    const ping = { protocols: ["icmp"] };
    return { rules: testRules(view, path.from, path.to, ping), maybe: allowedBy(view, path.from, path.to, ping).length === 0 };
  }
  const read = (view.reads || []).find((r) => r.from === path.from && r.to === path.to);
  const opens = ((read && read.opens) || []).filter((o) => !o.unsure || o.unsure === "condition");
  const want = opens.find((o) => o.spec === pp.port);
  if (!want) return { rules: [], maybe: true };
  const ps = want.protocols.filter((p) => !(pp.except || []).includes(p));
  const by = opens.filter((o) => o.first <= want.first && want.last <= o.last && ps.every((p) => o.protocols.includes(p)));
  return { rules: rulesOf(view, by.map((o) => o.rule)), maybe: by.every((o) => o.unsure) };
}

// allowedBy is the rules that let from reach to on what t asserts.
function allowedBy(view, from, to, t) {
  return rulesOf(view, opensOf(view, from, to, t).filter((o) => !o.unsure).map((o) => o.rule));
}

// rulesFor returns the rules that draw a pair or, given t, only those that
// surely allow it.
export function rulesFor(view, from, to, t) {
  if (t) return allowedBy(view, from, to, t);
  return rulesOf(view, (view.paths || []).filter((p) => p.from === from && p.to === to).flatMap((p) => p.rules || []));
}

// testRules is the rules a test's row names: those that allow what it asks,
// and those that do on a condition, which their own words say.
function testRules(view, from, to, t) {
  return rulesOf(view, opensOf(view, from, to, t).filter((o) => !o.unsure || o.unsure === "condition").map((o) => o.rule));
}

// ruleNotes are what to say of a rule's entries that aren't simply some of
// the lab's devices, each with its label.
export const ruleNotes = (r) => [
  ...(r.missing || []).map((m) => ["Not in this lab:", m]),
  ...(r.unclear || []).map((m) => ["Can't tell:", m]),
];

// undrawnRules are the policy rules the map cannot draw a path for, or
// one of whose entries has a note (ruleNotes), such as an IP set.
export function undrawnRules(view) {
  const drawn = new Set();
  for (const p of view.paths || []) {
    for (const id of p.rules || []) drawn.add(id);
  }
  return (view.rules || []).filter((r) => !drawn.has(r.id) || ruleNotes(r).length > 0);
}

function whereFor(t, view) {
  const m = /^\/(tests|sshTests)\/(\d+)(?:\/|$)/.exec(t.where || "");
  if (t.source === "policy" && m) return `${view.policyFile || "policy.hujson"}, ${m[1]}[${m[2]}]`;
  return t.where || "";
}

// didWords is what the traffic did over some protocols: "laptop connected to
// dns on UDP 53", "laptop couldn't ping db". how is " over HTTP", or "".
function didWords(row, protos, got, how = "") {
  if (protos.includes("icmp")) return `${row.from} ${got ? "pinged" : "couldn't ping"} ${row.to}`;
  return `${row.from} ${got ? "connected" : "couldn't connect"} to ${row.to}${how} on ${onWords({ port: row.port, protocols: protos })}`;
}

// ownWord is what shows that an SSH server was running when its device's filter
// lets no other device in: nobody was answered (Control.SSHServer).
export const ownWord = (to) =>
  `${to}'s filter lets no other device of this lab in on TCP 22, so all that shows its SSH server was running is its own Tailscale client's word.`;

const byOwnWord = (h) => !!(h.control && h.control.sshServer);

// upWords says who the target answered while it blocked the test's source.
// A control stands for its own protocol only, so two protocols whose
// controls differ are both named. A router that asked a machine from their own
// LAN shows only that the machine was up (0069).
function upWords(row, halves) {
  const who = halves.map((h) => {
    const self = h.control.from === row.to, at = h.control.onLAN ? " from inside the LAN" : "";
    if (h.protocol === "icmp") return self ? "its own ping" : `${h.control.from}'s ping${at}`;
    return self ? "itself" : h.control.from + at;
  });
  const said = unique(who).length === 1
    ? who[0] + (who.length > 1 ? ` on ${andList(halves.map((h) => up(h.protocol)))}` : "")
    : andList(who.map((w, i) => `${w} on ${up(halves[i].protocol)}`));
  return `it answered ${said}`;
}

const isUp = (h) => !!(h.control && h.control.alive);

// blockText is why a block is real: what showed that the target was up, for each
// half.
function blockText(row, halves) {
  const [asked, shown] = [halves.filter(byOwnWord), halves.filter((h) => !byOwnWord(h))];
  const on = asked.length && shown.length ? ` on ${andList(shown.map((h) => up(h.protocol)))}` : "";
  return (shown.length ? ` ${row.to} was up${on} (${upWords(row, shown)}), so the block is real.` : "")
    + (asked.length ? ` ${ownWord(row.to)}` : "");
}

// loginText is what came of a login that held or failed: which of the policy's
// two rules stopped it, and what shows that it was the policy.
function loginText(row, pair) {
  const h = (pair.halves || [])[0] || {};
  const did = (got) => `${row.from} ${got ? "logged in" : "couldn't log in"} to ${row.to}${row.tail}.`;
  if (h.saw === "check") {
    return `${row.to}'s SSH server asked ${row.from} for a check before the login${row.tail}. The lab never completes one.`;
  }
  if (h.saw === "reached") {
    if (row.test.expect === "check") return did(true) + " No check was asked for.";
    return did(true) + (row.deny ? " The page doesn't list the policy's ssh rules yet, so it can't say which one lets it in." : "");
  }
  if (h.stoppedAt === "ssh") {
    return `${did(false)} It was refused at the SSH rule: ${row.to}'s SSH server answered ${row.from}, and turned this login down.`;
  }
  if (h.stoppedAt === "network" && isUp(h)) {
    return `${did(false)} It was refused at the network: nothing from ${row.from} gets through to port 22. `
      + (byOwnWord(h) ? ownWord(row.to) : `${row.to}'s SSH server was up: it answered ${h.control.from}.`);
  }
  return did(false);
}

// restText is what the halves that didn't decide the row saw, so no
// protocol the test covers goes unsaid.
function restText(halves) {
  return halves.map((h) => {
    const proto = up(h.protocol);
    if (h.saw === "blocked") return ` ${proto} was blocked.`;
    if (h.cause === "no-listener") return ` ${proto} wasn't probed: nothing listens for it in the lab.`;
    return ` ${proto} ${h.outcome ? "isn't proven" : "wasn't probed"}${h.reason ? ` (${stop(h.reason)})` : ""}.`;
  }).join("");
}

// allowsText names the rules behind traffic that got through a deny. Each
// protocol has its own when they differ: a rule for TCP says nothing of UDP.
function allowsText(view, row, through) {
  const says = through.map((p) => {
    const t = { ...row.test, protocols: [p] };
    const by = allowedBy(view, row.from, row.to, t);
    if (by.length === 0) return noneAllows(view, row.from, row.to, t).trim();
    const quote = by.map((r) => (r.comment ? `${r.id} (“${stop(r.comment)}”)` : r.id));
    return `${capFirst(andList(quote))} ${by.length > 1 ? "allow" : "allows"} it.`;
  });
  if (unique(says).length === 1) return " " + says[0];
  return says.map((s, i) => ` On ${up(through[i])}, ${lowFirst(s)}`).join("");
}

// saysText is what the traffic did, for a row that held or failed. It names
// the protocols that decided it: a deny fails on the one that got through.
function saysText(view, row, pair) {
  if (!pair) return "";
  if (isLogin(row.test)) return loginText(row, pair);
  const t = row.test, halves = pair.halves || [];
  const reached = halves.filter((h) => h.saw === "reached");
  const some = (hs) => (hs.length > 0 ? hs.map((h) => h.protocol) : protocols(t));
  if (row.state === "held" && !row.deny) {
    const http = reached.length === 1 && reached[0].protocol === "tcp" && (reached[0].probe || pair.probe) === "http";
    return didWords(row, some(reached), true, http ? " over HTTP" : "") + "." + restText(halves.filter((h) => h.saw !== "reached"));
  }
  if (row.state === "held") {
    const did = didWords(row, some(halves), false);
    if (halves.length === 0 || !halves.every(isUp)) return did + ".";
    return `${did}.${blockText(row, halves)}`;
  }
  if (row.state === "failed" && row.deny) {
    const through = some(reached);
    const ping = isPing(t) ? ` ${PING_RULE} ${row.from} to ${row.to}.` : "";
    return didWords(row, through, true) + "." + allowsText(view, row, through) + ping + restText(halves.filter((h) => reached.length > 0 && h.saw !== "reached"));
  }
  if (row.state === "failed") {
    const reason = pair.reason || t.reason || "";
    return didWords(row, some(halves), false) + "." + (reason ? ` ${capFirst(stop(reason))}.` : "");
  }
  return "";
}

// partText is what the other protocol of an unproven row did see. It isn't
// a verdict: the row stays untested.
function partText(row) {
  const seen = ((row.pair && row.pair.halves) || []).filter((h) => h !== row.half && h.saw === "blocked" && isUp(h));
  return seen.map((h) => (byOwnWord(h)
    ? `On ${up(h.protocol)}, ${row.from} was blocked. ${ownWord(row.to)}`
    : `On ${up(h.protocol)}, ${row.from} was blocked (${row.to} was up: ${upWords(row, [h])}).`)).join(" ");
}

function causeKey(row, code) {
  if (code === "unresolved") {
    return `unresolved:${row.identity || ""}:${row.side || ""}:${sideSelector(row)}`;
  }
  if (code === "skipped") {
    const b = row.test.skippedBy || {};
    return `skipped:${b.flag || ""}:${b.value || ""}:${row.test.skipped || ""}`;
  }
  if (refusedCause(code)) {
    if (!row.refusal) return `${code}:${row.detail || ""}`; // a login no account can have
    const r = row.refusal;
    const es = row.refusals && row.refusals.length
      ? row.refusals
      : [{ refusal: r, rule: row.rule }];
    const reasons = unique(es.map((e) =>
      `${(e.refusal.rule || "").toLowerCase()}:${e.refusal.capability || ""}:${e.refusal.reason || ""}`)).sort();
    return `${code}:${r.engine || ""}:${reasons.join("|")}`;
  }
  if (code === "no-listener" && row.half) return `no-listener:${row.to}:${row.half.protocol}:${row.port}`;
  if (code === "no-account") return `no-account:${row.to}:${row.test.ssh}`;
  if (code === "no-ssh-server") return `no-ssh-server:${row.half ? row.to : row.detail}`;
  if (code === "no-probe") return `no-probe:${row.half.protocol}:${row.half.issue || ""}:${protocols(row.test).join("+")}`;
  if (row.half) return `${code}:${isSSH(row.half) ? "ssh" : row.half.protocol}:${routerOf(row)}`;
  if (code === "unproved" || code === "moved" || code === "two-spellings" || code === "incomplete" || code === "own-lan" || code === "own-exit" || code === "route-not-enabled") return `${code}:${row.detail || ""}`;
  return code;
}

// whyFor is why a row is untested, and what would prove it. When both
// protocols of a policy's test are unproven, it says why for each, so fixing
// one doesn't only uncover the other.
export function whyFor(row) {
  const halves = row.half ? row.pair.halves.filter((h) => h.cause) : [];
  if (halves.length < 2) return whyOne(row);
  const whys = halves.map((h) => whyOne({ ...row, half: h, causeCode: h.cause, detail: h.reason || row.detail }));
  const [first] = whys;
  const same = (k) => whys.every((w) => w[k] === first[k]);
  if (same("title") && same("text") && same("prove")) return first;
  // Said once when it's the same for both, else after its protocol's name.
  const each = (k) => (same(k) ? first[k] : whys.map((w, i) => w[k] && `${up(halves[i].protocol)}: ${w[k]}`).filter(Boolean).join(" "));
  return {
    code: first.code,
    key: whys.map((w) => w.key).join("+"),
    title: unique(whys.map((w) => w.title)).map((t, i) => (i === 0 ? t : lowFirst(t))).join(", and "),
    text: each("text"),
    prove: each("prove"),
  };
}

function whyOne(row) {
  const code = row.causeCode, c = CAUSE[code];
  if (!c) {
    const detail = row.detail || "";
    return {
      code: "lab",
      key: "lab:" + detail,
      title: "The lab couldn't set this up",
      text: detail ? capFirst(stop(detail)) + "." : MEANING.UNKNOWN,
      prove: "",
    };
  }
  return {
    code,
    key: causeKey(row, code),
    title: typeof c.title === "function" ? c.title(row) : c.title,
    text: c.text(row),
    prove: c.prove ? c.prove(row) : "",
  };
}

export function refusalOf(pair, view) {
  const seen = new Set();
  const refusals = [];
  for (const r of pair.refusals || []) {
    const k = (r.rule || "").toLowerCase() + " " + (r.capability || "") + " " + (r.reason || "");
    if (seen.has(k)) continue;
    seen.add(k);
    refusals.push({ refusal: r, rule: r.rule ? ruleAt(view, r.rule) || sshRuleAt(r.rule) : null });
  }
  const first = refusals.find((x) => x.rule) || refusals[0] || null;
  return {
    refusal: first ? first.refusal : null,
    rule: first ? first.rule : null,
    refusals,
  };
}

// codeOf is the cause code of a pair's refusals, as the runner gives it.
const codeOf = (refusals) => (refusals.every((r) => r.refusal.capability === "unclear-name") ? "unclear-name" : "engine");

function causeOf(row, view) {
  let code = "", half = null, refusal = null, rule = null, refusals = [];
  const pair = row.pair, t = row.test;
  if (row.state === "waiting") code = "waiting";
  else if (row.state === "skipped") code = "skipped";
  else if (row.notInRun) code = "notrun";
  else if (row.state === "untested") {
    if (pair && pair.cause) {
      switch (pair.cause) {
        case "engine":
        case "unclear-name": {
          const r = refusalOf(pair, view);
          if (r.refusal) { code = codeOf(r.refusals); refusal = r.refusal; rule = r.rule; refusals = r.refusals; }
          break;
        }
        case "moved": code = "moved"; break;
        case "unproved": code = "unproved"; break;
        case "route-not-enabled": code = "route-not-enabled"; break;
        case "halves": {
          const hs = pair.halves || [];
          const bad = hs.find((h) => h.cause);
          if (bad) { code = bad.cause; half = bad; }
          break;
        }
        default: break; // an old or unknown cause: show the runner's text
      }
    } else if (t.cause) {
      if (t.cause === "two-spellings" || t.cause === "incomplete" || t.cause === "unresolved" || t.cause === "no-port" || t.cause === "same-device" || t.cause === "own-lan" || t.cause === "own-exit" ||
          t.cause === "no-listener" || t.cause === "no-ssh-server" || t.cause === "unclear-name" || t.cause === "tofu" || t.cause === "unproved") {
        code = t.cause;
      }
    } else if (pair && (pair.refusals || []).length) {
      const r = refusalOf(pair, view);
      if (r.refusal) { code = codeOf(r.refusals); refusal = r.refusal; rule = r.rule; refusals = r.refusals; }
    } else if (pair && (pair.halves || []).some((h) => h.cause)) {
      half = pair.halves.find((h) => h.cause);
      code = half.cause;
    }
  }
  row.causeCode = code;
  row.half = half;
  row.refusal = refusal;
  row.rule = rule;
  row.refusals = refusals;
}

// Builds one row per test and device pair (or one loose row when the test
// has no pair). Result pairs win when a run has them; otherwise the
// planned pairs are used, as for a skipped test or before any run.
export function rows(view, run) {
  const out = [];
  const got = new Map(((run && run.tests) || []).map((t) => [t.name, t]));
  const seenTests = new Set();
  let n = 0;

  function addTest(plan, res, testOnlyInResult) {
    const t = { ...(plan || {}), ...(res || {}) };
    t.name = (plan && plan.name) || (res && res.name) || "";
    t.from = (res && res.from) || (plan && plan.from) || "";
    t.to = (res && res.to) || (plan && plan.to) || "";
    t.comment = (res && res.comment) || (plan && plan.comment) || "";
    t.cause = (res && res.cause) || (plan && plan.cause) || "";
    t.identity = (res && res.identity) || (plan && plan.identity) || "";
    t.side = (plan && plan.side) || (res && res.side) || "";
    t.skipped = (res && res.skipped) || (plan && plan.skipped) || "";
    t.skippedBy = (res && res.skippedBy) || (plan && plan.skippedBy) || null;
    t.protocols = (res && res.protocols && res.protocols.length) ? res.protocols
      : (plan && plan.protocols && plan.protocols.length ? plan.protocols : ["tcp"]);
    t.port = (res && res.port) || (plan && plan.port) || 0;
    t.expect = (res && res.expect) || (plan && plan.expect) || "allow";
    t.where = (res && res.where) || (plan && plan.where) || "";
    t.source = (res && res.source) || (plan && plan.source) || "tests";
    t.labels = (res && res.labels) || (plan && plan.labels) || [];
    t.unknown = (plan && plan.unknown) || "";
    t.result = (res && res.result) || "";
    t.reason = (res && res.reason) || "";
    const notInRun = !!run && !res && !testOnlyInResult;
    const plannedPairs = ((plan && plan.pairs) || []).filter(Boolean);
    const resultPairs = res && Array.isArray(res.pairs) ? res.pairs : [];
    const useResultPairs = resultPairs.length > 0;
    const pairList = useResultPairs ? resultPairs : plannedPairs;
    const testId = "t" + (n++);
    const rowsForTest = [];

    const makeRow = (from, to, pair, index, loose) => {
      const hasResult = !!(pair && pair.result);
      let state;
      if (!run) state = "waiting";
      else if (t.skipped && !hasResult) state = "skipped";
      else if (loose) {
        state = hasResult ? VERDICT[pair.result] : (t.result ? VERDICT[t.result] : "untested");
        if (!state) state = "untested";
      } else if (hasResult) state = VERDICT[pair.result];
      else state = notInRun ? "untested" : "untested";
      const verdict = state === "held" ? "held" : state === "failed" ? "failed" : "untested";
      const ruleRefs = t.expect === "deny" ? [] : testRules(view, from, to, t);
      const row = {
        id: `${testId}:${index}`,
        testId,
        test: t,
        from, to, loose,
        deny: t.expect === "deny",
        word: { deny: "block", check: "check" }[t.expect] || "allow",
        verb: verb(t),
        tail: tail(t),
        port: t.port,
        protocols: protocols(t),
        state, verdict,
        notInRun,
        testOnlyInResult,
        cli: (pair && pair.result) || t.result || (t.skipped ? "skipped" : ""),
        pair: pair || null,
        identity: t.identity || "",
        side: t.side || "",
        rules: ruleRefs.map((r) => r.id),
        ruleRefs,
        refusals: [],
        detail: (pair && pair.reason) || t.reason || t.unknown || "",
        profile: run ? run.profile : "",
        where: whereFor(t, view),
        wider: !loose && (t.from !== from || t.to !== to),
        others: [],
      };
      row.verdictSays = verdictWords(row);
      row.says = (state === "held" || state === "failed") ? saysText(view, row, pair) : "";
      if (verdict === "untested") causeOf(row, view);
      if (row.half) row.says = partText(row);
      row.why = verdict === "untested" ? whyFor(row) : null;
      return row;
    };

    if (pairList.length > 0) {
      pairList.forEach((pair, i) => {
        const p = useResultPairs ? pair : { ...pair, result: "" };
        const row = makeRow(p.from, p.to, p, i, false);
        rowsForTest.push(row);
      });
    } else {
      const row = makeRow(t.from, t.to, null, 0, true);
      rowsForTest.push(row);
    }
    for (const r of rowsForTest) {
      r.others = rowsForTest.filter((x) => x !== r).map((x) => ({
        from: x.from, to: x.to, state: x.state, verdict: x.verdict,
      }));
    }
    out.push(...rowsForTest);
  }

  for (const plan of view.tests || []) {
    seenTests.add(plan.name);
    addTest(plan, got.get(plan.name), false);
  }
  for (const res of (run && run.tests) || []) {
    if (seenTests.has(res.name)) continue;
    addTest(null, res, true);
  }
  out.sort((a, b) =>
    a.from.localeCompare(b.from) || a.to.localeCompare(b.to) ||
    Number(a.port) - Number(b.port) || a.test.name.localeCompare(b.test.name));
  return out;
}

// groups groups untested rows by the cause that stopped them.
export function groups(list) {
  const by = new Map();
  for (const r of list) {
    if (r.verdict !== "untested" || !r.why) continue;
    const k = r.why.key;
    if (!by.has(k)) by.set(k, { key: k, why: r.why, rows: [] });
    by.get(k).rows.push(r);
  }
  return [...by.values()];
}

// counts is the headline and tally: intents by verdict, never folding
// untested into held.
export function counts(list) {
  const n = (v) => list.filter((r) => r.verdict === v).length;
  return {
    failed: n("failed"),
    untested: n("untested"),
    held: n("held"),
    total: list.length,
    tests: unique(list.map((r) => r.test && r.test.name).filter(Boolean)).length,
    waiting: list.length > 0 && list.every((r) => r.state === "waiting"),
  };
}

// policyOnly lists the ports a policy path allows that no test on that
// pair asks about: a bare port is TCP and UDP, so proving TCP leaves UDP.
// A rule for ICMP is about pings, which have no port. A login asks about more
// than the port, so it leaves the port's rule here.
export function policyOnly(view, list) {
  const out = [];
  for (const path of view.paths || []) {
    const seen = new Set();
    for (const r of list) {
      if (r.loose || isLogin(r.test) || r.from !== path.from || r.to !== path.to) continue;
      for (const proto of protocols(r.test)) seen.add(proto + ":" + r.test.port);
    }
    for (const p of untested(path.ports || [], seen)) {
      const { rules, maybe } = policyRules(view, path, p);
      const app = p.port === "app", ping = isPingPort(p.port);
      const way = ping ? "ping" : "connect to";
      const does = app ? (maybe ? "may have" : "has") + " an app capability on" : `${maybe ? "may be able to" : "can"} ${way}`;
      const on = app || ping ? "" : ` on ${portLabel(p)}`;
      out.push({
        id: `policy:${path.from}>${path.to}:${p.port}:${(p.except || []).join("+")}`,
        from: path.from, to: path.to,
        port: p, rules, maybe, verb: way, does, on,
        sentence: `${path.from} ${does} ${path.to}${on}`,
      });
    }
  }
  out.sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to) || a.port.port.localeCompare(b.port.port));
  return out;
}

export { VERDICT };
