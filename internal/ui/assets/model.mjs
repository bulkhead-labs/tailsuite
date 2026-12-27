// The page's model (#93): every test is an intent, and every row is one
// device pair on one port, from one test. A row and a chip on the map are
// the same thing. Verdicts are held, failed or untested (UNKNOWN, REFUSED,
// skipped, waiting); nothing unproven ever becomes held (0001).
import {
  CAUSE, MEANING, PING_RULE, protocols, onWords, isPing, verb, up, unique, andList, stop, capFirst, lowFirst,
  ruleAt, portLabel, untested, sideSelector,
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
      return "Probing the tests";
    case "stopping": return "Stopping the run";
    case "done": return "The run finished";
    default: return "";
  }
}

export function verdictWords(row) {
  const word = row.deny ? "block" : "allow";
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
  return `${row.from} should ${row.deny ? "not " : ""}${row.verb} ${row.to}${row.on && ` on ${row.on}`}`;
}

// isPort says whether a string is a port, range or wildcard a rule can
// cover, so host:port entries and identity names containing a colon can
// be told apart.
function isPort(p) {
  return p === "*" || /^\d+$/.test(p) || /^\d+-\d+$/.test(p);
}

// rulePorts are the ports a rule allows, from a grant's `ports` and an
// ACL's `dst` entries, which carry host:port (split at the last colon so
// an IPv6 host keeps its own).
export function rulePorts(r) {
  if (r.ports && r.ports.length) return [...r.ports];
  const out = [];
  for (const d of r.dst || []) {
    const i = d.lastIndexOf(":");
    if (i <= 0 || i === d.length - 1) continue;
    const p = d.slice(i + 1);
    if (isPort(p)) out.push(p);
  }
  return out;
}

// portCovers says whether a port spec ("*", "80", "tcp:80", "8000-9000",
// "tcp:*") covers the test's port and protocols. A bare port matches
// both protocols, and any port at all lets a ping through (0049).
function portCovers(p, t) {
  if (p === "*") return true;
  if (p === "app") return false;
  if (isPing(t)) return true;
  const ps = protocols(t).map((x) => x.toLowerCase());
  const i = p.indexOf(":");
  let spec = p;
  if (i >= 0) {
    const proto = p.slice(0, i).toLowerCase();
    if (!ps.includes(proto)) return false;
    spec = p.slice(i + 1);
  }
  if (spec === "*") return true;
  const range = /^(\d+)-(\d+)$/.exec(spec);
  if (range) {
    const n = Number(t.port), lo = Number(range[1]), hi = Number(range[2]);
    return Number.isFinite(n) && n >= lo && n <= hi;
  }
  return /^\d+$/.test(spec) && spec === String(t.port);
}

// ruleCoversTest says whether one of a rule's ports covers a test's port
// and protocols.
export function ruleCoversTest(r, t) {
  return rulePorts(r).some((p) => portCovers(p, t));
}

// portSpecsOverlap says whether two port specs ("80", "8000-9000", "*")
// share a port.
function portSpecsOverlap(a, b) {
  if (a === "*" || b === "*") return true;
  const ra = /^(\d+)-(\d+)$/.exec(a);
  const rb = /^(\d+)-(\d+)$/.exec(b);
  if (!ra && !rb) return a === b;
  const alo = ra ? Number(ra[1]) : Number(a), ahi = ra ? Number(ra[2]) : Number(a);
  const blo = rb ? Number(rb[1]) : Number(b), bhi = rb ? Number(rb[2]) : Number(b);
  return alo <= bhi && blo <= ahi;
}

// specCoversPolicy says whether one port spec of a rule covers a
// policy-only port entry ({port, except}): the port range overlaps and
// the protocol covers what remains of the policy port.
function specCoversPolicy(spec, pp) {
  const p = pp.port;
  if (spec === "app" || p === "app") return spec === p;
  if (spec === "*" || p === "*") return true;
  let rp = "", rs = spec;
  const ri = spec.indexOf(":");
  if (ri >= 0) { rp = spec.slice(0, ri).toLowerCase(); rs = spec.slice(ri + 1); }
  let pp0 = "", ps = p;
  const pi = p.indexOf(":");
  if (pi >= 0) { pp0 = p.slice(0, pi).toLowerCase(); ps = p.slice(pi + 1); }
  if (rp && pp0 && rp !== pp0) return false;
  if (!pp0) {
    if (pp.except) {
      if (rp && pp.except.includes(rp)) return false;
    } else if (rp) {
      return false;
    }
  }
  return portSpecsOverlap(rs, ps);
}

// ruleCoversPolicyPort says whether a rule covers a policy-only port.
function ruleCoversPolicyPort(r, pp) {
  return rulePorts(r).some((spec) => specCoversPolicy(spec, pp));
}

// allowedBy is the rules that let from reach to on what t asserts.
function allowedBy(view, from, to, t) {
  const path = (view.paths || []).find((p) => p.from === from && p.to === to);
  return ((path && path.rules) || [])
    .map((id) => (view.rules || []).find((r) => r.id === id))
    .filter((r) => r && ruleCoversTest(r, t));
}

// rulesFor returns the policy rules that draw a pair, optionally only
// those whose ports cover t.
export function rulesFor(view, from, to, t) {
  const ids = [];
  for (const p of view.paths || []) {
    if (p.from !== from || p.to !== to) continue;
    for (const id of p.rules || []) if (!ids.includes(id)) ids.push(id);
  }
  return ids
    .map((id) => (view.rules || []).find((r) => r.id === id))
    .filter((r) => r && (!t || ruleCoversTest(r, t)));
}

// undrawnRules are the policy rules the map cannot draw a path for, or
// whose entry has a Missing note (such as an IP set naming no device).
export function undrawnRules(view) {
  const drawn = new Set();
  for (const p of view.paths || []) {
    for (const id of p.rules || []) drawn.add(id);
  }
  return (view.rules || []).filter((r) => !drawn.has(r.id) || (r.missing && r.missing.length > 0));
}

function whereFor(t, view) {
  const m = /^\/(tests|sshTests)\/(\d+)\//.exec(t.where || "");
  if (t.source === "policy" && m) return `${view.policyFile || "policy.hujson"}, ${m[1]}[${m[2]}]`;
  return t.where || "";
}

// didWords is what the traffic did over some protocols: "laptop connected to
// dns on UDP 53", "laptop couldn't ping db". how is " over HTTP", or "".
function didWords(row, protos, got, how = "") {
  if (protos.includes("icmp")) return `${row.from} ${got ? "pinged" : "couldn't ping"} ${row.to}`;
  return `${row.from} ${got ? "connected" : "couldn't connect"} to ${row.to}${how} on ${onWords({ port: row.port, protocols: protos })}`;
}

// upWords says who the target answered while it blocked the test's source.
// A control stands for its own protocol only, so two protocols whose
// controls differ are both named.
function upWords(row, halves) {
  const who = halves.map((h) => {
    const self = h.control.from === row.to;
    if (h.protocol === "icmp") return self ? "its own ping" : `${h.control.from}'s ping`;
    return self ? "itself" : h.control.from;
  });
  const said = unique(who).length === 1
    ? who[0] + (who.length > 1 ? ` on ${andList(halves.map((h) => up(h.protocol)))}` : "")
    : andList(who.map((w, i) => `${w} on ${up(halves[i].protocol)}`));
  return `it answered ${said}`;
}

const isUp = (h) => !!(h.control && h.control.alive);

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

// saysText is what the traffic did, for a row that held or failed. It names
// the protocols that decided it: a deny fails on the one that got through.
function saysText(view, row, pair) {
  if (!pair) return "";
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
    return `${did}. ${row.to} was up (${upWords(row, halves)}), so the block is real.`;
  }
  if (row.state === "failed" && row.deny) {
    const through = some(reached);
    const by = allowedBy(view, row.from, row.to, { ...t, protocols: through });
    const quote = by.map((r) => (r.comment ? `${r.id} (“${stop(r.comment)}”)` : r.id));
    const why = quote.length
      ? ` ${capFirst(andList(quote))} ${by.length > 1 ? "allow" : "allows"} it.`
      : " No rule on the page explains it.";
    const ping = isPing(t) ? ` ${PING_RULE} ${row.from} to ${row.to}.` : "";
    return didWords(row, through, true) + "." + why + ping + restText(halves.filter((h) => reached.length > 0 && h.saw !== "reached"));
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
  return seen.map((h) =>
    `On ${up(h.protocol)}, ${row.from} was blocked (${row.to} was up: ${upWords(row, [h])}).`).join(" ");
}

function causeKey(row, code) {
  if (code === "unresolved") {
    return `unresolved:${row.identity || ""}:${row.side || ""}:${sideSelector(row)}`;
  }
  if (code === "skipped") {
    const b = row.test.skippedBy || {};
    return `skipped:${b.flag || ""}:${b.value || ""}:${row.test.skipped || ""}`;
  }
  if (code === "engine") {
    const r = row.refusal || {};
    const es = row.refusals && row.refusals.length
      ? row.refusals
      : [{ refusal: r, rule: row.rule }];
    const reasons = unique(es.map((e) =>
      `${(e.refusal.rule || "").toLowerCase()}:${e.refusal.capability || ""}`)).sort();
    return `engine:${r.engine || ""}:${reasons.join("|")}`;
  }
  if (code === "no-listener" && row.half) return `no-listener:${row.to}:${row.half.protocol}:${row.port}`;
  if (code === "no-probe") return `no-probe:${row.half.protocol}:${row.half.issue || ""}:${protocols(row.test).join("+")}`;
  if (row.half) return `${code}:${row.half.protocol}`;
  if (code === "unproved" || code === "moved") return `${code}:${row.detail || ""}`;
  return code;
}

// whyFor is why a row is untested, and what would prove it. When both
// protocols of a policy's test are unproven, it says why for each, so fixing
// one doesn't only uncover the other.
function whyFor(row) {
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

function refusalOf(pair, view) {
  const seen = new Set();
  const refusals = [];
  for (const r of pair.refusals || []) {
    const k = (r.rule || "").toLowerCase() + " " + (r.capability || "");
    if (seen.has(k)) continue;
    seen.add(k);
    refusals.push({ refusal: r, rule: r.rule ? ruleAt(view, r.rule) || null : null });
  }
  const first = refusals.find((x) => x.rule) || refusals[0] || null;
  return {
    refusal: first ? first.refusal : null,
    rule: first ? first.rule : null,
    refusals,
  };
}

function causeOf(row, view) {
  let code = "", half = null, refusal = null, rule = null, refusals = [];
  const pair = row.pair, t = row.test;
  if (row.state === "waiting") code = "waiting";
  else if (row.state === "skipped") code = "skipped";
  else if (row.notInRun) code = "notrun";
  else if (row.state === "untested") {
    if (pair && pair.cause) {
      switch (pair.cause) {
        case "engine": {
          const r = refusalOf(pair, view);
          if (r.refusal) { code = "engine"; refusal = r.refusal; rule = r.rule; refusals = r.refusals; }
          break;
        }
        case "moved": code = "moved"; break;
        case "unproved": code = "unproved"; break;
        case "needs-ssh": code = "needs-ssh"; break;
        case "halves": {
          const hs = pair.halves || [];
          const bad = hs.find((h) => h.cause);
          if (bad) { code = bad.cause; half = bad; }
          break;
        }
        default: break; // an old or unknown cause: show the runner's text
      }
    } else if (t.cause) {
      if (t.cause === "unresolved" || t.cause === "no-port" || t.cause === "same-device" ||
          t.cause === "no-listener" || t.cause === "tofu" || t.cause === "unproved") {
        code = t.cause;
      }
    } else if (pair && (pair.refusals || []).length) {
      const r = refusalOf(pair, view);
      if (r.refusal) { code = "engine"; refusal = r.refusal; rule = r.rule; refusals = r.refusals; }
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
      const ruleRefs = t.expect === "deny" ? [] : rulesFor(view, from, to, t);
      const row = {
        id: `${testId}:${index}`,
        testId,
        test: t,
        from, to, loose,
        deny: t.expect === "deny",
        word: t.expect === "deny" ? "block" : "allow",
        verb: verb(t),
        on: onWords(t),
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
// pair asks about, using real protocol coverage: a bare port covers
// protocols, so proving TCP leaves UDP.
export function policyOnly(view, list) {
  const out = [];
  for (const path of view.paths || []) {
    const seen = new Set();
    for (const r of list) {
      if (r.loose || r.from !== path.from || r.to !== path.to) continue;
      for (const proto of protocols(r.test)) seen.add(proto.toLowerCase() + ":" + r.test.port);
    }
    for (const p of untested(path.ports || [], seen)) {
      const rules = (path.rules || [])
        .map((id) => (view.rules || []).find((r) => r.id === id))
        .filter((r) => r && ruleCoversPolicyPort(r, p));
      out.push({
        id: `policy:${path.from}>${path.to}:${p.port}:${(p.except || []).join("+")}`,
        from: path.from, to: path.to,
        port: p, rules,
        sentence: `${path.from} can connect to ${path.to} on ${portLabel(p)}`,
      });
    }
  }
  out.sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to) || a.port.port.localeCompare(b.port.port));
  return out;
}

export { VERDICT };
