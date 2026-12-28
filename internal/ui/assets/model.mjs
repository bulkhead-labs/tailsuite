// The page's model (#93): every test is an intent, and every row is one
// device pair on one port, from one test. A row and a chip on the map are
// the same thing. Verdicts are held, failed or untested (UNKNOWN, REFUSED,
// skipped, waiting); nothing unproven ever becomes held (0001).
import {
  CAUSE, MEANING, protocols, onWords, up, unique, andList, stop, capFirst,
  orList, ruleAt, portLabel, untested, sideSelector,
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
  return `${row.from} should ${row.deny ? "not " : ""}connect to ${row.to} on ${row.on}`;
}

// opensOf is what the view reads each rule as opening on t's port, from one
// device to another, for any protocol t names. Go reads the policy
// (policy.Ports); the page only compares numbers and names.
function opensOf(view, from, to, t) {
  const read = (view.reads || []).find((r) => r.from === from && r.to === to);
  const port = Number(t.port), ps = protocols(t);
  return ((read && read.opens) || []).filter((o) =>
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
// condition.
function policyRules(view, path, pp) {
  if (pp.port === "app") {
    const rules = rulesOf(view, path.rules || []).filter((r) => (r.ports || []).includes("app"));
    return { rules, maybe: rules.every((r) => r.condition) };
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

// saysText is what the traffic did, for a row that held or failed.
function saysText(view, row, pair) {
  if (!pair) return "";
  const t = row.test, deny = t.expect === "deny";
  const halves = pair.halves || [];
  const through = halves.filter((h) => h.saw === "reached").map((h) => h.protocol);
  const first = row.state === "failed" && deny && through.length ? through[0] : halves[0] ? halves[0].protocol : protocols(t)[0];
  const on = t.port ? `${up(first)} ${t.port}` : "a port that can't be probed";
  if (row.state === "held") {
    if (!deny) {
      const blind = halves.find((h) => h.saw === "unknown");
      const also = blind ? ` ${up(blind.protocol)} wasn't probed${blind.reason ? ` (${stop(blind.reason)})` : ""}.` : "";
      return `${row.from} connected to ${row.to}${pair.probe === "http" ? " over HTTP" : ""} on ${on}.` + also;
    }
    const ctl = halves.find((h) => h.control && h.control.alive);
    if (ctl) {
      const c = ctl.control;
      return `${row.from} couldn't connect to ${row.to} on ${on}. ${row.to} was up (it answered ${c.from === row.to ? "itself" : c.from}), so the block is real.`;
    }
    return `${row.from} couldn't connect to ${row.to} on ${on}.`;
  }
  if (row.state === "failed") {
    if (deny) {
      const got = { ...t, protocols: [first] };
      const by = allowedBy(view, row.from, row.to, got);
      const quote = by.map((r) => (r.comment ? `${r.id} (“${stop(r.comment)}”)` : r.id));
      const why = quote.length
        ? ` ${capFirst(andList(quote))} ${by.length > 1 ? "allow" : "allows"} it.`
        : noneAllows(view, row.from, row.to, got);
      return `${row.from} connected to ${row.to} on ${on}.` + why;
    }
    const reason = pair.reason || t.reason || "";
    return `${row.from} couldn't connect to ${row.to} on ${on}.` + (reason ? ` ${capFirst(stop(reason))}.` : "");
  }
  return "";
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
  if (code === "no-probe") return `no-probe:${row.half ? row.half.protocol : ""}:${row.half ? row.half.issue || "" : ""}`;
  if (code === "unproved" || code === "moved") return `${code}:${row.detail || ""}`;
  return code;
}

export function whyFor(row) {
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
      const ruleRefs = t.expect === "deny" ? [] : testRules(view, from, to, t);
      const row = {
        id: `${testId}:${index}`,
        testId,
        test: t,
        from, to, loose,
        deny: t.expect === "deny",
        word: t.expect === "deny" ? "block" : "allow",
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
export function policyOnly(view, list) {
  const out = [];
  for (const path of view.paths || []) {
    const seen = new Set();
    for (const r of list) {
      if (r.loose || r.from !== path.from || r.to !== path.to) continue;
      for (const proto of protocols(r.test)) seen.add(proto + ":" + r.test.port);
    }
    for (const p of untested(path.ports || [], seen)) {
      const { rules, maybe } = policyRules(view, path, p);
      const app = p.port === "app";
      const does = app ? (maybe ? "may have" : "has") + " an app capability on" : (maybe ? "may be able to" : "can") + " connect to";
      const on = app ? "" : ` on ${portLabel(p)}`;
      out.push({
        id: `policy:${path.from}>${path.to}:${p.port}:${(p.except || []).join("+")}`,
        from: path.from, to: path.to,
        port: p, rules, maybe, does, on,
        sentence: `${path.from} ${does} ${path.to}${on}`,
      });
    }
  }
  out.sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to) || a.port.port.localeCompare(b.port.port));
  return out;
}

export { VERDICT };
