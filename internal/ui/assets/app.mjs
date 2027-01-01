// The tailsuite lab UI (decisions 0017, 0031, 0035, 0036). Verdict first:
// what failed, what couldn't be tested here and why, what held, and what
// the policy allows with no test. The map is on the side, and a row and a
// line on the map are the same intent. It keeps the one-time link trade,
// the session secret and the Server-Sent Events stream.
import { h, render } from "./vendor/preact.mjs";
import { useEffect, useMemo, useRef, useState } from "./vendor/hooks.mjs";
import htm from "./vendor/htm.mjs";
import { ruleRef, ruleSays, MEANING } from "./words.mjs";
import { rows as buildRows, groups as buildGroups, counts as countRows, policyOnly, undrawnRules, ruleNotes, rulesFor, STATE_WORD, mergeJob, pickProfile, runPhase, runAnnounce } from "./model.mjs";
import { LabMap, matches, matchesPolicy, matchesRule, picked } from "./map.mjs";
import { Matrix } from "./matrix.mjs";

const html = htm.bind(h);
const KEY = "tailsuite-session";

function stored() {
  try { return sessionStorage.getItem(KEY) || ""; } catch { return ""; }
}
function store(s) {
  try { if (s) sessionStorage.setItem(KEY, s); else sessionStorage.removeItem(KEY); } catch { /* the session lasts this load only */ }
}

// session returns a live session secret. A link in the address bar wins,
// even over a stored session, since a fresh link is pasted to replace a
// dead one: its secret leaves the address bar and is traded. Otherwise
// the stored session.
async function session() {
  const secret = location.hash.slice(1);
  if (!secret) {
    const have = stored();
    if (have) return have;
    throw new Error("Open the link tailsuite up printed. Press Enter in its terminal for a fresh one.");
  }
  history.replaceState(null, "", location.pathname);
  const res = await fetch("/api/session", { method: "POST", headers: { "X-Tailsuite-Link": secret } });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || "The link was refused.");
  store(body.session);
  return body.session;
}

// stream reads Server-Sent Events from fetch, which can send the session
// header that EventSource can't.
async function stream(sess, on, signal) {
  const res = await fetch("/api/events", { headers: { "X-Tailsuite-Session": sess }, signal });
  if (res.status === 401) {
    store("");
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || "The session has ended.");
  }
  if (!res.ok || !res.body) throw new Error("The lab's stream failed (" + res.status + ").");
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) throw new Error("tailsuite up has stopped. Start it again for a fresh link.");
    buf += value;
    let i;
    while ((i = buf.indexOf("\n\n")) >= 0) {
      const chunk = buf.slice(0, i);
      buf = buf.slice(i + 2);
      let event = "message", data = "";
      for (const line of chunk.split("\n")) {
        if (line.startsWith("event: ")) event = line.slice(7);
        else if (line.startsWith("data: ")) data += line.slice(6);
      }
      if (event === "ended") {
        store("");
        throw new Error(data ? JSON.parse(data) : "The session has ended.");
      }
      on(event, data ? JSON.parse(data) : null);
    }
  }
}

const WORD = { held: "Held", failed: "Failed", untested: "Not tested", skipped: "Left out", waiting: "Not run yet", notest: "No test" };

const PATH = { held: "M4 10.5l4 4 8-9", failed: "M5 5l10 10M15 5L5 15" };
const GLYPH = { untested: "?", skipped: "–", waiting: "·", notest: "·" };

// Mark is the verdict's square: filled when traffic proved something,
// hollow and dashed when nothing did.
function Mark({ v, small }) {
  return html`<span class=${"mark mark-" + v + (small ? " mark-s" : "")} role="img" aria-label=${WORD[v] || v}>
    ${PATH[v]
      ? html`<svg viewBox="0 0 20 20" aria-hidden="true"><path d=${PATH[v]} fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="square" /></svg>`
      : (GLYPH[v] || "·")}
  </span>`;
}

function Stamp({ v }) {
  return html`<span class=${"stamp stamp-" + v}><${Mark} v=${v} small />${WORD[v]}</span>`;
}

// Cli is the word tailsuite test prints for the same result, kept as a
// small grey tag. It explains itself on hover and keyboard focus (#89).
const Cli = ({ w }) => w
  ? html`<span class="cli-wrap">
      <span class="cli" tabindex="0" role="note" aria-label=${`${w}: ${MEANING[w] || w}`}>${w}</span>
      <span class="tip" role="tooltip">${MEANING[w] || w}</span>
    </span>`
  : null;

// Say is the intent in a plain sentence. Allow or block is said in words,
// never in color.
function Say({ r }) {
  return html`<span class="say"><code class="nm">${r.from}</code> should ${r.deny ? html`<b class="not">not</b> ` : ""}${r.verb} <code class="nm">${r.to}</code>${r.tail}</span>`;
}

// Why is the reason something wasn't tested, and what would prove it.
function Why({ w, title }) {
  return html`<div class="why">
    ${title !== false && html`<b class="why-t">${w.title}</b>`}
    <p>${w.text}</p>
    ${w.prove && html`<p class="fix"><b>To prove it</b> ${w.prove}</p>`}
  </div>`;
}

const n = (k, one, many) => `${k} ${k === 1 ? one : many}`;

function Headline({ c, canRun }) {
  if (c.total === 0) {
    return html`<div class="A-head"><h1>No intents yet.</h1><p>Add tests to <code>tests/</code> or to the policy's own <code>tests</code>.</p></div>`;
  }
  if (c.waiting) {
    return html`<div class="A-head"><h1>Nothing has run yet.</h1>
      <p>${n(c.total, "intent is", "intents are")} waiting. ${canRun
        ? html`Press Run, or use <code>tailsuite test</code> in this folder.`
        : html`Run <code>tailsuite test</code> in this folder.`}</p></div>`;
  }
  const rest = [
    c.held && `${c.held} held`,
    c.untested && `${c.untested} couldn't be tested here${c.failed ? "" : ", so " + (c.untested === 1 ? "it isn't" : "they aren't") + " proven"}`,
  ].filter(Boolean).join(". ");
  const top = c.failed
    ? html`<h1 class="is-failed">${n(c.failed, "intent", "intents")} failed.</h1>`
    : c.untested
      ? html`<h1>No intent failed.</h1>`
      : html`<h1 class="is-held">All ${c.total} intents held.</h1>`;
  return html`<div class="A-head">${top}${rest && html`<p>${rest}.</p>`}</div>`;
}

function Tally({ c, tests, lans, internet }) {
  const seg = (v, k, label) => k > 0 && html`<span class=${"seg seg-" + v} style=${{ flexGrow: k }}>
    <span class="seg-bar"></span><span class="seg-n">${k}</span> <span class="seg-l">${label}</span></span>`;
  return html`<div>
    <div class="A-tally" role="img" aria-label=${`${c.failed} failed, ${c.untested} not tested, ${c.held} held`}>
      ${seg("failed", c.failed, "failed")}${seg("untested", c.untested, "not tested")}${seg("held", c.held, "held")}
    </div>
    <p class="A-unit">${n(c.total, "intent", "intents")} from ${n(tests, "test", "tests")}. An intent is one device reaching one other${lans && internet ? ", a machine behind one or the internet," : lans ? ", or a machine behind one," : internet ? ", or the internet," : ""} on one port, pinging it, or logging in to it as one account, so a test that covers two ${lans || internet ? "of them" : "devices"} is two.</p>
  </div>`;
}

// Baseline is what tailsuite's own checks say (decision 0053). The runner
// wrote the sentences, and the page prints them as they are. They aren't the
// user's tests, so they have no verdict's color: every tag is grey.
function Baseline({ b }) {
  const first = b.checks[0].skipped;
  const none = first && b.checks.every((k) => k.skipped === first);
  return html`<section class="A-sec A-sec-baseline">
    <h2><span class="A-h">Baseline checks</span><span class="A-n">${b.checks.length}</span>
      <span class="A-sub">${none
        ? `They weren't run (${first}).`
        : `tailsuite's own checks of the policy, not your tests. ${b.fails ? "A finding fails this profile." : "A finding doesn't fail the run."}`}</span></h2>
    ${!none && html`<ul class="A-base">${b.checks.map((k) => html`<li key=${k.name} data-check=${k.check}>
      <span class="base-tag">${k.skipped ? "skipped" : k.result}</span>
      <span><b>${k.name.replace(/^baseline: /, "")}</b>
        ${k.proof === "config" && html` <span class="src">read from the policy file</span>`}
        <span class="base-t">${k.skipped ? `Left out of this run (${k.skipped}).` : k.title}</span></span></li>`)}</ul>`}
  </section>`;
}

// OpenPaths is what the run says of the paths and the policy (decision
// 0050). The runner wrote these sentences, and the page prints them as they
// are: it never works one out from the cells. No color, which means a
// verdict here, and an open path isn't one.
function OpenPaths({ h }) {
  return html`<section class="A-open" data-leads=${String(h.leads)}>
    <h2>${h.title}</h2>
    ${h.detail && html`<p>${h.detail}</p>`}
    <p>${h.policy}</p>
    ${h.detail && html`<p class="A-unit">A path is one device reaching one other on one port and protocol that lab.yaml declares.</p>`}
  </section>`;
}

// Row is one intent: its sentence, the verdict and what the traffic did,
// then the test it came from in its author's words.
function Row({ r, onHot, canRun, disabled, onRunTest }) {
  const t = r.test;
  const runThis = canRun && t.name;
  const more = r.others.length > 0 || t.comment || r.detail || runThis;
  const hot = r.loose ? null : { from: r.from, to: r.to, deny: r.deny };
  const enter = () => onHot(hot);
  const leave = () => onHot(null);
  const head = html`<${Mark} v=${r.state} />
    <span class="row-b">
      <span class="row-say"><${Say} r=${r} /></span>
      <span class="row-v"><b class=${"vs vs-" + r.verdict}>${r.verdictSays}</b> ${r.says}</span>
      <span class="src">
        ${t.name && html`<span class="q">“${t.name}”</span> · `}
        ${r.wider && html`${t.from} → ${t.to} · `}
        ${r.where}
        ${r.ruleRefs && r.ruleRefs.length > 0 && html` · ${r.ruleRefs.map((x) => ruleRef(x)).join(", ")}`}
        ${r.cli && html` · <${Cli} w=${r.cli} />`}
        ${r.notInRun && html` · <span class="cli">not in the last run</span>`}
      </span>
    </span>`;
  const cls = "row row-" + r.verdict;
  if (!more) {
    return html`<div class=${cls} data-from=${r.from} data-to=${r.to} data-state=${r.state} data-test=${t.name}
      onMouseEnter=${enter} onMouseLeave=${leave} onFocusIn=${enter} onFocusOut=${leave}>
      <div class="row-s">${head}</div></div>`;
  }
  return html`<details class=${cls} data-from=${r.from} data-to=${r.to} data-state=${r.state} data-test=${t.name}
    onMouseEnter=${enter} onMouseLeave=${leave} onFocusIn=${enter} onFocusOut=${leave}>
    <summary class="row-s">${head}</summary>
    <div class="ev">
      ${runThis && html`<div class="run-row">
        <button type="button" class="run-test" disabled=${disabled} onClick=${() => onRunTest(t.name)}>Run this test</button>
        <span class="run-test-note">${r.others.length > 0
          ? `Runs the whole test, ${r.others.length + 1} intents, and skips the other tests.`
          : "Runs this test alone and skips the other tests."}</span>
      </div>`}
      ${r.others.length > 0 && html`<div><p class="also">The same test also covers</p><ul class="claims">
        ${r.others.map((o) => html`<li><${Mark} v=${o.state} small /><span><b class="pair">${o.from} → ${o.to}</b> ${STATE_WORD[o.state] || o.state}</span></li>`)}
      </ul></div>`}
      ${t.comment && html`<p class="note"><b>The author's note</b> ${t.comment}</p>`}
      ${r.detail && html`<details class="tech"><summary>Technical detail</summary><pre>${r.detail}</pre></details>`}
    </div>
  </details>`;
}

function Section({ v, title, sub, count, children }) {
  return html`<section class=${"A-sec A-sec-" + v}>
    <h2><span class="A-h">${title}</span><span class="A-n">${count}</span><span class="A-sub">${sub}</span></h2>
    ${children}
  </section>`;
}

// Legend says what the three verdicts mean, and the words the terminal
// uses for them. Each grey tag explains its own meaning on hover or focus.
function Legend() {
  return html`<dl class="legend">
    <div><dt><${Stamp} v="held" /></dt><dd>Real traffic did what the intent says. A block also needs proof the target was up. <${Cli} w="PASS" /></dd></div>
    <div><dt><${Stamp} v="failed" /></dt><dd>Real traffic did the opposite. <${Cli} w="FAIL" /></dd></div>
    <div><dt><${Stamp} v="untested" /></dt><dd>Never counts as held: the lab couldn't set it up or prove it (<${Cli} w="UNKNOWN" />), the lab can't do it or a name in it isn't clear (<${Cli} w="REFUSED" />), or a filter left it out (<${Cli} w="skipped" />).</dd></div>
  </dl>`;
}

// RunBar starts and stops runs on the lab up holds (decision 0038). One
// button is Run the tests, then Stop, so focus stays put across the
// change.
function RunBar({ job, canRun, busy, offline, profiles, chosen, onProfile, onRun, onStop, actionError }) {
  const st = job ? job.status : "idle";
  const running = st === "running";
  const stopping = st === "stopping";
  const label = running ? "Stop" : stopping ? "Stopping…" : "Run the tests";
  const runnable = profiles.some((p) => p.runnable);
  const disable = offline || (!running && !stopping && (!canRun || busy || !runnable));
  const phase = runPhase(job);
  const live = runAnnounce(job);
  return html`<div class="A-run" data-run-status=${st}>
    <div class="A-run-ctl">
      ${canRun && html`<button type="button"
        class=${"run-btn" + (running || stopping ? " run-stop" : "")}
        disabled=${disable}
        aria-disabled=${stopping ? "true" : null}
        onClick=${running ? onStop : stopping ? null : onRun}>${label}</button>`}
      ${canRun && profiles.length > 1 && html`<label class="run-prof">
        <span class="run-prof-l">Profile</span>
        <select class="run-profile" value=${chosen} disabled=${busy || offline}
          onChange=${(e) => onProfile(e.target.value)}>
          ${profiles.map((p) => html`<option key=${p.name} value=${p.name} disabled=${!p.runnable}>
            ${p.runnable ? p.name : `${p.name}: needs the ${p.engine} engine`}
          </option>`)}
        </select>
      </label>`}
      <span class="run-now">${phase}</span>
      <span class="sr-only" role="status">${live}</span>
    </div>
    ${job && job.status === "stopped" && html`<p class="run-stopped" role="status">Stopped. A stopped run proves nothing, so its results were dropped.</p>`}
    ${job && job.status === "failed" && html`<p class="run-failed" role="alert">${job.error}</p>`}
    ${actionError && html`<p class="run-act-err" role="alert">${actionError}</p>`}
  </div>`;
}

// RuleList says each grant and ACL in plain words, with its author's
// comment and the entries the map can't draw. Picking a rule lights its
// lines and filters the piles.
function RuleList({ rules, sel, onPick }) {
  return html`<ul class="A-rules">${rules.map((r) => {
    const on = !!(sel && sel.rule === r.id);
    return html`<li key=${r.id} class=${on ? "on" : ""}>
      <button type="button" class="rule-btn" data-rule=${r.id} aria-pressed=${on}
        onClick=${() => onPick(on ? null : { rule: r.id, label: ruleRef(r) })}>
        <code class="nm">${r.id}</code>
        ${r.comment && html`<q class="rule-c">${r.comment}</q>`}
        <span class="rule-s">${ruleSays(r)}</span>
      </button>
      ${ruleNotes(r).length > 0 && html`<ul class="rule-missing">
        ${ruleNotes(r).map(([label, m]) => html`<li key=${m}><b>${label}</b> ${m}</li>`)}
      </ul>`}
    </li>`;
  })}</ul>`;
}

function App() {
  const [view, setView] = useState(null);
  const [run, setRun] = useState(null);
  const [job, setJob] = useState(null);
  const [sel, setSel] = useState(null);
  const [cell, setCell] = useState(null);
  const [hot, setHot] = useState(null);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [profile, setProfile] = useState("");
  const bar = useRef(null);
  useEffect(() => {
    let abort = null;
    const connect = async () => {
      if (abort) abort.abort();
      const mine = new AbortController();
      abort = mine;
      setError("");
      try {
        const s = await session();
        await stream(s, (event, data) => {
          if (event === "view") setView(data);
          if (event === "results") setRun(data);
          if (event === "run") setJob((prev) => mergeJob(prev, data));
        }, mine.signal);
      } catch (e) {
        if (!mine.signal.aborted) setError(e.message);
      }
    };
    // A fresh link pasted into this tab changes only the fragment, which
    // doesn't reload the page.
    const onHash = () => { if (location.hash.length > 1) connect(); };
    addEventListener("hashchange", onHash);
    connect();
    return () => { removeEventListener("hashchange", onHash); if (abort) abort.abort(); };
  }, []);
  // Picking on the map brings what's picked into view.
  useEffect(() => {
    if (sel && bar.current) bar.current.scrollIntoView({ block: "nearest" });
  }, [sel]);
  const all = useMemo(() => (view ? buildRows(view, run) : []), [view, run]);
  const lans = !!view && (view.machines || []).length > 0;
  const policy = useMemo(() => (view ? policyOnly(view, all) : []), [view, all]);
  const undrawn = useMemo(() => (view ? undrawnRules(view).filter((r) => matchesRule(sel, r)) : []), [view, sel]);
  const pickedRules = useMemo(() => (view && sel && sel.from && sel.to && !sel.rule && !sel.deny
    ? rulesFor(view, sel.from, sel.to) : []), [view, sel]);
  const c = useMemo(() => countRows(all), [all]);
  const list = useMemo(() => all.filter((r) => matches(sel, r)), [all, sel]);
  const bare = useMemo(() => policy.filter((x) => matchesPolicy(sel, x)), [policy, sel]);
  const gs = useMemo(() => buildGroups(list), [list]);
  const of = (v) => list.filter((r) => r.verdict === v);
  const canRun = !!(view && view.canRun);
  const status = job ? job.status : "idle";
  const busy = status === "running" || status === "stopping";
  const offline = !!error;
  const profiles = (view && view.profiles) || [];
  const runnable = profiles.filter((p) => p.runnable);
  const chosen = pickProfile(profiles, profile);
  const noRunnable = runnable.length === 0;
  const locked = busy || offline || !canRun || noRunnable;
  const older = !!(run && job && ["running", "stopping", "failed", "stopped"].includes(job.status));

  // Runs start only from a click handler, never on load, reconnect or an
  // event; after is the last run ID this page has seen.
  const startRun = async (test) => {
    if (busy || !canRun || offline || noRunnable) return;
    setActionError("");
    const body = { after: job ? job.id : 0 };
    if (test) {
      body.test = test;
      if (chosen) body.profile = chosen;
    } else if (profiles.length > 1 && chosen) {
      body.profile = chosen;
    }
    try {
      const s = await session();
      const res = await fetch("/api/run", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Tailsuite-Session": s },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (res.status === 202 || res.status === 409) {
        if (data && data.status) setJob((prev) => mergeJob(prev, data));
        if (res.status === 409) {
          setActionError(data.status === "running" ? "A run is already on; showing it." : "This page was out of date; showing the current run.");
        }
        return;
      }
      if (res.status === 401) { store(""); throw new Error(data.error || "The session has ended."); }
      throw new Error(data.error || `The run couldn't be started (${res.status}).`);
    } catch (e) {
      setActionError(e.message);
    }
  };

  const stopRun = async () => {
    if (!job || job.status !== "running" || !canRun || offline) return;
    setActionError("");
    try {
      const s = await session();
      const res = await fetch("/api/run", {
        method: "DELETE",
        headers: { "Content-Type": "application/json", "X-Tailsuite-Session": s },
        body: JSON.stringify({ id: job.id }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.status === 202 || res.status === 409) {
        if (data && data.status) setJob((prev) => mergeJob(prev, data));
        if (res.status === 409) setActionError("That run already ended.");
        return;
      }
      if (res.status === 401) { store(""); throw new Error(data.error || "The session has ended."); }
      throw new Error(data.error || `The run couldn't be stopped (${res.status}).`);
    } catch (e) {
      setActionError(e.message);
    }
  };

  const state = error ? "Disconnected" : !view ? "Connecting…" : run
    ? html`<b>results</b> from the last run · ${run.version}, profile <b>${run.profile}</b>${run.strict ? ", strict" : ""}`
    : html`<b>lab up</b>, no run yet`;
  const failed = of("failed"), untested = of("untested"), held = of("held");
  const open = run && run.headline; // a run saved by an older version has none
  const onRunTest = (name) => startRun(name);
  return html`<div class="ui A A-side">
    <header class="bar"><span class="brand">tailsuite</span>
      <span class="state">${view && html`${view.project} · `}${state}</span></header>
    ${error && html`<p class="notice" role="alert">${error}</p>`}
    ${view && view.problems && view.problems.length > 0 && html`<section class="notice problems" role="alert">
      <b>The suite couldn't be planned.</b><ul>${view.problems.map((p) => html`<li>${p}</li>`)}</ul></section>`}
    ${view && html`
      <div class="A-top">
        ${open && open.leads && html`<${OpenPaths} h=${open} />`}
        <${Headline} c=${c} canRun=${canRun} />
        ${!c.waiting && c.total > 0 && html`<${Tally} c=${c} tests=${c.tests} lans=${lans} internet=${!!view && !!view.internet} />`}
        ${open && !open.leads && html`<${OpenPaths} h=${open} />`}
        ${(canRun || (job && job.status !== "idle")) && html`<${RunBar}
          job=${job} canRun=${canRun} busy=${busy} offline=${offline}
          profiles=${profiles} chosen=${chosen} onProfile=${setProfile}
          onRun=${() => startRun("")} onStop=${stopRun} actionError=${actionError} />`}
        ${older && html`<p class="A-older">From the run before this one</p>`}
        ${!older && run && run.strict && run.exit === 2 && html`<p class="notice A-strict" role="status">Unproven results fail this profile.</p>`}
        ${!older && run && run.warnings && run.warnings.length > 0 && html`<section class="notice A-warnings">
          <b>Warnings from this run</b><ul>${run.warnings.map((w, i) => html`<li key=${i}>${w}</li>`)}</ul></section>`}
      </div>
      <div class="A-cols">
        <aside class="A-rail">
          <section class="side A-map">
            <h4>The lab</h4><span class="A-hint">Pick a line${lans && view.internet ? ", a device, a machine or the internet" : lans ? ", a device or a machine" : view && view.internet ? ", a device or the internet" : " or a device"} to see its intents.</span>
            <${LabMap} view=${view} rows=${all} policy=${policy} sel=${sel} hot=${hot} onPick=${setSel} />
          </section>
          <section class="side A-wide"><h4>Reading this page</h4><${Legend} /></section>
        </aside>
        <main>
          ${sel && html`<p class="A-pick" role="status" ref=${bar}>
            <span>Showing ${n(list.length + bare.length, "intent", "intents")}: <b>${picked(sel, list)}</b>.
              ${pickedRules.length > 0 && html`<span class="A-pick-rules">Rules: ${pickedRules.map((r) => ruleRef(r)).join(", ")}</span>`}</span>
            <button type="button" onClick=${() => setSel(null)}>Show all ${all.length}</button></p>`}
          ${failed.length > 0 && html`<${Section} v="failed" title="Failed" count=${failed.length} sub="The traffic did the opposite of what these say.">
            ${failed.map((r) => html`<${Row} key=${r.id} r=${r} onHot=${setHot} canRun=${canRun} disabled=${locked} onRunTest=${onRunTest} />`)}
          <//>`}
          <${Matrix} view=${view} run=${run} all=${all} older=${older} offline=${offline} cell=${cell} onPick=${setCell} />
          ${untested.length > 0 && html`<${Section} v="untested"
            title=${c.waiting ? "Waiting for a run" : "Couldn't be tested here"} count=${untested.length}
            sub=${c.waiting ? "Listed from your tests and the policy's own." : "Neither held nor failed. Each group says what stopped it and what would prove it."}>
            ${gs.map((g) => html`<div class="A-group" key=${g.key}>
              <div class="A-why"><h3>${g.why.title}<span>${n(g.rows.length, "intent", "intents")}</span></h3>
                <${Why} w=${g.why} title=${false} /></div>
              ${g.rows.map((r) => html`<${Row} key=${r.id} r=${r} onHot=${setHot} canRun=${canRun} disabled=${locked} onRunTest=${onRunTest} />`)}
            </div>`)}
          <//>`}
          ${held.length > 0 && html`<${Section} v="held" title="Held" count=${held.length} sub="Proven with real traffic.">
            ${held.map((r) => html`<${Row} key=${r.id} r=${r} onHot=${setHot} canRun=${canRun} disabled=${locked} onRunTest=${onRunTest} />`)}
          <//>`}
          ${run && run.baseline && (run.baseline.checks || []).length > 0 && html`<${Baseline} b=${run.baseline} />`}
          ${(view.rules || []).length > 0 && html`<section class="A-sec A-sec-rules">
            <h2><span class="A-h">The policy's rules</span><span class="A-n">${view.rules.length}</span>
              <span class="A-sub">Each grant and ACL the policy writes, in plain words. No traffic has proven them yet.</span></h2>
            <${RuleList} rules=${view.rules} sel=${sel} onPick=${setSel} />
          </section>`}
          ${bare.length + undrawn.length > 0 && html`<section class="A-sec A-sec-notest">
            <h2><span class="A-h">In the policy, with no test</span><span class="A-n">${bare.length + undrawn.length}</span>
              <span class="A-sub">Rules say these connect, or are ones the map can't draw in full. No test has asked.</span></h2>
            <ul class="A-bare">${bare.map((x) => html`<li key=${x.id}>
              <${Mark} v="notest" small />
              <span><code class="nm">${x.from}</code> ${x.does} <code class="nm">${x.to}</code>${x.on}
                ${x.rules.length > 0 && html`<span class="src"> · ${x.rules.map((r) => ruleRef(r)).join(", ")}</span>`}
              </span></li>`)}</ul>
            ${undrawn.length > 0 && html`<ul class="A-bare A-undrawn">${undrawn.map((r) => html`<li key=${"undrawn:" + r.id}>
              <${Mark} v="notest" small />
              <span><code class="nm">${r.id}</code> ${ruleSays(r)}
                ${ruleNotes(r).map(([label, m]) => html`<span class="rule-missing-i"><b>${label}</b> ${m}</span>`)}
              </span></li>`)}</ul>`}
          </section>`}
          ${sel && list.length === 0 && bare.length === 0 && undrawn.length === 0 && html`<p class="A-none">No test or rule names this.</p>`}
          <section class="side A-legend A-narrow"><h4>Reading this page</h4><${Legend} /></section>
        </main>
      </div>`}
  </div>`;
}

const root = document.getElementById("app");
root.textContent = "";
render(html`<${App} />`, root);
