// The tailsuite lab UI (decisions 0017, 0031, 0035, 0036). Verdict first:
// what failed, what couldn't be tested here and why, what held, and what
// the policy allows with no test. The map is on the side, and a row and a
// line on the map are the same intent. It keeps the one-time link trade,
// the session secret and the Server-Sent Events stream.
import { h, render } from "./vendor/preact.mjs";
import { useEffect, useMemo, useRef, useState } from "./vendor/hooks.mjs";
import htm from "./vendor/htm.mjs";
import { portLabel, ruleRef, ruleSays, MEANING } from "./words.mjs";
import { rows as buildRows, groups as buildGroups, counts as countRows, policyOnly, undrawnRules, rulesFor, STATE_WORD } from "./model.mjs";
import { LabMap, matches, matchesPolicy, matchesRule, picked } from "./map.mjs";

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
  return html`<span class="say"><code class="nm">${r.from}</code> should ${r.deny ? html`<b class="not">not</b> ` : ""}connect to <code class="nm">${r.to}</code> on ${r.on}</span>`;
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

function Headline({ c }) {
  if (c.total === 0) {
    return html`<div class="A-head"><h1>No intents yet.</h1><p>Add tests to <code>tests/</code> or to the policy's own <code>tests</code>.</p></div>`;
  }
  if (c.waiting) {
    return html`<div class="A-head"><h1>Nothing has run yet.</h1>
      <p>${n(c.total, "intent is", "intents are")} waiting. Run <code>tailsuite test</code> in this folder.</p></div>`;
  }
  const rest = [
    c.held && `${c.held} held`,
    c.untested && `${c.untested} couldn't be tested here${c.failed ? "" : ", so " + (c.untested === 1 ? "it isn't" : "they aren't") + " proven"}`,
  ].filter(Boolean).join(". ");
  const top = c.failed
    ? html`<h1 class="is-failed">${n(c.failed, "intent", "intents")} failed.</h1>`
    : c.untested
      ? html`<h1>Nothing failed.</h1>`
      : html`<h1 class="is-held">All ${c.total} intents held.</h1>`;
  return html`<div class="A-head">${top}${rest && html`<p>${rest}.</p>`}</div>`;
}

function Tally({ c, tests }) {
  const seg = (v, k, label) => k > 0 && html`<span class=${"seg seg-" + v} style=${{ flexGrow: k }}>
    <span class="seg-bar"></span><span class="seg-n">${k}</span> <span class="seg-l">${label}</span></span>`;
  return html`<div>
    <div class="A-tally" role="img" aria-label=${`${c.failed} failed, ${c.untested} not tested, ${c.held} held`}>
      ${seg("failed", c.failed, "failed")}${seg("untested", c.untested, "not tested")}${seg("held", c.held, "held")}
    </div>
    <p class="A-unit">${n(c.total, "intent", "intents")} from ${n(tests, "test", "tests")}. An intent is one device reaching one other on one port, so a test that covers two devices is two.</p>
  </div>`;
}

// Row is one intent: its sentence, the verdict and what the traffic did,
// then the test it came from in its author's words.
function Row({ r, lead, onHot }) {
  const t = r.test;
  const more = r.others.length > 0 || t.comment || r.detail;
  const hot = r.loose ? null : { from: r.from, to: r.to, deny: r.deny };
  const enter = () => onHot(hot);
  const leave = () => onHot(null);
  const head = html`<${Mark} v=${r.state} />
    <span class="row-b">
      <span class="row-say"><${Say} r=${r} /></span>
      <span class="row-v"><b class=${"vs vs-" + r.verdict}>${r.verdictSays}</b> ${lead !== false && r.says}</span>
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
    <div><dt><${Stamp} v="untested" /></dt><dd>Never counts as held: the lab couldn't set it up or prove it (<${Cli} w="UNKNOWN" />), the engine can't do it (<${Cli} w="REFUSED" />), or a filter left it out (<${Cli} w="skipped" />).</dd></div>
  </dl>`;
}

// RuleList says each accept rule in plain words, with its author's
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
      ${(r.missing || []).length > 0 && html`<ul class="rule-missing">
        ${r.missing.map((m) => html`<li key=${m}><b>Not in this lab:</b> ${m}</li>`)}
      </ul>`}
    </li>`;
  })}</ul>`;
}

function App() {
  const [view, setView] = useState(null);
  const [run, setRun] = useState(null);
  const [sel, setSel] = useState(null);
  const [hot, setHot] = useState(null);
  const [error, setError] = useState("");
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
  const policy = useMemo(() => (view ? policyOnly(view, all) : []), [view, all]);
  const undrawn = useMemo(() => (view ? undrawnRules(view).filter((r) => matchesRule(sel, r)) : []), [view, sel]);
  const pickedRules = useMemo(() => (view && sel && sel.from && sel.to && !sel.rule && !sel.deny
    ? rulesFor(view, sel.from, sel.to) : []), [view, sel]);
  const c = useMemo(() => countRows(all), [all]);
  const list = useMemo(() => all.filter((r) => matches(sel, r)), [all, sel]);
  const bare = useMemo(() => policy.filter((x) => matchesPolicy(sel, x)), [policy, sel]);
  const gs = useMemo(() => buildGroups(list), [list]);
  const of = (v) => list.filter((r) => r.verdict === v);
  const state = error ? "Disconnected" : !view ? "Connecting…" : run
    ? html`<b>results</b> from the last <code>tailsuite test</code> · ${run.version}, profile <b>${run.profile}</b>${run.strict ? ", strict" : ""}`
    : html`<b>lab up</b>, no run yet`;
  const failed = of("failed"), untested = of("untested"), held = of("held");
  return html`<div class="ui A A-side">
    <header class="bar"><span class="brand">tailsuite</span>
      <span class="state">${view && html`${view.project} · `}${state}</span></header>
    ${error && html`<p class="notice" role="alert">${error}</p>`}
    ${view && view.problems && view.problems.length > 0 && html`<section class="notice problems" role="alert">
      <b>The suite couldn't be planned.</b><ul>${view.problems.map((p) => html`<li>${p}</li>`)}</ul></section>`}
    ${view && html`
      <div class="A-top"><${Headline} c=${c} />${!c.waiting && c.total > 0 && html`<${Tally} c=${c} tests=${c.tests} />`}</div>
      <div class="A-cols">
        <aside class="A-rail">
          <section class="side A-map">
            <h4>The lab</h4><span class="A-hint">Pick a line or a device to see its intents.</span>
            <${LabMap} view=${view} rows=${all} policy=${policy} sel=${sel} hot=${hot} onPick=${setSel} />
          </section>
          <section class="side A-wide"><h4>Reading this page</h4><${Legend} /></section>
        </aside>
        <main>
          ${sel && html`<p class="A-pick" role="status" ref=${bar}>
            <span>Showing ${n(list.length + bare.length, "intent", "intents")}: <b>${picked(sel)}</b>.
              ${pickedRules.length > 0 && html`<span class="A-pick-rules">Rules: ${pickedRules.map((r) => ruleRef(r)).join(", ")}</span>`}</span>
            <button type="button" onClick=${() => setSel(null)}>Show all ${all.length}</button></p>`}
          ${failed.length > 0 && html`<${Section} v="failed" title="Failed" count=${failed.length} sub="The traffic did the opposite of what these say.">
            ${failed.map((r) => html`<${Row} key=${r.id} r=${r} onHot=${setHot} />`)}
          <//>`}
          ${untested.length > 0 && html`<${Section} v="untested"
            title=${c.waiting ? "Waiting for a run" : "Couldn't be tested here"} count=${untested.length}
            sub=${c.waiting ? "Listed from your tests and the policy's own." : "Neither held nor failed. Each group says what stopped it and what would prove it."}>
            ${gs.map((g) => html`<div class="A-group" key=${g.key}>
              <div class="A-why"><h3>${g.why.title}<span>${n(g.rows.length, "intent", "intents")}</span></h3>
                <${Why} w=${g.why} title=${false} /></div>
              ${g.rows.map((r) => html`<${Row} key=${r.id} r=${r} lead=${false} onHot=${setHot} />`)}
            </div>`)}
          <//>`}
          ${held.length > 0 && html`<${Section} v="held" title="Held" count=${held.length} sub="Proven with real traffic.">
            ${held.map((r) => html`<${Row} key=${r.id} r=${r} onHot=${setHot} />`)}
          <//>`}
          ${(view.rules || []).length > 0 && html`<section class="A-sec A-sec-rules">
            <h2><span class="A-h">The policy's rules</span><span class="A-n">${view.rules.length}</span>
              <span class="A-sub">Each accept rule the policy writes, in plain words. No traffic has proven them yet.</span></h2>
            <${RuleList} rules=${view.rules} sel=${sel} onPick=${setSel} />
          </section>`}
          ${bare.length + undrawn.length > 0 && html`<section class="A-sec A-sec-notest">
            <h2><span class="A-h">In the policy, with no test</span><span class="A-n">${bare.length + undrawn.length}</span>
              <span class="A-sub">Rules say these connect, or name something the map can't draw. No test has asked.</span></h2>
            <ul class="A-bare">${bare.map((x) => html`<li key=${x.id}>
              <${Mark} v="notest" small />
              <span><code class="nm">${x.from}</code> can connect to <code class="nm">${x.to}</code> on ${portLabel(x.port)}
                ${x.rules.length > 0 && html`<span class="src"> · ${x.rules.map((r) => ruleRef(r)).join(", ")}</span>`}
              </span></li>`)}</ul>
            ${undrawn.length > 0 && html`<ul class="A-bare A-undrawn">${undrawn.map((r) => html`<li key=${"undrawn:" + r.id}>
              <${Mark} v="notest" small />
              <span><code class="nm">${r.id}</code> ${ruleSays(r)}
                ${(r.missing || []).map((m) => html`<span class="rule-missing-i"><b>Not in this lab:</b> ${m}</span>`)}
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
