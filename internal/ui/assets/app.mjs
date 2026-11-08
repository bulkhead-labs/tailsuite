// The tailsuite lab UI (decision 0017). It trades the link's one-time
// secret for a session, streams the map and the results, and draws them.
import { h, render } from "./vendor/preact.mjs";
import { useEffect, useMemo, useRef, useState } from "./vendor/hooks.mjs";
import htm from "./vendor/htm.mjs";
import cytoscape from "./vendor/cytoscape.mjs";
import { MEANING, lines, provesLine, provesPair, provesRule, ruleSays, whyNot } from "./explain.mjs";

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

// onLine says whether a line is part of the selection: the selected
// path, a line the selected test probed, or one the selected rule draws.
function onLine(sel, l) {
  if (!sel) return false;
  if (sel.test) return l.tests.some(({ t }) => t.name === sel.test);
  if (sel.rule) return l.rules.includes(sel.rule);
  return l.from === sel.from && l.to === sel.to;
}

// picked says whether a test is part of the selection: the test itself,
// or one that probed a selected line.
function picked(sel, t, ls) {
  if (!sel) return false;
  if (sel.test) return sel.test === t.name;
  return !t.skipped && ls.some((l) => onLine(sel, l) && l.tests.some((x) => x.t === t));
}

function token(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

// cyStyle draws a line by what's on it: an arrow if the policy or a test
// expects anything on it allowed, a bar if every test expects a block; solid once proven, dashed from
// the policy alone, dotted when a test couldn't prove it, red on a FAIL.
function cyStyle() {
  const text = token("--bh-text"), muted = token("--bh-muted"), surface = token("--bh-surface"), mono = token("--bh-font-mono");
  const pass = token("--ui-pass"), fail = token("--ui-fail"), unproven = token("--ui-unproven");
  return [
    { selector: "node", style: {
      "background-color": surface, "border-width": 2, "border-color": text, shape: "round-rectangle",
      width: 120, height: 44, label: "data(label)", color: text, "text-valign": "center",
      "font-family": mono, "font-size": 13 } },
    { selector: "edge", style: {
      "curve-style": "bezier", "control-point-step-size": 70, "target-arrow-shape": "triangle", "arrow-scale": 1.3,
      width: 3, "line-color": muted, "target-arrow-color": muted, label: "data(label)", "text-events": "yes",
      "font-family": mono, "font-size": 11, color: text, "text-wrap": "wrap",
      "text-background-color": surface, "text-background-opacity": 1, "text-background-padding": 3 } },
    { selector: "edge.blocks", style: { "target-arrow-shape": "tee" } },
    { selector: "edge.proven.allows", style: { "line-color": pass, "target-arrow-color": pass } },
    { selector: "edge.proven.blocks", style: { "line-color": text, "target-arrow-color": text } },
    { selector: "edge.unverified", style: { "line-style": "dashed", width: 2 } },
    { selector: "edge.unproven", style: { "line-style": "dotted", "line-color": unproven, "target-arrow-color": unproven } },
    { selector: "edge.fail", style: { "line-color": fail, "target-arrow-color": fail, width: 4 } },
    { selector: "edge.dim", style: { opacity: 0.25 } },
    { selector: "edge.sel", style: { width: 5, "overlay-color": token("--bh-accent"), "overlay-opacity": 0.18, "overlay-padding": 6, "z-index": 10 } },
  ];
}

const LOCKED = html`<svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>`;
const UNLOCKED = html`<svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 7.6-1.8"/></svg>`;

// LabMap draws the devices and lines. Locked, as it starts, it stays
// centered and still, so scrolling the page never zooms it; unlocked, it
// zooms, pans, and devices can be dragged. Locking again centers it.
function LabMap({ devices, ls, sel, onSelect }) {
  const box = useRef(null), cy = useRef(null), pick = useRef(onSelect), held = useRef(true), laid = useRef("");
  const [locked, setLocked] = useState(true);
  pick.current = onSelect;
  useEffect(() => {
    const c = cytoscape({ container: box.current, style: cyStyle(), userZoomingEnabled: false, userPanningEnabled: false,
      autoungrabify: true, boxSelectionEnabled: false, autounselectify: true });
    cy.current = c;
    // A tap on a line, or its label, selects it; a tap on the background clears it.
    c.on("tap", "edge", (e) => pick.current({ from: e.target.data("from"), to: e.target.data("to"), via: "map" }));
    c.on("tap", (e) => { if (e.target === c) pick.current(null); });
    const mq = matchMedia("(prefers-color-scheme: dark)");
    const restyle = () => cy.current && cy.current.style(cyStyle());
    mq.addEventListener("change", restyle);
    // Center again when the panel changes size, as on rotating a phone.
    const ro = new ResizeObserver(() => { c.resize(); if (held.current) c.fit(undefined, 30); });
    ro.observe(box.current);
    return () => { ro.disconnect(); mq.removeEventListener("change", restyle); c.destroy(); };
  }, []);
  useEffect(() => {
    // Devices are laid out again only when they change, so a new run
    // never moves them.
    const c = cy.current, key = devices.map((d) => d.name).join("\n");
    c.edges().remove();
    const fresh = key !== laid.current;
    if (fresh) {
      c.nodes().remove();
      c.add(devices.map((d) => ({ data: { id: "n:" + d.name, label: d.name } })));
      laid.current = key;
    }
    const names = new Set(devices.map((d) => d.name));
    c.add(ls.filter((l) => names.has(l.from) && names.has(l.to)).map((l) => ({
      data: { id: "l:" + l.from + ">" + l.to, source: "n:" + l.from, target: "n:" + l.to, from: l.from, to: l.to, label: l.label },
      classes: l.state + " " + (l.allows ? "allows" : "blocks"),
    })));
    if (fresh) c.layout({ name: c.nodes().length > 8 ? "cose" : "circle", padding: 40, animate: false }).run();
    if (fresh || held.current) c.fit(undefined, 30);
  }, [devices, ls]);
  useEffect(() => {
    const c = cy.current;
    held.current = locked;
    c.userZoomingEnabled(!locked);
    c.userPanningEnabled(!locked);
    c.autoungrabify(locked);
    if (locked) c.fit(undefined, 30);
  }, [locked]);
  useEffect(() => {
    const c = cy.current;
    c.edges().removeClass("sel dim");
    if (!sel) return;
    const on = c.edges().filter((e) => onLine(sel, ls.find((l) => l.from === e.data("from") && l.to === e.data("to"))));
    on.addClass("sel");
    c.edges().difference(on).addClass("dim");
  }, [sel, ls]);
  return html`<div class="mapbox">
    <div class="map" ref=${box} role="img" aria-label="Map of the lab's devices and lines. The same lines are listed under it."></div>
    <button type="button" class="lock" aria-pressed=${locked ? "true" : "false"} aria-label="Lock the map in place"
      title=${locked ? "Locked: the map stays centered. Unlock it to zoom, pan and move devices." : "Unlocked: scroll to zoom, drag to pan or move devices. Lock it to center it again."}
      onClick=${() => setLocked(!locked)}>${locked ? LOCKED : UNLOCKED}<span>${locked ? "Locked" : "Unlocked"}</span></button>
  </div>`;
}

// Outcome is a result's badge, which says what it means on hover or
// focus (and to a screen reader, always).
function Outcome({ kind }) {
  return html`<span class="outcome" tabindex="0"><span class=${"result " + kind}>${kind}</span><span class="tip" role="tooltip">${MEANING[kind]}</span></span>`;
}

// Proves is what the selection means, in plain English.
function Proves({ view, run, ls, sel, onSelect }) {
  let title, items;
  const t = sel && sel.test && ((run && run.tests) || []).find((x) => x.name === sel.test);
  if (!sel) {
    title = "What a line means";
    items = [{ text: "Select a line on the map, a rule or a path below, or a test, to see what it means." }];
  } else if (sel.test && !t) {
    // A new run can drop the selected test.
    title = sel.test;
    items = [{ text: "This test isn't in the latest run." }];
  } else if (t) {
    title = t.name;
    const kind = t.skipped ? "skipped" : t.result;
    items = t.skipped || !(t.pairs || []).length
      ? [{ result: kind, text: (t.skipped || t.reason || MEANING[kind]) }]
      : t.pairs.map((p) => ({ result: p.result, text: provesPair(t, p, view), detail: p.result === "REFUSED" && p.refusals ? p.reason : "" }));
  } else if (sel.rule) {
    const r = (view.rules || []).find((x) => x.id === sel.rule);
    title = sel.rule;
    items = r ? provesRule(r, ls) : [{ text: "This rule isn't in the policy any more." }];
  } else {
    const l = ls.find((x) => x.from === sel.from && x.to === sel.to);
    title = sel.from + " → " + sel.to;
    items = l ? provesLine(l, view, ls) : [{ text: `Nothing on the map goes from ${sel.from} to ${sel.to}.` }];
  }
  const ruleOn = (r) => sel && (sel.rule === r.id || (!sel.rule && ls.some((l) => onLine(sel, l) && l.rules.includes(r.id))));
  return html`<div class="proves">
    <h3>${title}</h3>
    <ul aria-live="polite">${items.map((l) => html`<li>
      ${l.result ? html`<${Outcome} kind=${l.result} />` : l.rule
        ? html`<button type="button" class="pick rule-id" onClick=${() => onSelect({ rule: l.rule.id, via: "list" })}>${l.rule.id}</button>`
        : html`<span></span>`}
      <span>${l.text}${l.test && html` <span class="why">(${l.test})</span>`}${l.detail && html`<details class="detail"><summary>Technical detail</summary><code>${l.detail}</code></details>`}</span></li>`)}</ul>
    ${(view.rules || []).length > 0 && html`<div class="rules"><h4>The policy's rules</h4>
      <ul>${view.rules.map((r) => {
        const on = sel && sel.rule === r.id;
        return html`<li class=${ruleOn(r) ? "sel" : ""}><button type="button" class="pick" aria-pressed=${on ? "true" : "false"}
          onClick=${() => onSelect(on ? null : { rule: r.id, via: "list" })}><b>${r.id}</b> ${r.comment || ruleSays(r)}</button>
          ${r.comment && html`<span class="why">${ruleSays(r)}</span>`}
          ${(r.missing || []).length > 0 && html`<span class="why">Not all on the map: ${r.missing.join("; ")}.</span>`}</li>`;
      })}</ul></div>`}
    ${ls.length > 0 && html`<details class="paths"><summary>Lines as a list (${ls.length})</summary>
      <ul>${ls.map((p) => {
        const on = sel && !sel.test && !sel.rule && sel.from === p.from && sel.to === p.to;
        return html`<li><button type="button" class="pick" aria-pressed=${on ? "true" : "false"}
          onClick=${() => onSelect(on ? null : { from: p.from, to: p.to, via: "list" })}>${p.from} → ${p.to}</button></li>`;
      })}</ul></details>`}
  </div>`;
}

function Tests({ view, run, ls, sel, onSelect }) {
  const list = useRef(null);
  useEffect(() => {
    // A line picked on the map brings its tests into view.
    if (!sel || sel.via !== "map" || !list.current) return;
    const first = list.current.querySelector("li.sel");
    if (first) first.scrollIntoView({ block: "nearest" });
  }, [sel]);
  if (!run) {
    return html`<p class="summary">Waiting for results. Run <code>tailsuite test</code>; they appear here as each run finishes.</p>`;
  }
  const s = run.summary || { pass: 0, fail: 0, unknown: 0, refused: 0, skipped: 0 };
  const tests = run.tests || [];
  return html`
    <p class="summary"><b>${run.version}</b>, profile ${run.profile}${run.strict ? ", strict" : ""}<br/>
      ${s.pass} passed, ${s.fail} failed, ${s.unknown} unknown, ${s.refused} refused, ${s.skipped} skipped</p>
    <ul class="tests" ref=${list}>
      ${tests.map((t) => {
        const on = picked(sel, t, ls);
        return html`<li class=${on ? "sel" : ""}>
          <${Outcome} kind=${t.skipped ? "skipped" : t.result} />
          <button type="button" class="pick" aria-pressed=${sel && sel.test === t.name ? "true" : "false"}
            onClick=${() => onSelect(sel && sel.test === t.name ? null : { test: t.name, via: "list" })}>${t.name}</button>
          ${(t.reason || t.skipped) && html`<span class="why">${whyNot(t, view)}</span>`}
        </li>`;
      })}
    </ul>`;
}

function Legend() {
  return html`<div class="legend">
    <span class="key marks" tabindex="0">✓ allowed · ✕ blocked · ? not proven · ! failed<span class="tip" role="tooltip">Each port on a line has a mark: ✓ the policy or the test says it's allowed, ✕ a test says it must be blocked. A ? means nothing has proven it yet; a ! means the test failed.</span></span>
    <span class="key oneway" tabindex="0">→ one way<span class="tip" role="tooltip">Lines are one way: the arrow points from the device that opens the connection. Replies come back on it; the other direction is its own line. A bar instead of an arrow means every test on the line expects a block; red shows where the traffic disagreed.</span></span>
    <span class="key pass" tabindex="0"><i></i>allowed, proven<span class="tip" role="tooltip">Every test on the line passed, and something on it is allowed: traffic got through as expected.</span></span>
    <span class="key blocked" tabindex="0"><i></i>blocked, proven<span class="tip" role="tooltip">Every test on the line passed, and all of them expect a block: traffic was stopped, and the target was shown to be up.</span></span>
    <span class="key unverified" tabindex="0"><i></i>unverified, policy only<span class="tip" role="tooltip">${MEANING.unverified}</span></span>
    <span class="key unproven" tabindex="0"><i></i>not proven<span class="tip" role="tooltip">A test on the line came back unknown or wasn't run, so the line isn't proven either way.</span></span>
    <span class="key fail" tabindex="0"><i></i>failed<span class="tip" role="tooltip">A test on the line failed. ${MEANING.FAIL}</span></span>
  </div>`;
}

function App() {
  const [view, setView] = useState(null);
  const [run, setRun] = useState(null);
  const [sel, setSel] = useState(null);
  const [error, setError] = useState("");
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
  const ls = useMemo(() => (view ? lines(view, run) : []), [view, run]);
  const state = error ? "Disconnected" : !view ? "Connecting…" : run
    ? html`<b>results</b> from the last <code>tailsuite test</code>` : html`<b>unverified</b>: drawn from the policy, before any traffic`;
  return html`
    <header class="bar"><span class="brand">tailsuite</span><span class="state">${state}</span></header>
    ${error && html`<p class="notice" role="alert">${error}</p>`}
    ${view && html`<main>
      <section class="panel" aria-labelledby="map-h"><h2 id="map-h">The lab</h2>
        <${LabMap} devices=${view.devices || []} ls=${ls} sel=${sel} onSelect=${setSel} />
        <${Legend} />
        <${Proves} view=${view} run=${run} ls=${ls} sel=${sel} onSelect=${setSel} />
      </section>
      <section class="panel" aria-labelledby="tests-h"><h2 id="tests-h">Tests</h2><${Tests} view=${view} run=${run} ls=${ls} sel=${sel} onSelect=${setSel} /></section>
    </main>`}`;
}

render(html`<${App} />`, document.getElementById("app"));
