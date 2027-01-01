// The lab's map (#93): one line per direction and intent. Shape is the
// intent: an arrow where one device should reach the other, a wall where it
// should not. Color and stroke are the verdict: solid green held, solid
// red failed, dashed amber not tested, dotted grey where only the policy
// draws it or before a run. It lays itself out, with no drag and no zoom.
import { h } from "./vendor/preact.mjs";
import { useEffect, useRef, useState } from "./vendor/hooks.mjs";
import htm from "./vendor/htm.mjs";
import { andList, chipPort, shortPort, sideSelector, verbs } from "./words.mjs";

const html = htm.bind(h);

const W = 104, H = 44, CHIP_H = 20;
const chipW = (c) => 30 + String(c.port).length * 7.3 + (c.count > 1 ? 18 : 0);

const GLYPH = { untested: "?", skipped: "–", waiting: "·", notest: "·" };
const TONE = { held: "held", failed: "failed", untested: "untested", skipped: "untested", waiting: "idle", notest: "idle" };
const TONE_SAYS = { held: "held", failed: "failed", untested: "not tested", idle: "no result yet" };

// lines turns the page's rows and policy-only ports into map lines. Lines
// are keyed by (from, to, shape): allow, deny or policy. Policy-only ports
// ride as grey chips on the pair's allow arrow when one is present.
export function lines(view, rows, policy) {
  const by = new Map();
  for (const r of rows || []) {
    if (r.loose) continue;
    const k = `${r.from}>${r.to}>${r.deny ? "not" : "may"}`;
    if (!by.has(k)) by.set(k, { key: k, from: r.from, to: r.to, deny: r.deny, policy: false, claims: [], policies: [] });
    by.get(k).claims.push(r);
  }
  for (const p of policy || []) {
    let l = by.get(`${p.from}>${p.to}>may`) || by.get(`${p.from}>${p.to}>policy`);
    if (!l) {
      const k = `${p.from}>${p.to}>policy`;
      l = { key: k, from: p.from, to: p.to, deny: false, policy: true, claims: [], policies: [] };
      by.set(k, l);
    }
    l.policies.push(p);
  }
  const out = [...by.values()].map((l) => {
    const chips = new Map();
    for (const r of l.claims) {
      const port = chipPort(r.test), k = `${port}:${r.state}`;
      if (!chips.has(k)) chips.set(k, { port, v: r.state, count: 0, policy: false });
      chips.get(k).count++;
    }
    for (const p of l.policies) {
      chips.set(`p:${p.id}`, { port: shortPort(p.port), v: "notest", count: 0, policy: true });
    }
    const tone = l.policy || l.claims.length === 0 || l.claims.every((r) => r.state === "waiting")
      ? "idle"
      : l.claims.some((r) => r.state === "failed")
        ? "failed"
        : l.claims.some((r) => r.state !== "held") || l.policies.length > 0 ? "untested" : "held";
    const ruleSet = new Set();
    if (!l.deny) {
      for (const r of l.claims) for (const id of r.rules || []) ruleSet.add(id);
      for (const p of l.policies) for (const r of p.rules || []) if (r && r.id) ruleSet.add(r.id);
    }
    return {
      ...l,
      chips: [...chips.values()],
      tone,
      rules: [...ruleSet],
      ids: l.claims.map((r) => r.testId),
      says: `${l.from} should ${l.deny ? "not " : ""}${verbs(l.claims.length ? l.claims : l.policies, l.deny)} ${l.to}`,
    };
  });
  out.sort((a, b) =>
    a.from.localeCompare(b.from) || a.to.localeCompare(b.to) ||
    Number(a.deny) - Number(b.deny) || Number(a.policy) - Number(b.policy));
  return out;
}

// layout places devices in ranks. Cycles are broken deterministically for
// ranking only: a DFS back-edge is reversed for ranking, never for
// drawing. Ranks are longest paths in topological order; ordering sweeps
// minimize neighbors' mean positions, with names as tiebreak; isolated
// devices go last. It returns finite positions for every device.
export function layout(devices, lines, down) {
  const names = devices.map((d) => d.name).filter(Boolean);
  const nameSet = new Set(names);
  const edges = new Map();
  for (const l of lines || []) {
    if (!nameSet.has(l.from) || !nameSet.has(l.to) || l.from === l.to) continue;
    const k = l.from + ">" + l.to;
    if (!edges.has(k)) edges.set(k, [l.from, l.to]);
  }
  const edgeList = [...edges.values()].sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]));
  const adj = new Map(names.map((n) => [n, []]));
  for (const [u, v] of edgeList) adj.get(u).push(v);
  for (const n of names) adj.get(n).sort((a, b) => a.localeCompare(b));
  const sortedNames = [...names].sort((a, b) => a.localeCompare(b));
  const state = new Map(), back = new Set();
  const visit = (u) => {
    state.set(u, 1);
    for (const v of adj.get(u)) {
      const s = state.get(v) || 0;
      if (s === 1) back.add(u + ">" + v);
      else if (s === 0) visit(v);
    }
    state.set(u, 2);
  };
  for (const n of sortedNames) if (!state.get(n)) visit(n);

  const rankEdges = new Map();
  for (const [u, v] of edgeList) {
    const [a, b] = back.has(u + ">" + v) ? [v, u] : [u, v];
    rankEdges.set(a + ">" + b, [a, b]);
  }
  const connected = new Set();
  for (const [u, v] of edgeList) { connected.add(u); connected.add(v); }
  const connectedNames = sortedNames.filter((n) => connected.has(n));
  const indeg = new Map(connectedNames.map((n) => [n, 0]));
  const out = new Map(connectedNames.map((n) => [n, []]));
  for (const [a, b] of rankEdges.values()) {
    if (!connected.has(a) || !connected.has(b)) continue;
    out.get(a).push(b);
    indeg.set(b, indeg.get(b) + 1);
  }
  for (const n of connectedNames) out.get(n).sort((a, b) => a.localeCompare(b));
  const queue = connectedNames.filter((n) => indeg.get(n) === 0).sort((a, b) => a.localeCompare(b));
  const rank = new Map(names.map((n) => [n, 0]));
  const topo = [];
  while (queue.length) {
    const u = queue.shift();
    topo.push(u);
    for (const v of out.get(u)) {
      rank.set(v, Math.max(rank.get(v), rank.get(u) + 1));
      indeg.set(v, indeg.get(v) - 1);
      if (indeg.get(v) === 0) { queue.push(v); queue.sort((a, b) => a.localeCompare(b)); }
    }
  }
  for (const n of connectedNames) if (!topo.includes(n)) rank.set(n, 0);
  const maxConnected = connectedNames.length ? Math.max(...connectedNames.map((n) => rank.get(n))) : -1;
  for (const n of names) if (!connected.has(n)) rank.set(n, maxConnected + 1);

  const cols = new Map();
  for (const n of names) {
    const r = rank.get(n);
    if (!cols.has(r)) cols.set(r, []);
    cols.get(r).push(n);
  }
  for (const arr of cols.values()) arr.sort((a, b) => a.localeCompare(b));
  const maxR = Math.max(0, ...[...cols.keys()]);
  const neigh = new Map(names.map((n) => [n, new Set()]));
  for (const [a, b] of rankEdges.values()) {
    if (!neigh.has(a) || !neigh.has(b)) continue;
    neigh.get(a).add(b);
    neigh.get(b).add(a);
  }
  const posMap = () => {
    const m = new Map();
    for (const arr of cols.values()) arr.forEach((n, i) => m.set(n, i));
    return m;
  };
  for (let iter = 0; iter < 3; iter++) {
    let pos = posMap();
    for (let r = 1; r <= maxR; r++) {
      const arr = cols.get(r);
      if (!arr) continue;
      const score = new Map();
      arr.forEach((n, i) => {
        const ns = [...neigh.get(n)].filter((x) => rank.get(x) === r - 1);
        score.set(n, ns.length ? ns.reduce((s, x) => s + (pos.get(x) || 0), 0) / ns.length : i);
      });
      arr.sort((a, b) => (score.get(a) - score.get(b)) || a.localeCompare(b));
      pos = posMap();
    }
    for (let r = maxR - 1; r >= 0; r--) {
      const arr = cols.get(r);
      if (!arr) continue;
      const score = new Map();
      arr.forEach((n, i) => {
        const ns = [...neigh.get(n)].filter((x) => rank.get(x) === r + 1);
        score.set(n, ns.length ? ns.reduce((s, x) => s + (pos.get(x) || 0), 0) / ns.length : i);
      });
      arr.sort((a, b) => (score.get(a) - score.get(b)) || a.localeCompare(b));
      pos = posMap();
    }
  }
  const stepR = (down ? H : W) + (down ? 108 : 190);
  const stepS = (down ? W : H) + (down ? 40 : 64);
  const at = {};
  const ranks = [...cols.keys()].sort((a, b) => a - b);
  for (const r of ranks) {
    const arr = cols.get(r);
    arr.forEach((n, s) => {
      const main = r * stepR;
      const cross = (s - (arr.length - 1) / 2) * stepS;
      at[n] = down ? [cross, main] : [main, cross];
    });
  }
  const order = {};
  for (const r of ranks) order[r] = cols.get(r);
  return { at, rank: Object.fromEntries(rank), order, ranks, back: [...back], down: !!down };
}

// edge is a box's edge on the way from p (inside it, about c) towards q.
function edge(c, p, q) {
  const dx = q[0] - p[0], dy = q[1] - p[1];
  if (!dx && !dy) return [p[0], p[1]];
  const tx = dx ? ((dx > 0 ? W / 2 : -W / 2) - (p[0] - c[0])) / dx : Infinity;
  const ty = dy ? ((dy > 0 ? H / 2 : -H / 2) - (p[1] - c[1])) / dy : Infinity;
  const t = Math.max(0, Math.min(tx, ty));
  return [p[0] + dx * t, p[1] + dy * t];
}

// route draws one line: its curve, where it ends and at what angle, and
// where its chips sit. Lines between the same two devices run side by
// side; a line that skips a rank bends around it.
export function route(l, all, at, rank, down) {
  const a = at[l.from], b = at[l.to];
  if (!a || !b) return { d: "", end: [0, 0], deg: 0, chips: [] };
  const lo = l.from < l.to ? a : b, hi = l.from < l.to ? b : a;
  const len = Math.hypot(hi[0] - lo[0], hi[1] - lo[1]) || 1;
  const n = [-(hi[1] - lo[1]) / len, (hi[0] - lo[0]) / len];
  const sibs = all.filter((x) => (x.from === l.from && x.to === l.to) || (x.from === l.to && x.to === l.from));
  const wide = Math.max(...(l.chips.length ? l.chips.map(chipW) : [44]), 44);
  const across = (wide * Math.abs(n[0]) + CHIP_H * Math.abs(n[1])) / 2 + 10;
  const off = (sibs.indexOf(l) - (sibs.length - 1) / 2) * across;
  const x = down ? 0 : 1;
  const lean = Math.sign(a[x] - b[x]) * (down ? 26 : 11);
  const p0 = [a[0] + n[0] * off, a[1] + n[1] * off];
  const p2 = [b[0] + n[0] * off * 0.5, b[1] + n[1] * off * 0.5];
  p2[x] += lean;
  const c = [(p0[0] + p2[0]) / 2, (p0[1] + p2[1]) / 2];
  if (Math.abs(rank[l.to] - rank[l.from]) > 1) {
    const side = (a[x] + b[x]) / 2 <= 0 ? -1 : 1;
    c[x] += side * (down ? 116 : 70);
  }
  const s = edge(a, p0, c), e = edge(b, p2, c);
  const dl = Math.hypot(e[0] - c[0], e[1] - c[1]) || 1;
  const u = [(e[0] - c[0]) / dl, (e[1] - c[1]) / dl];
  const gap = l.deny ? 9 : 2;
  const end = [e[0] - u[0] * gap, e[1] - u[1] * gap];
  const stopAt = l.deny ? end : [end[0] - u[0] * 8, end[1] - u[1] * 8];
  const at2 = (t) => [
    (1 - t) * (1 - t) * s[0] + 2 * (1 - t) * t * c[0] + t * t * end[0],
    (1 - t) * (1 - t) * s[1] + 2 * (1 - t) * t * c[1] + t * t * end[1],
  ];
  const k = l.chips.length;
  const inner = (a[x] - b[x]) * n[x] * off < 0 || (a[x] === b[x] && off < 0);
  const mid = sibs.length < 2 ? 0.5 : inner ? 0.34 : 0.66;
  const span = k > 1 ? Math.min(0.2, 0.5 - Math.abs(mid - 0.5)) : 0;
  return {
    d: `M${s[0]},${s[1]} Q${c[0]},${c[1]} ${stopAt[0]},${stopAt[1]}`,
    end,
    deg: Math.atan2(u[1], u[0]) * 180 / Math.PI,
    chips: l.chips.map((chip, j) => ({
      ...chip,
      w: chipW(chip),
      at: at2(k === 1 ? mid : mid - span + 2 * span * j / (k - 1)),
    })),
  };
}

function Chip({ c }) {
  const tone = TONE[c.v] || "idle";
  const x = c.at[0] - c.w / 2, y = c.at[1] - CHIP_H / 2;
  const mx = x + c.w - 17, my = y + 3;
  return html`<g class=${"chip tone-" + tone} data-chip-count=${c.policy ? 0 : c.count} data-policy=${c.policy ? "true" : "false"} data-port=${c.port} data-v=${c.v}>
    <rect class="chip-box" x=${x} y=${y} width=${c.w} height=${CHIP_H} rx="3" />
    <text class="chip-port" x=${x + 6} y=${y + 14}>${c.port}</text>
    ${c.count > 1 && html`<text class="chip-count" x=${mx - 4} y=${y + 14} text-anchor="end">×${c.count}</text>`}
    ${c.v === "held" || c.v === "failed"
      ? html`<rect class="chip-fill" x=${mx} y=${my} width="14" height="14" rx="2" />
        <path class="chip-tick" transform=${`translate(${mx + 2},${my + 2}) scale(0.5)`} d=${c.v === "held" ? "M4 10.5l4 4 8-9" : "M5 5l10 10M15 5L5 15"} />`
      : html`<rect class="chip-hollow" x=${mx} y=${my} width="14" height="14" rx="2" />
        <text class="chip-glyph" x=${mx + 7} y=${my + 11} text-anchor="middle">${GLYPH[c.v] || "·"}</text>`}
  </g>`;
}

// picked says what's picked, for the line above the list. rows are the ones
// it matches: a picked line is worded from them, as its label is.
export function picked(sel, rows) {
  if (!sel) return "";
  if (sel.device) return `everything from or to ${sel.device}`;
  if (sel.intent) return `${sel.who}, which has no device in this lab`;
  if (sel.rule) return sel.label || `the lines drawn by ${sel.rule}`;
  if (sel.policy) return `${sel.from} → ${sel.to}, which a rule ${sel.maybe ? "may allow" : "allows"} and no test covers`;
  return `${sel.from} should ${sel.deny ? "not " : ""}${verbs(rows, sel.deny)} ${sel.to}`;
}

// matches says whether a row is part of what's picked.
export function matches(sel, r) {
  if (!sel) return true;
  if (sel.intent) return !!r.loose && r.testId === sel.intent;
  if (sel.rule) return !r.loose && !r.deny && (r.rules || []).includes(sel.rule);
  if (r.loose) return false;
  if (sel.device) return r.from === sel.device || r.to === sel.device;
  return !sel.policy && r.deny === sel.deny && r.from === sel.from && r.to === sel.to;
}

// matchesPolicy is the same for a policy-only port no test covers.
export function matchesPolicy(sel, x) {
  if (!sel) return true;
  if (!x || sel.intent) return false;
  if (sel.rule) return (x.rules || []).some((r) => r.id === sel.rule);
  if (sel.device) return x.from === sel.device || x.to === sel.device;
  return !sel.deny && x.from === sel.from && x.to === sel.to;
}

// matchesRule is the same for a rule the map can't draw: picking that
// rule, or a device its entries name, keeps it; a line or test doesn't.
export function matchesRule(sel, r) {
  if (!sel) return true;
  if (!r || sel.intent) return false;
  if (sel.rule) return r.id === sel.rule;
  if (sel.device) return (r.src || []).includes(sel.device) || (r.dst || []).includes(sel.device);
  return false;
}

// LabMap draws the lab. sel is what's picked (a line, a device or a test
// with no pair); hot is the row under the pointer in the list.
export function LabMap({ view, rows, policy, sel, hot, onPick }) {
  const box = useRef(null), [down, setDown] = useState(true);
  useEffect(() => {
    const fit = () => { if (box.current) setDown(box.current.clientWidth < 560); };
    fit();
    const ro = new ResizeObserver(fit);
    ro.observe(box.current);
    return () => ro.disconnect();
  }, []);
  // A LAN's machine is a box like a device's, with its LAN's name on it.
  // So is the internet, with its exit node's.
  const internet = view && view.internet;
  const devices = [...((view && view.devices) || []), ...((view && view.machines) || []),
    ...(internet ? [{ name: "internet", router: internet.router, on: internet.on || [], internet: true }] : [])];
  // That's all it says: on some labs nothing stands in for the internet (0071).
  const isA = (d) => (d.internet ? `, behind the exit ${d.on.length > 1 ? `nodes ${andList(d.on)}` : `node ${d.router}`}` : d.lan ? `, on the LAN ${d.lan} behind ${d.router}` : "");
  const ls = lines(view, rows, policy);
  const { at, rank } = layout(devices, ls, down);
  const drawn = ls.map((l) => ({ l, r: route(l, ls, at, rank, down) }));
  const xs = [], ys = [];
  for (const n in at) { xs.push(at[n][0] - W / 2, at[n][0] + W / 2); ys.push(at[n][1] - H / 2, at[n][1] + H / 2); }
  for (const { r } of drawn) for (const c of r.chips) {
    xs.push(c.at[0] - c.w / 2, c.at[0] + c.w / 2);
    ys.push(c.at[1] - CHIP_H / 2, c.at[1] + CHIP_H / 2);
  }
  const x0 = xs.length ? Math.min(...xs) - 8 : 0, y0 = ys.length ? Math.min(...ys) - 8 : 0;
  const vw = xs.length ? Math.max(...xs) + 8 - x0 : 300, vh = ys.length ? Math.max(...ys) + 8 - y0 : 100;
  const on = (l) => {
    if (sel && sel.line) return sel.line === l.key;
    if (sel && sel.rule) return !l.deny && (l.rules || []).includes(sel.rule);
    if (sel && sel.device) return l.from === sel.device || l.to === sel.device;
    if (sel) return false;
    if (!hot) return null;
    if (hot.policy) return l.policy && l.from === hot.from && l.to === hot.to;
    return l.from === hot.from && l.to === hot.to && l.deny === hot.deny && l.claims.length > 0;
  };
  const lit = (name) => (sel && sel.device === name) || drawn.some(({ l }) => on(l) === true && (l.from === name || l.to === name));
  const any = !!(sel || hot);
  const key = (f) => (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); f(); } };
  const pickLine = (l) => onPick(sel && sel.line === l.key ? null : {
    line: l.key, from: l.from, to: l.to, deny: l.deny, policy: l.policy && l.claims.length === 0,
    maybe: l.policies.length > 0 && l.policies.every((p) => p.maybe),
  });
  const pickDevice = (n) => onPick(sel && sel.device === n ? null : { device: n });
  // These identities are something on the map, and still have no pair.
  const inLab = (r) => ["lan-source", "lan-conflict", "conflict"].includes(r.identity);
  const ghosts = [];
  for (const r of rows || []) {
    // A test can have no pair and still name what's in the lab, as one of a login
    // nobody can try does. Only an identity that names nothing there is a ghost.
    if (r.loose && (r.identity || !r.test.cause) && !inLab(r) && !ghosts.some((g) => g.testId === r.testId)) ghosts.push(r);
  }
  return html`<div class="labmap" ref=${box}>
    <svg viewBox=${`${x0} ${y0} ${vw} ${vh}`} style=${{ maxWidth: Math.round(vw * (down ? 1.3 : 1.45)) + "px" }}
      role="group" aria-label=${`The lab: its devices${devices.some((d) => d.lan) ? ", the machines behind them" : ""}, and a line for every pair a test or a rule names${internet ? ", to the internet too" : ""}`} onClick=${() => onPick(null)}>
      ${drawn.map(({ l, r }) => {
        const now = on(l);
        const cls = "line tone-" + l.tone + (now === true ? " on" : any && now !== true ? " dim" : "");
        return html`<g class=${cls} data-line=${l.key} data-from=${l.from} data-to=${l.to}
          data-deny=${l.deny ? "true" : "false"} data-policy=${l.policy ? "true" : "false"}
          tabindex="0" role="button" aria-pressed=${!!(sel && sel.line === l.key)}
          aria-label=${`${l.says}: ${TONE_SAYS[l.tone]}`}
          onClick=${(e) => { e.stopPropagation(); pickLine(l); }} onKeyDown=${key(() => pickLine(l))}>
          <path class="line-hit" d=${r.d} />
          <path class="line-way" d=${r.d} />
          <g transform=${`translate(${r.end[0]},${r.end[1]}) rotate(${r.deg})`}>${l.deny
            ? html`<path class="line-wall" d="M0,-7.5V7.5" />`
            : html`<path class="line-arrow" d="M0,0L-11,-5.5V5.5z" />`}</g>
          ${r.chips.map((c) => html`<${Chip} c=${c} />`)}
        </g>`;
      })}
      ${devices.map((d) => html`<g class=${"node" + (d.lan ? " node-lan" : d.internet ? " node-internet" : "") + (lit(d.name) ? " on" : any ? " dim" : "")}
        data-node=${d.name} transform=${`translate(${at[d.name][0] - W / 2},${at[d.name][1] - H / 2})`}
        tabindex="0" role="button" aria-pressed=${!!(sel && sel.device === d.name)}
        aria-label=${`${d.name}${isA(d)}: show its intents`}
        onClick=${(e) => { e.stopPropagation(); pickDevice(d.name); }} onKeyDown=${key(() => pickDevice(d.name))}>
        <rect class="node-box" width=${W} height=${H} rx="3" />
        <text class="node-n" x=${W / 2} y="19" text-anchor="middle">${d.name}</text>
        <text class="node-s" x=${W / 2} y="34" text-anchor="middle">${d.internet ? (d.on.length > 1 ? `${d.on.length} exit nodes` : "behind " + d.router) : d.lan ? "LAN " + d.lan : (d.tags || []).join(" ") || (d.user || "").split("@")[0]}</text>
      </g>`)}
    </svg>
    ${ghosts.length > 0 && html`<p class="ghosts">Not in this lab: ${ghosts.map((g) => {
      const active = !!(sel && sel.intent === g.testId);
      const who = sideSelector(g);
      return html`<button type="button" class=${"ghost ghost-" + g.state + (active ? " on" : any ? " dim" : "")}
        data-chip-count="1" data-policy="false" data-side=${g.side || "from"}
        aria-pressed=${active} onClick=${() => onPick(active ? null : { intent: g.testId, who })}>
        ${who}<span class="ghost-m">${g.state === "waiting" ? "·" : g.state === "skipped" ? "–" : "?"}</span></button>`;
    })}</p>`}
    <div class="mapkey">
      <span><svg viewBox="0 0 34 14" aria-hidden="true"><path class="key-way" d="M1,7H22" /><path class="key-arrow" d="M33,7L22,1.5V12.5z" /></svg>should reach</span>
      <span><svg viewBox="0 0 34 14" aria-hidden="true"><path class="key-way" d="M1,7H28" /><path class="key-wall" d="M29,0V14" /></svg>should not reach</span>
      <span><i class="key key-held"></i>held</span><span><i class="key key-failed"></i>failed</span>
      <span><i class="key key-untested"></i>not tested</span><span><i class="key key-idle"></i>no test yet</span>
    </div>
  </div>`;
}
