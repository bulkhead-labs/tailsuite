// The reachability matrix on the page (#142, decision 0054). One row per
// device and one column per declared port, drawn from the run's matrix.
// `state` is the only verdict: only the exact words "open" and "closed"
// may show as open or closed, and everything else is "not tested" (0001).
// The page never works a verdict out from the outcome, the control, the
// rules or the tests.
import { h } from "./vendor/preact.mjs";
import { useEffect, useRef } from "./vendor/hooks.mjs";
import htm from "./vendor/htm.mjs";
import { rulesFor, mayAllow, whyFor, refusalOf, ownWord } from "./model.mjs";
import { up, ruleSays, protocols, refusedCause, isLogin, isSSH } from "./words.mjs";

const html = htm.bind(h);

const WORD = { open: "open", closed: "closed", untested: "not tested" };

// stateOf is the only place a cell's state becomes a verdict. Anything
// but the two exact strings is "untested".
function stateOf(cell) {
  if (!cell) return "untested";
  if (cell.state === "open") return "open";
  if (cell.state === "closed") return "closed";
  return "untested";
}

const protoOf = (c) => String(c.protocol || "tcp").toLowerCase();

export function cellKey(from, to, port, protocol) {
  return `${from}>${to}:${port}/${protocol}`;
}

function colKey(c) {
  return `${c.to}:${c.port}/${protoOf(c)}`;
}

// columnName is the terminal's name for a column: server:80, or
// dns:53/udp for UDP.
function columnName(c) {
  const p = protoOf(c);
  return `${c.to}:${c.port}${p === "tcp" ? "" : "/" + p}`;
}

// matrixOf reads the section from the run. Devices and ports come from
// the cells; view.devices only orders the rows, so a project edited since
// the run can't add or hide a path. Kinds: none (no run yet, or a first
// run that is still on or failed before results), norecord (the run has
// no matrix key), skipped (the run left the matrix out), empty (no cells
// and not skipped), table. older is a run that another one followed, which
// the page then calls "that run".
export function matrixOf(view, run, older) {
  const out = { kind: "none", text: "", cols: [], rows: [] };
  // With a LAN or an exit node, there are paths that aren't here (#173).
  const beyond = !!view && ((view.machines || []).length > 0 || !!view.internet);
  const every = beyond ? "every path between devices" : "every path";
  if (!run) {
    out.text = `Not checked yet. A run of all the tests checks ${every} at the end.`;
    return out;
  }
  const m = run.matrix;
  if (!m) {
    out.kind = "norecord";
    out.text = `${older ? "That" : "This"} run didn't record which paths are open.`;
    return out;
  }
  if (m.skipped) {
    out.kind = "skipped";
    const flag = m.skippedBy && m.skippedBy.flag;
    const next = flag === "test"
      ? `Run the tests to check ${every}.`
      : "Run without that filter, or under another profile.";
    out.text = `Not checked in ${older ? "that" : "this"} run (${m.skipped}). A run of chosen tests leaves this out. ${next}`;
    return out;
  }
  const cells = Array.isArray(m.cells) ? m.cells : [];
  if (cells.length === 0) {
    out.kind = "empty";
    out.text = beyond
      ? "No path between devices to check: that takes two devices, and one with a listen: entry or ssh: true in lab.yaml."
      : "No path to check: that takes two devices, and a listen: entry or ssh: true in lab.yaml.";
    return out;
  }

  const byKey = new Map();
  const nameSet = new Set();
  const colsByKey = new Map();
  for (const c of cells) {
    if (!c || c.from === undefined || c.to === undefined) continue;
    const from = String(c.from), to = String(c.to);
    const port = Number(c.port);
    const protocol = protoOf(c);
    const norm = { ...c, from, to, port, protocol };
    const k = cellKey(from, to, port, protocol);
    if (!byKey.has(k)) byKey.set(k, norm);
    nameSet.add(from);
    nameSet.add(to);
    const ck = colKey(norm);
    if (!colsByKey.has(ck)) colsByKey.set(ck, { key: ck, to, port, protocol, label: columnName(norm) });
  }

  // Order devices as the view has them, and any device only in the run
  // after those, alphabetically.
  const names = [];
  for (const d of (view && view.devices) || []) {
    const n = d && d.name;
    if (n && nameSet.has(n) && !names.includes(n)) names.push(n);
  }
  for (const n of [...nameSet].sort((a, b) => a.localeCompare(b))) {
    if (!names.includes(n)) names.push(n);
  }

  // Columns by destination, then port, then protocol.
  const cols = [...colsByKey.values()].sort((a, b) =>
    a.to.localeCompare(b.to) || a.port - b.port || a.protocol.localeCompare(b.protocol));

  const rows = names.map((name) => ({
    name,
    cells: cols.map((col) => {
      const key = cellKey(name, col.to, col.port, col.protocol);
      if (name === col.to) {
        return { self: true, key, state: "self", col, cell: null };
      }
      const c = byKey.get(key);
      if (!c) {
        return {
          self: false, missing: true, key, state: "untested", col,
          cell: { from: name, to: col.to, port: col.port, protocol: col.protocol, state: "", missing: true },
        };
      }
      return { self: false, missing: false, key, state: stateOf(c), col, cell: c };
    }),
  }));

  out.kind = "table";
  out.cols = cols;
  out.rows = rows;
  return out;
}

// cellRow builds the model row a not-tested cell's cause is read from,
// then calls whyFor. A cell that isn't in the run, or one REFUSED with no
// refusals, has no cause code of its own and falls back to the reason.
function causeOfCell(cell, view) {
  const from = cell.from, to = cell.to;
  const port = Number(cell.port);
  const protocol = protoOf(cell);
  let causeCode = cell.cause || "";
  if (cell.missing) causeCode = "";
  if (refusedCause(causeCode) && !(cell.refusals && cell.refusals.length)) causeCode = "";
  const detail = cell.reason || (cell.missing ? "The run has no result for this path." : "The run doesn't say why.");
  const row = {
    cell: true,
    from, to, port, detail,
    test: { port, protocols: [protocol] },
    causeCode,
    ...refusalOf(cell, view),
  };
  if (["engine", "unclear-name", "tofu", "moved", "unproved", "out-of-time"].includes(causeCode)) {
    row.half = null;
    row.pair = { halves: [] };
  } else {
    // The words read row.half.protocol with no check, so it is always there.
    const half = {
      protocol,
      probe: cell.probe,
      cause: cell.cause,
      issue: cell.issue,
      reason: cell.reason,
      outcome: cell.outcome,
      control: cell.control,
    };
    row.half = half;
    row.pair = { halves: [half] };
  }
  return whyFor(row);
}

// cellSays returns what the panel shows for one cell: the traffic, why
// it wasn't tested, the rules, any unproven test's note, and the raw
// technical detail. older is matrixOf's.
export function cellSays(view, cell, rows, older) {
  const from = cell.from, to = cell.to;
  const port = Number(cell.port);
  const protocol = protoOf(cell);
  const state = stateOf(cell);
  const word = WORD[state];
  let traffic = "";
  let why = null;
  let rules = null;
  let otherRules = null;
  let refusedTest = "";

  const asked = { port, protocols: [protocol] };
  const covering = rulesFor(view, from, to, asked);
  const may = covering.length ? [] : mayAllow(view, from, to, asked);
  // "No rule" is said only when no rule might: one with a condition, or
  // that tailsuite can't read, is listed as just that.
  const none = (label) => (may.length
    ? { label: "tailsuite can't say whether these allow it:", rules: may }
    : { label, rules: [] });
  if (state === "open") {
    // An SSH server gives no name: its address says whose it is.
    traffic = `${from} reached ${to} on ${up(protocol)} ${port}${String(cell.probe) === "http" ? ", over HTTP" : ""}. ${isSSH(cell)
      ? "Its Tailscale SSH server answered. Who may log in is for a test to say."
      : `${to} answered by its own name.`}`;
    rules = covering.length
      ? { label: "Rules that allow it:", rules: covering }
      : none("No rule on the page explains it.");
    const test = (rows || []).find((r) => {
      if (!r || r.from !== from || r.to !== to || Number(r.port) !== port || !refusedCause(r.causeCode) || isLogin(r.test || {})) return false;
      return (Array.isArray(r.protocols) && r.protocols.length ? r.protocols : protocols(r.test || {})).includes(protocol);
    });
    if (test) {
      refusedTest = "A test of this path isn't proven: "
        + (test.causeCode === "engine" ? "a test needs an exact copy of the policy" : "tailsuite can't tell who a name it depends on means")
        + ", and an open path needs only the traffic that got through.";
    }
  } else if (state === "closed") {
    const ctl = cell.control && cell.control.alive ? cell.control : null;
    // The filter was read for this protocol alone: the port can be open over
    // the other.
    let s = `${from} couldn't reach ${to} on ${up(protocol)} ${port}. ${to}'s filter lets nothing from ${from} in on ${up(protocol)} ${port}`;
    if (ctl && ctl.sshServer) {
      s += `. ${ownWord(to)}`;
    } else if (ctl && ctl.from === to) {
      s += `, and ${to} was up: it answered itself. That shows the service was running, not that any device can reach it.`;
    } else if (ctl) {
      s += `, and ${to} was up: it answered ${ctl.from} in ${older ? "that" : "this"} run.`;
    } else {
      s += ".";
    }
    traffic = s;
    if (covering.length) {
      rules = { label: "These look as if they allow it, but the lab proved the path closed:", rules: covering };
    } else {
      rules = none("No rule on the page allows it.");
      // Each rule's own words give its ports and protocols.
      const other = rulesFor(view, from, to).filter((r) => !may.some((m) => m.id === r.id));
      if (other.length) otherRules = { label: `Other rules for ${from} and ${to}:`, rules: other };
    }
  } else {
    why = causeOfCell(cell, view);
    if (covering.length) {
      rules = { label: "On paper these allow it. No traffic has shown it:", rules: covering };
    }
  }

  const tech = {
    state: cell.state === undefined || cell.state === null ? "" : cell.state,
    reason: cell.reason || (cell.missing ? "The run has no result for this path." : ""),
  };
  if (cell.outcome !== undefined) tech.outcome = cell.outcome;
  if (cell.control !== undefined) tech.control = cell.control;

  return {
    key: cellKey(from, to, port, protocol),
    from, to, port, protocol,
    state, word, traffic, why, rules, otherRules, refusedTest, tech,
  };
}

function MxMark({ state }) {
  if (state === "untested") {
    return html`<span class="mark mark-untested mark-s" aria-hidden="true">?</span>`;
  }
  if (state === "open") {
    return html`<span class="mx-mark mx-mark-open" aria-hidden="true">
      <svg viewBox="0 0 20 20"><path d="M4 10h10M10 5l5 5-5 5" fill="none" stroke-width="2.5" stroke-linecap="square" stroke-linejoin="miter" /></svg>
    </span>`;
  }
  return html`<span class="mx-mark mx-mark-closed" aria-hidden="true">
    <svg viewBox="0 0 20 20"><path d="M5 10h10" fill="none" stroke-width="3" stroke-linecap="square" /></svg>
  </span>`;
}

function RuleItems({ list }) {
  return html`<ul class="mx-rules">${list.rules.map((r) => html`<li key=${r.id}>
    <code class="nm">${r.id}</code>
    ${r.comment && html`<q class="rule-c">${r.comment}</q>`}
    <span class="rule-s">${ruleSays(r)}</span>
  </li>`)}</ul>`;
}

function PanelBody({ says }) {
  if (!says) return null;
  return html`<div class="mx-panel-in">
    <h3 class="mx-panel-h">${says.from} to ${says.to} on ${up(says.protocol)} ${says.port}: ${says.word}</h3>
    ${says.state === "untested"
      ? html`<div class="why">
          <p>The lab can't say whether this path is open or closed.</p>
          ${says.why && html`<b class="why-t">${says.why.title}</b>
          <p>${says.why.text}</p>
          ${says.why.prove && html`<p class="fix"><b>To prove it</b> ${says.why.prove}</p>`}`}
        </div>`
      : html`<p class="mx-traffic">${says.traffic}</p>`}
    ${says.rules && html`<div class="mx-rules-b">
      <p class="mx-rules-label">${says.rules.label}</p>
      ${says.rules.rules.length > 0 && html`<${RuleItems} list=${says.rules} />`}
    </div>`}
    ${says.otherRules && html`<div class="mx-rules-b">
      <p class="mx-rules-label">${says.otherRules.label}</p>
      <${RuleItems} list=${says.otherRules} />
    </div>`}
    ${says.refusedTest && html`<p class="mx-refused-test">${says.refusedTest}</p>`}
    <details class="tech mx-tech"><summary>Technical detail</summary><pre>${JSON.stringify(says.tech, null, 2)}</pre></details>
  </div>`;
}

// Matrix is the "What can reach what" section. It keeps no state of its
// own for the picked cell: the page does, so the pick survives new
// results by its key, and the panel closes when the key is gone.
export function Matrix({ view, run, all, older, offline, cell, onPick }) {
  const m = matrixOf(view, run, older);
  const panel = useRef(null);
  const picked = m.kind === "table" && cell && m.rows.some((r) =>
    r.cells.some((c) => !c.self && c.key === cell)) ? cell : null;
  useEffect(() => {
    if (cell && !picked) onPick(null);
  }, [cell, picked]);
  useEffect(() => {
    if (picked && panel.current) panel.current.scrollIntoView({ block: "nearest" });
  }, [picked]);

  let says = null;
  if (picked) {
    for (const r of m.rows) {
      const c = r.cells.find((x) => !x.self && x.key === picked);
      if (c) {
        says = cellSays(view, { ...c.cell, from: r.name, to: c.col.to, port: c.col.port, protocol: c.col.protocol }, all, older);
        break;
      }
    }
  }

  const labels = html`${older && html`<p class="mx-note">From the run before this one</p>`}
    ${offline && html`<p class="mx-note">The page is disconnected, so this may be out of date</p>`}`;

  return html`<section class="A-sec mx-sec" data-matrix=${m.kind}>
    <h2><span class="A-h">What can reach what</span></h2>
    ${labels}
    ${m.kind !== "table"
      ? html`<p class="mx-text">${m.text}</p>`
      : html`<div class="mx-scroll">
          <table class="mx-table">
            <caption class="mx-cap">Each row is the device sending traffic; each column is a port lab.yaml declares.</caption>
            <thead>
              <tr>
                <th scope="col" class="mx-dev mx-corner">Device</th>
                ${m.cols.map((col) => html`<th key=${col.key} scope="col" class="mx-col" data-col=${col.key}>
                  <span class="mx-colname">${col.to}:<wbr />${col.port}${col.protocol === "tcp" ? "" : "/" + col.protocol}</span>
                </th>`)}
              </tr>
            </thead>
            <tbody>
              ${m.rows.map((row) => html`<tr key=${row.name}>
                <th scope="row" class="mx-dev">${row.name}</th>
                ${row.cells.map((c) => c.self
                  ? html`<td key=${c.col.key} class="mx-td mx-self" data-cell=${c.key} data-state="self">
                      <span class="mx-self-m" role="img" aria-label="same device">–</span>
                    </td>`
                  : html`<td key=${c.col.key} class="mx-td">
                      <button type="button"
                        class=${"mx-cell mx-cell-" + c.state}
                        data-cell=${c.key}
                        data-state=${c.state}
                        aria-pressed=${picked === c.key ? "true" : "false"}
                        aria-label=${`${row.name} to ${c.col.to} on ${up(c.col.protocol)} ${c.col.port}: ${WORD[c.state]}`}
                        onClick=${() => onPick(picked === c.key ? null : c.key)}>
                        <${MxMark} state=${c.state} />
                        <span class="mx-word">${WORD[c.state]}</span>
                      </button>
                    </td>`)}
              </tr>`)}
            </tbody>
          </table>
        </div>
        <p class="mx-key">Open: traffic got through. Closed: blocked, and the lab proved it was the policy. Not tested: the lab couldn't prove either. Only ports lab.yaml declares are here.</p>
        <div class="mx-panel" aria-live="polite" ref=${panel}><${PanelBody} says=${says} /></div>`}
  </section>`;
}
