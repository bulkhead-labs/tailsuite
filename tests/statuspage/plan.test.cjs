"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..", "..");
const Plan = require(path.join(ROOT, "docs/assets/plan.js"));

function ms(overrides) {
  return Object.assign({ closed_issues: 0, open_issues: 1, state: "open" }, overrides);
}

test("plan.js exports the plan API for the browser and Node", () => {
  assert.equal(typeof Plan, "object");
  for (const name of [
    "readPlan", "isDone", "disagrees", "expectedCurrent", "currentProblem",
    "onlyInPlan", "milestoneId", "idNum", "readRecord", "decisionTable", "flag"
  ]) {
    assert.equal(typeof Plan[name], "function", name + " is a function");
  }
});

test("readPlan parses a wrapped current-milestone line", () => {
  const md = [
    "# Plan",
    "",
    "**Last checked against the repo: 2026-12-21.** Current milestone: **M1, in",
    "progress.**",
    "",
    "| | Milestone | Status | What ships |",
    "|---|---|---|---|",
    "| **M1** | [Walking skeleton](https://example.invalid/milestone/1) | In progress | ... |"
  ].join("\n");
  assert.deepEqual(Plan.readPlan(md), {
    loaded: true,
    current: "M1, in progress",
    currentId: "M1",
    checked: "2026-12-21",
    status: { M1: "In progress" }
  });
});

test("readPlan parses the real docs/plan.md plan without pinning a snapshot", () => {
  const md = fs.readFileSync(path.join(ROOT, "docs/plan.md"), "utf8");
  const plan = Plan.readPlan(md);
  assert.equal(plan.loaded, true);
  assert.match(plan.currentId, /^M\d+$/);
  assert.equal(plan.current.includes("\n"), false);
  assert.equal(plan.current.startsWith(plan.currentId), true);
  assert.ok(plan.status[plan.currentId], "the current milestone has a status");
  assert.match(plan.checked, /^\d{4}-\d{2}-\d{2}$/);
});

test("readPlan handles an empty plan", () => {
  assert.deepEqual(Plan.readPlan(""), {
    loaded: false,
    current: "",
    currentId: "",
    checked: "",
    status: {}
  });
});

test("readPlan handles a plan with missing lines", () => {
  assert.deepEqual(Plan.readPlan("# Plan\n\nNo status lines yet.\n"), {
    loaded: true,
    current: "",
    currentId: "",
    checked: "",
    status: {}
  });
});

test("readPlan ignores malformed status rows and keeps valid ones", () => {
  const md = [
    "Current milestone: **M2, not started.**",
    "Last checked against the repo: 2026-01-02",
    "",
    "| | Milestone | Status | What ships |",
    "|---|---|---|---|",
    "| M1 | Walking skeleton | In progress | not bold |",
    "| **M2** | [M2](https://example.invalid) | Not started | valid |",
    "| **M3** | missing status |",
    "| **MX** | wrong id | Done | ignored |",
    "| **M4** | only two |",
    "| **M5** | [M5](https://example.invalid) | Done | another valid |"
  ].join("\n");
  const plan = Plan.readPlan(md);
  assert.equal(plan.current, "M2, not started");
  assert.equal(plan.currentId, "M2");
  assert.deepEqual(plan.status, { M2: "Not started", M5: "Done" });
});

test("isDone accepts Done and statuses annotated after it", () => {
  assert.equal(Plan.isDone("Done"), true);
  assert.equal(Plan.isDone("Done (2026-12-21)"), true);
  assert.equal(Plan.isDone("DONE"), true);
  assert.equal(Plan.isDone("  done  "), true);
  // The existing /^done\b/ rule treats the hyphen as a boundary.
  assert.equal(Plan.isDone("Done-ish"), true);
});

test("isDone rejects statuses that aren't done", () => {
  for (const status of ["Not started", "In progress", "Not done", "", "   ", null, undefined]) {
    assert.equal(Plan.isDone(status), false, JSON.stringify(status));
  }
});

test("disagrees returns empty when the plan and GitHub agree", () => {
  assert.equal(Plan.disagrees("In progress", ms({ closed_issues: 2, open_issues: 3, state: "open" })), "");
  assert.equal(Plan.disagrees("Not started", ms({ closed_issues: 0, open_issues: 4, state: "open" })), "");
  assert.equal(Plan.disagrees("Done", ms({ closed_issues: 4, open_issues: 0, state: "closed" })), "");
  assert.equal(Plan.disagrees("Done (2026-12-21)", ms({ closed_issues: 4, open_issues: 0, state: "closed" })), "");
});

test("disagrees reports a milestone on GitHub only", () => {
  for (const status of [undefined, null, "", "   "]) {
    assert.equal(
      Plan.disagrees(status, ms({ closed_issues: 0, open_issues: 1, state: "open" })),
      "This milestone is on GitHub but not in the plan",
      JSON.stringify(status)
    );
  }
});

test("disagrees reports closed issues when the plan says not started", () => {
  for (const status of ["Not started", "not started", "NOT STARTED"]) {
    assert.equal(
      Plan.disagrees(status, ms({ closed_issues: 1, open_issues: 2, state: "open" })),
      "Issues are closed, but the plan says not started",
      status
    );
  }
});

test("disagrees reports open issues when the plan says done", () => {
  for (const status of ["Done", "DONE", "Done (2026-12-21)"]) {
    assert.equal(
      Plan.disagrees(status, ms({ closed_issues: 3, open_issues: 1, state: "open" })),
      "The plan says done, but issues are still open",
      status
    );
  }
});

test("disagrees reports a still-open GitHub milestone when the plan says done", () => {
  for (const status of ["Done", "DONE", "Done (2026-12-21)"]) {
    assert.equal(
      Plan.disagrees(status, ms({ closed_issues: 3, open_issues: 0, state: "open" })),
      "The plan says done, but the GitHub milestone is still open",
      status
    );
  }
});

test("disagrees reports a closed GitHub milestone when the plan doesn't say done", () => {
  for (const status of ["In progress", "Not done"]) {
    assert.equal(
      Plan.disagrees(status, ms({ closed_issues: 3, open_issues: 0, state: "closed" })),
      "The GitHub milestone is closed, but the plan doesn't say done",
      status
    );
  }
  assert.equal(
    Plan.disagrees("Not started", ms({ closed_issues: 0, open_issues: 0, state: "closed" })),
    "The GitHub milestone is closed, but the plan doesn't say done"
  );
});

test("disagrees checks rules in precedence order", () => {
  assert.equal(
    Plan.disagrees("Done", ms({ closed_issues: 1, open_issues: 2, state: "open" })),
    "The plan says done, but issues are still open"
  );
  assert.equal(
    Plan.disagrees("Done", ms({ closed_issues: 1, open_issues: 2, state: "closed" })),
    "The plan says done, but issues are still open"
  );
  assert.equal(
    Plan.disagrees("Not started", ms({ closed_issues: 1, open_issues: 0, state: "closed" })),
    "Issues are closed, but the plan says not started"
  );
});

test("annotated Done statuses behave consistently across the checks", () => {
  assert.equal(Plan.disagrees("Done (2026-12-21)", ms({ closed_issues: 0, open_issues: 1, state: "open" })),
    "The plan says done, but issues are still open");
  assert.equal(Plan.disagrees("DONE", ms({ closed_issues: 0, open_issues: 1, state: "open" })),
    "The plan says done, but issues are still open");
  assert.equal(Plan.disagrees("Done-ish", ms({ closed_issues: 0, open_issues: 1, state: "open" })),
    "The plan says done, but issues are still open");
  assert.equal(Plan.disagrees("Not done", ms({ closed_issues: 1, open_issues: 0, state: "closed" })),
    "The GitHub milestone is closed, but the plan doesn't say done");
  assert.equal(
    Plan.expectedCurrent({ status: { M1: "Done (2026-12-21)", M2: "DONE", M3: "Not done", M4: "Done-ish" } }),
    "M3"
  );
});

test("milestoneId extracts a milestone id from a GitHub title", () => {
  assert.equal(Plan.milestoneId("M1 Walking skeleton"), "M1");
  assert.equal(Plan.milestoneId("M10: something"), "M10");
  assert.equal(Plan.milestoneId("Something else"), "");
  assert.equal(Plan.milestoneId(""), "");
  assert.equal(Plan.milestoneId(undefined), "");
});

test("onlyInPlan lists plan-only milestones in numeric order", () => {
  const plan = {
    status: { M10: "Not started", M2: "Not started", M1: "Done" }
  };
  assert.deepEqual(Plan.onlyInPlan(plan, { M1: true }), ["M2", "M10"]);
  assert.deepEqual(Plan.onlyInPlan(plan, {}), ["M1", "M2", "M10"]);
  assert.deepEqual(Plan.onlyInPlan(plan, { M1: true, M2: true, M10: true }), []);
});

test("expectedCurrent sorts milestone numbers numerically", () => {
  assert.equal(
    Plan.expectedCurrent({ status: { M10: "Not started", M2: "In progress" } }),
    "M2"
  );
});

test("expectedCurrent handles all done, annotated done, and missing or blank status", () => {
  assert.equal(Plan.expectedCurrent({ status: { M1: "Done", M2: "Done (2026-12-21)" } }), "");
  assert.equal(
    Plan.expectedCurrent({ status: { M1: "Done (2026-12-21)", M2: "DONE", M3: "Not done" } }),
    "M3"
  );
  assert.equal(
    Plan.expectedCurrent({ status: { M1: "", M2: "   ", M3: "In progress" } }),
    "M1"
  );
  assert.equal(
    Plan.expectedCurrent({ status: { M1: undefined, M2: "In progress" } }),
    "M1"
  );
  assert.equal(Plan.expectedCurrent({ status: { M1: "Done" } }), "");
  assert.equal(Plan.expectedCurrent({ status: {} }), "");
});

test("currentProblem names the current and expected milestones exactly", () => {
  const plan = {
    currentId: "M10",
    status: { M1: "Done", M2: "In progress", M10: "Not started" }
  };
  assert.equal(Plan.expectedCurrent(plan), "M2");
  assert.equal(
    Plan.currentProblem(plan),
    "The plan names M10, but the lowest milestone not done is M2"
  );
  assert.equal(
    Plan.currentProblem({ currentId: "", status: { M2: "In progress" } }),
    "The plan names nothing, but the lowest milestone not done is M2"
  );
  assert.equal(
    Plan.currentProblem({ currentId: "M1", status: { M1: "Done", M2: "Done (2026-12-21)" } }),
    "The plan names M1, but the lowest milestone not done is none"
  );
  assert.equal(
    Plan.currentProblem({ currentId: "", status: { M1: "Done", M2: "Done" } }),
    ""
  );
  assert.equal(
    Plan.currentProblem({ currentId: "M2", status: { M1: "Done", M2: "In progress" } }),
    ""
  );
});

test("index.html loads plan.js before app.js under the self-only CSP", () => {
  const html = fs.readFileSync(path.join(ROOT, "docs/index.html"), "utf8");
  const planTag = html.indexOf('<script defer src="assets/plan.js"></script>');
  const appTag = html.indexOf('<script defer src="assets/app.js"></script>');
  assert.notEqual(planTag, -1, "index.html loads assets/plan.js");
  assert.notEqual(appTag, -1, "index.html loads assets/app.js");
  assert.ok(planTag < appTag, "plan.js loads before app.js");
  assert.match(html, /<meta http-equiv="Content-Security-Policy" content="[^"]*script-src 'self';/);
  assert.doesNotMatch(html, /script-src[^"]*unsafe-(inline|eval)/i);
});

test("app.js uses TailsuitePlan instead of duplicating the pure logic", () => {
  const app = fs.readFileSync(path.join(ROOT, "docs/assets/app.js"), "utf8");
  assert.match(app, /window\.TailsuitePlan/);
  for (const call of ["readPlan", "isDone", "disagrees", "currentProblem", "onlyInPlan", "milestoneId", "readRecord", "flag"]) {
    assert.match(app, new RegExp("\\." + call + "\\("), call);
  }
  assert.match(app, /\.then\(Plan\.decisionTable\)/);
  for (const name of ["readPlan", "isDone", "disagrees", "idNum", "readRecord", "decisionTable", "flag"]) {
    assert.doesNotMatch(app, new RegExp("function\\s+" + name + "\\b"));
  }
});

test("plan.js is a classic CSP-safe script with browser and module exports", () => {
  const src = fs.readFileSync(path.join(ROOT, "docs/assets/plan.js"), "utf8");
  assert.doesNotMatch(src, /^\s*(import|export)\b/m);
  assert.doesNotMatch(src, /\beval\s*\(|\bnew\s+Function\b/);
  assert.match(src, /window\.TailsuitePlan\s*=/);
  assert.match(src, /module\.exports\s*=/);
});

// Words that say how far a feature has got, and a link to a record, which
// only comes with the pull request that builds it.
const BUILT = /\b(?:un)?built\b|\byet\b|\b(?:un)?proven\b|\busable\b|\bdone\b|\bmerged\b|\bpassed\b|\bso far\b|\bwait(?:s|ing)? for\b|\]\(decisions\//i;

// Every milestone row, as its ID, its status and the whole line without the
// status cell.
function milestoneRows(md) {
  return md.split("\n").filter((l) => /^\|\s*\*\*M\d+\*\*\s*\|/.test(l)).map((l) => {
    const cells = l.split(/(?<!\\)\|/);
    return { id: cells[1].replace(/\W/g, ""), status: cells[3].trim(), rest: cells.filter((_, i) => i !== 3).join("|") };
  });
}

// The rows of open milestones that say what's built, which is GitHub's to say
// (docs/process.md, "Where a change goes").
function saysBuilt(md) {
  return milestoneRows(md).filter((r) => !Plan.isDone(r.status) && BUILT.test(r.rest)).map((r) => r.id);
}

test("a row of an open milestone gives its scope, and never says what's built", () => {
  const md = fs.readFileSync(path.join(ROOT, "docs/plan.md"), "utf8");
  assert.deepEqual(milestoneRows(md).map((r) => r.id), Object.keys(Plan.readPlan(md).status), "every row is read");
  assert.ok(milestoneRows(md).length >= 7, "docs/plan.md has its milestone rows");
  assert.deepEqual(saysBuilt(md), []);
});

test("saying that an issue is built or not built yet is caught", () => {
  const row = (status, ships) => "| **M9** | [Name](https://example.invalid/milestone/9) | " + status + " | " + ships + " | Start |";
  for (const ships of [
    "the diff (#140): built",
    "SSH (#59): not built yet",
    "the baseline pack (#32): built, not yet run on real Tailscale",
    "the Action (#143), usable from v0.2.0",
    "names in rules (#187, [0056](decisions/0056-names-in-rules.md))"
  ]) {
    assert.deepEqual(saysBuilt(row("In progress", ships)), ["M9"], ships);
    assert.deepEqual(saysBuilt(row("Not started", ships)), ["M9"], ships);
    assert.deepEqual(saysBuilt(row("Done (2026-12-21)", ships)), [], "a Done milestone isn't checked: " + ships);
  }
  assert.deepEqual(saysBuilt(row("In progress", "UDP and ICMP probes ([#56](https://example.invalid/56)); the diff (#140)")), []);
});

test("readRecord reads a record's first lines and the later records it links to", () => {
  const md = [
    "# 0004: One `name` | two parts",
    "",
    "Status: **accepted** (2026-10-24). Amends [0002](0002-older.md). Amended by",
    "[0014](0014-newer-one.md).",
    "",
    "**Amended by [0032](0032-newest.md):** more. Again [0014](0014-newer-one.md#why).",
    "See [research](../research/0009-notes.md) and [itself](0004-this-one.md)."
  ].join("\n");
  assert.deepEqual(Plan.readRecord("0004-this-one.md", md), {
    id: "0004", file: "0004-this-one.md", title: "One `name` | two parts", status: "accepted", date: "2026-10-24",
    later: ["0014-newer-one.md", "0032-newest.md"]
  });
});

test("readRecord keeps the file name of a record it can't read, and skips other files", () => {
  assert.deepEqual(Plan.readRecord("0004-this-one.md", ""), {
    id: "0004", file: "0004-this-one.md", title: "this one", status: "", date: "", later: []
  });
  for (const name of ["README.md", "0004-x.txt", "notes-0004.md", "00041-x.md", undefined]) {
    assert.equal(Plan.readRecord(name, "# 0004: Title"), null, String(name));
  }
});

test("decisionTable lists the records in order, one row each", () => {
  const table = Plan.decisionTable([
    Plan.readRecord("0010-b.md", "# 0010: A | b\n\nStatus: **superseded** (2026-01-02) by [0011](0011-c.md)."),
    null,
    Plan.readRecord("0002-a.md", "")
  ]);
  assert.deepEqual(table.split("\n").slice(2), [
    "| [0002](0002-a.md) | a |  |  |",
    "| [0010](0010-b.md) | A \\| b | superseded 2026-01-02 | [0011](0011-c.md) |"
  ]);
});
