// Pure plan and decision parsing, and disagreement checks, for the status page, served by
// GitHub Pages from docs/ on main. A classic script, CSP-safe: no imports,
// no eval, no build. Loaded before app.js, which owns the DOM wiring.
(function () {
  "use strict";

  function idNum(id) { return parseInt(String(id).replace(/\D/g, ""), 10) || 0; }

  // What docs/plan.md says: the current milestone, the last-checked date, each milestone's status.
  function readPlan(md) {
    var text = md || "";
    var current = ((text.match(/Current milestone:\s*\*\*([\s\S]+?)\*\*/) || [])[1] || "").replace(/\s+/g, " ").replace(/\.$/, "");
    var checked = (text.match(/Last checked against the repo:\s*(\d{4}-\d{2}-\d{2})/) || [])[1] || "";
    var status = {};
    text.split("\n").forEach(function (line) {
      var m = line.match(/^\|\s*\*\*(M\d+)\*\*\s*\|[^|]*\|\s*([^|]+?)\s*\|/);
      if (m) status[m[1]] = m[2];
    });
    return { loaded: !!md, current: current, currentId: (current.match(/M\d+/) || [""])[0], checked: checked, status: status };
  }

  function isDone(s) { return /^done\b/i.test((s || "").trim()); }

  // Where the plan and GitHub disagree about one milestone. Empty when they agree.
  function disagrees(planStatus, ms) {
    var s = (planStatus || "").trim().toLowerCase();
    if (!s) return "This milestone is on GitHub but not in the plan";
    if (/^not started\b/.test(s) && ms.closed_issues > 0) return "Issues are closed, but the plan says not started";
    if (isDone(s) && ms.open_issues > 0) return "The plan says done, but issues are still open";
    if (isDone(s) && ms.state !== "closed") return "The plan says done, but the GitHub milestone is still open";
    if (ms.state === "closed" && !isDone(s)) return "The GitHub milestone is closed, but the plan doesn't say done";
    return "";
  }

  // The lowest milestone the plan doesn't call done, by number.
  function expectedCurrent(plan) {
    return Object.keys((plan && plan.status) || {}).filter(function (id) { return !isDone(plan.status[id]); })
      .sort(function (a, b) { return idNum(a) - idNum(b); })[0] || "";
  }

  // The plan contradicts itself when "Current milestone" isn't the lowest one it doesn't call done.
  function currentProblem(plan) {
    plan = plan || {};
    var expected = expectedCurrent(plan);
    if (expected === plan.currentId) return "";
    return "The plan names " + (plan.currentId || "nothing") + ", but the lowest milestone not done is " + (expected || "none");
  }

  // Milestones the plan lists that GitHub doesn't have.
  function onlyInPlan(plan, seen) {
    seen = seen || {};
    return Object.keys((plan && plan.status) || {}).filter(function (id) { return !seen[id]; })
      .sort(function (a, b) { return idNum(a) - idNum(b); });
  }

  function milestoneId(title) { return (String(title || "").match(/^M\d+/) || [""])[0]; }

  // What a decision record's first lines say, and which later records it links to, such as one that
  // amends it. A file that isn't a record is null; one that can't be read keeps its file name as title.
  function readRecord(file, md) {
    var name = String(file).match(/^(\d{4})-([a-z0-9-]+)\.md$/), text = md || "", later = {};
    if (!name) return null;
    var title = (text.match(/^# \d{4}: (.+)$/m) || [])[1] || name[2].replace(/-/g, " ");
    var status = text.match(/^Status:\s*\*\*([a-z]+)\*\*\s*\((\d{4}-\d{2}-\d{2})\)/m) || [];
    (text.match(/\]\(\d{4}-[a-z0-9-]+\.md/g) || []).forEach(function (l) {
      if (l.slice(2, 6) > name[1]) later[l.slice(2)] = true;
    });
    return { id: name[1], file: file, title: title, status: status[1] || "", date: status[2] || "", later: Object.keys(later).sort() };
  }

  // The list of decisions, as a markdown table with links relative to docs/decisions/.
  function decisionTable(records) {
    function link(file) { return "[" + file.slice(0, 4) + "](" + file + ")"; }
    return "| # | Decision | Status | Later records it points to |\n|---|---|---|---|\n" + records.filter(Boolean)
      .sort(function (a, b) { return a.id < b.id ? -1 : 1; })
      .map(function (r) {
        var cells = [link(r.file), r.title.replace(/\|/g, "\\|"), (r.status + " " + r.date).trim(), r.later.map(link).join(", ")];
        return "| " + cells.join(" | ") + " |";
      }).join("\n");
  }

  function flag(why) {
    var node = document.createElement("span");
    node.className = "flag";
    node.setAttribute("title", why);
    node.textContent = "check";
    return node;
  }

  var api = {
    readPlan: readPlan,
    isDone: isDone,
    disagrees: disagrees,
    expectedCurrent: expectedCurrent,
    currentProblem: currentProblem,
    onlyInPlan: onlyInPlan,
    milestoneId: milestoneId,
    idNum: idNum,
    readRecord: readRecord,
    decisionTable: decisionTable,
    flag: flag
  };

  if (typeof module !== "undefined" && module.exports) module.exports = api;
  if (typeof window !== "undefined") window.TailsuitePlan = api;
})();
