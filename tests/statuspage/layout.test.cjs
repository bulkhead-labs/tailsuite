"use strict";

// The docs are laid out so that two open pull requests that each build a
// feature don't edit the same lines (docs/process.md, "Where a change goes").
// These tests make such branches from the real files and merge them with git.
// They need git 2.38 or later, for `git merge-tree --write-tree`.

const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const ROOT = path.join(__dirname, "..", "..");
const Plan = require(path.join(ROOT, "docs/assets/plan.js"));
const RECORDS = path.join(ROOT, "docs/decisions");

const README = "README.md";
const ARCHITECTURE = "docs/architecture.md";
const FILES = [README, "docs/plan.md", ARCHITECTURE, "docs/decisions/README.md"];
const real = Object.fromEntries(FILES.map((f) => [f, fs.readFileSync(path.join(ROOT, f), "utf8")]));

let dir, git;

before(() => {
  dir = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP || os.tmpdir(), "tailsuite-merge-"));
  // Nothing from the user's git: not their config, and not this repository.
  const env = {
    PATH: process.env.PATH, GIT_DIR: path.join(dir, "git"), GIT_INDEX_FILE: path.join(dir, "index"),
    GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.invalid",
    GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.invalid"
  };
  git = (args, input) => execFileSync("git", args, { env, input, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] }).trim();
  git(["init", "--quiet", "--bare"]);
});

after(() => fs.rmSync(dir, { recursive: true, force: true }));

function commit(files, parent) {
  git(["read-tree", "--empty"]);
  for (const [name, text] of Object.entries(files)) {
    git(["update-index", "--add", "--cacheinfo", "100644," + git(["hash-object", "-w", "--stdin"], text) + "," + name]);
  }
  return git(["commit-tree", git(["write-tree"]), "-m", "x"].concat(parent ? ["-p", parent] : []));
}

// The files git can't merge when two branches each change some files.
function conflicts(base, a, b) {
  const root = commit(base);
  const A = commit(Object.assign({}, base, a), root), B = commit(Object.assign({}, base, b), root);
  try {
    git(["merge-tree", "--write-tree", "--name-only", "--no-messages", A, B]);
    return [];
  } catch (e) {
    if (e.status !== 1) throw e; // git itself failed: not a conflict
    return e.stdout.trim().split("\n").slice(1);
  }
}

// One ## section of a file, without its heading.
function part(md, h2) {
  const found = md.split(new RegExp("^## " + h2 + "$", "m"));
  assert.equal(found.length, 2, "one section called " + h2);
  return found[1].split(/^## /m)[0];
}

// The README's items: a name on a line of its own, then the text.
function items(md) {
  return [...part(md, "What works today").matchAll(/^- \*\*(.+)\*\*\n((?:  .+\n)+)(?=\n)/gm)]
    .map((m) => ({ name: m[1], all: m[0], text: m[2] }));
}

// The ### sections under one ## heading.
function sections(md, h2) {
  return [...part(md, h2).matchAll(/^### (.+)\n\n([\s\S]*?\n)(?=\n### |\n*$(?![\s\S]))/gm)]
    .map((m) => ({ name: h2 + " / " + m[1], all: m[0], text: m[2] }));
}

// Every two that follow each other.
function neighbours(list) {
  return list.slice(1).map((x, i) => [list[i], x]);
}

// md with one item or section replaced. A function, since these docs hold `$`.
function swap(md, entry, text) {
  assert.equal(md.split(entry.all).length, 2, entry.name + " is there once");
  return md.replace(entry.all, () => text);
}

// The same item or section with all its text new, as the pull request that
// builds the feature might write it.
function filled(entry, who) {
  const indent = entry.text.startsWith("  ") ? "  " : "";
  return entry.all.slice(0, entry.all.length - entry.text.length) +
    ["one", "two", "three"].map((n) => indent + who + " built this, line " + n + ".\n").join("");
}

function architectureSections() {
  return ["Layers", "Results", "Commands"].map((h2) => sections(real[ARCHITECTURE], h2));
}

test("git reports the conflicts this layout avoids", () => {
  const rows = "| a | 1 |\n| b | 2 |\n| c | 3 |\n";
  assert.deepEqual(conflicts({ f: rows }, { f: rows.replace("1", "x") }, { f: rows.replace("2", "y") }), ["f"], "neighbouring rows");
  assert.deepEqual(conflicts({ f: rows }, { f: rows + "| d | 4 |\n" }, { f: rows + "| e | 5 |\n" }), ["f"], "two rows at the end");
  assert.deepEqual(conflicts({ f: rows }, { f: rows.replace("1", "x") }, { f: rows.replace("3", "y") }), [], "a line between them");
});

test("the README's items have a name line, their text and a blank line", () => {
  const list = items(real[README]);
  assert.ok(list.length >= 15, "found " + list.length + " items");
  assert.equal((part(real[README], "What works today").match(/^\s*[-*] /gm) || []).length, list.length, "every item has that shape");
  assert.equal(new Set(list.map((i) => i.name)).size, list.length, "each name is used once");
});

test("each README item starts with where it works", () => {
  for (const item of items(real[README])) {
    assert.match(item.text, /^  (?:In v\d+\.\d+\.\d+\b|On `main`|Not built yet\b)/, item.name);
  }
});

test("the architecture has a section per layer, feature and command", () => {
  const [layers, results, commands] = architectureSections();
  assert.ok(layers.length >= 8, "found " + layers.length + " layers");
  assert.ok(results.length >= 10, "found " + results.length + " parts of the results");
  assert.ok(commands.length >= 9, "found " + commands.length + " commands");
  for (const h2 of ["Layers", "Results", "Commands"]) {
    assert.equal(part(real[ARCHITECTURE], h2).match(/^### /gm).length, sections(real[ARCHITECTURE], h2).length, h2 + ": every section is read");
  }
});

test("two branches that each build a feature merge, whichever two", () => {
  const itemPairs = neighbours(items(real[README]));
  const sectionPairs = architectureSections().flatMap(neighbours);
  const branch = (who, number, item, section) => ({
    ["docs/decisions/" + number + "-" + who + ".md"]: "# " + number + ": " + who + "\n\nStatus: **accepted** (2026-01-02).\n",
    [README]: swap(real[README], item, filled(item, who)),
    [ARCHITECTURE]: swap(real[ARCHITECTURE], section, filled(section, who))
  });
  for (let i = 0; i < Math.max(itemPairs.length, sectionPairs.length); i++) {
    const [itemA, itemB] = itemPairs[i % itemPairs.length], [sectionA, sectionB] = sectionPairs[i % sectionPairs.length];
    assert.deepEqual(
      conflicts(real, branch("first", "0901", itemA, sectionA), branch("second", "0902", itemB, sectionB)), [],
      [itemA, itemB, sectionA, sectionB].map((x) => x.name).join(", ")
    );
  }
});

test("a new item or section merges next to one that changes", () => {
  const cases = [[README, items(real[README]), (n) => "\n- **" + n + "**\n  On `main`: new.\n"]]
    .concat(architectureSections().map((s) => [ARCHITECTURE, s, (n) => "\n### " + n + "\n\nNew.\n"]));
  for (const [file, list, fresh] of cases) {
    for (const [one, next] of neighbours(list)) {
      const added = { [file]: swap(real[file], one, one.all + fresh("Something new")) };
      for (const changed of [one, next]) {
        assert.deepEqual(conflicts(real, added, { [file]: swap(real[file], changed, filled(changed, "other")) }), [],
          "new after " + one.name + ", while " + changed.name + " changes");
      }
    }
  }
});

test("the decisions README keeps no table of records", () => {
  assert.doesNotMatch(real["docs/decisions/README.md"], /^\s*\|/m);
});

test("every decision record can be listed from its first lines", () => {
  const files = fs.readdirSync(RECORDS).filter((f) => f !== "README.md");
  assert.ok(files.length >= 56, "found " + files.length + " records");
  const seen = {};
  for (const file of files) {
    const md = fs.readFileSync(path.join(RECORDS, file), "utf8"), record = Plan.readRecord(file, md);
    assert.ok(record, file + " is named NNNN-short-name.md");
    assert.equal(md.split("\n")[0], "# " + record.id + ": " + record.title, file + " starts with its number and title");
    assert.match(record.status, /^(?:accepted|superseded)$/, file + " has a status");
    assert.match(record.date, /^\d{4}-\d{2}-\d{2}$/, file + " has a date");
    assert.equal(seen[record.id], undefined, file + " and " + seen[record.id] + " have the same number");
    seen[record.id] = file;
  }
});

// The records a Status paragraph shouldn't point to: later ones, which are a
// note beside what they change. Up to 0056 they were written there.
function amendedInStatus(file, md) {
  const record = Plan.readRecord(file, md);
  const status = md.split(/\n\s*\n/).find((p) => p.startsWith("Status:")) || "";
  if (record.status === "superseded") return [];
  return Plan.readRecord(file, status).later.filter((f) => f.slice(0, 4) > "0056");
}

test("a record is amended beside what changed, not in its Status paragraph", () => {
  for (const file of fs.readdirSync(RECORDS).filter((f) => f !== "README.md")) {
    assert.deepEqual(amendedInStatus(file, fs.readFileSync(path.join(RECORDS, file), "utf8")), [], file);
  }
  const record = (status) => "# 0004: Name\n\nStatus: **" + status + "** (2026-01-02). See\n[0099](0099-later.md).\n\nText.\n";
  assert.deepEqual(amendedInStatus("0004-name.md", record("accepted")), ["0099-later.md"]);
  assert.deepEqual(amendedInStatus("0004-name.md", record("superseded")), []);
  assert.deepEqual(amendedInStatus("0004-name.md", "# 0004: Name\n\nStatus: **accepted** (2026-01-02).\n\n**Amended by [0099](0099-later.md):** x.\n"), []);
});
