# The reachability matrix on the page (#142, decision 0054). matrix_test.go
# runs it in the pinned Playwright image, against a main server and a fresh
# one for each template, as:
#   python3 matrix.py <startup link> <startup fresh link> <wide-open link> <wide-open fresh link> [shots]
# Synthetic data only.
import copy
import json
import os
import re
import sys
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright

LINKS = {
    "startup": (sys.argv[1], sys.argv[2]),
    "wide-open": (sys.argv[3], sys.argv[4]),
}
shots = sys.argv[5] if len(sys.argv) > 5 else ""
failures = []

OPEN_COLS = ["db:5432/tcp", "server:80/tcp", "server:9000/tcp"]
STARTUP_CELLS = {
    "laptop>db:5432/tcp": "closed",
    "laptop>server:80/tcp": "open",
    "laptop>server:9000/tcp": "closed",
    "bobs-laptop>db:5432/tcp": "untested",
    "bobs-laptop>server:80/tcp": "open",
    "bobs-laptop>server:9000/tcp": "untested",
    "server>db:5432/tcp": "open",
    "server>server:80/tcp": "self",
    "server>server:9000/tcp": "self",
    "db>db:5432/tcp": "self",
    "db>server:80/tcp": "closed",
    "db>server:9000/tcp": "closed",
}
WIDE_CELLS = {
    "laptop>db:5432/tcp": "open",
    "laptop>server:80/tcp": "open",
    "laptop>server:9000/tcp": "open",
    "bobs-laptop>db:5432/tcp": "open",
    "bobs-laptop>server:80/tcp": "open",
    "bobs-laptop>server:9000/tcp": "open",
    "server>db:5432/tcp": "open",
    "server>server:80/tcp": "self",
    "server>server:9000/tcp": "self",
    "db>db:5432/tcp": "self",
    "db>server:80/tcp": "open",
    "db>server:9000/tcp": "open",
}
WORD = {"open": "open", "closed": "closed", "untested": "not tested", "self": "–"}
CAUSE_TITLES = {
    "engine": ["headscale", "grant 3"],
    "unclear-name": ["tailsuite can't tell who a name means"],
    "tofu": ["This project can't be stood in for"],
    "moved": ["The device's listeners can't be vouched for", "nothing else changing the lab's listeners",
              "If the device has stopped answering, start a new lab first"],
    "unproved": ["The results were withdrawn"],
    "out-of-time": ["There was no time left for this path"],
    "probe-error": ["The probe couldn't run"],
    "other-peer": ["Something else answered"],
    "silent": ["The connection opened, then went quiet"],
    "target-refused": ["The target refused the connection"],
    "filter-may-admit": ["The target's filter may admit the source"],
    "filter-unreadable": ["The target's filter couldn't be read"],
    "control-dead": ["The target couldn't be shown alive"],
    "no-probe": ["tailsuite has no SCTP probe"],
    "no-listener": ["Nothing listens on server's TCP 80 in the lab", "Add { tcp: 80 } to devices.server.listen in lab.yaml."],
}


def check(cond, what):
    if not cond:
        failures.append(what)


def out_path(template, name):
    return "/out/%s/%s" % (template, name)


def read_run(template, name):
    with open(out_path(template, name + ".json")) as f:
        return json.load(f)


def write_ctl(template, name, text):
    path = os.path.join("/out/%s/ctl" % template, name)
    with open(path + ".tmp", "w") as f:
        f.write(text)
    os.replace(path + ".tmp", path)


def clear_ctl(template, name):
    try:
        os.remove(os.path.join("/out/%s/ctl" % template, name))
    except FileNotFoundError:
        pass


show_n = 0


def show(page, template, run, h1=None):
    global show_n
    show_n += 1
    run = copy.deepcopy(run)
    run["version"] = "headscale 0.29.6, shown %d" % show_n
    path = out_path(template, "results.json")
    with open(path + ".tmp", "w") as f:
        json.dump(run, f)
    os.replace(path + ".tmp", path)
    expect(page.locator(".state")).to_contain_text("shown %d," % show_n, timeout=10000)
    if h1 is not None:
        expect(page.locator(".A-head h1")).to_have_text(h1)


def cell_in_run(run, key):
    for c in run["matrix"]["cells"]:
        if "%s>%s:%d/%s" % (c["from"], c["to"], c["port"], c["protocol"]) == key:
            return c
    raise KeyError(key)


def test_in_run(run, from_, port):
    for t in run["tests"]:
        if t.get("port") != port:
            continue
        if t.get("from") == from_ or any(p.get("from") == from_ for p in t.get("pairs") or []):
            return t
    raise KeyError((from_, port))


def cell_states(page):
    return page.evaluate("""() => {
        const out = {};
        for (const e of document.querySelectorAll('[data-cell]')) out[e.getAttribute('data-cell')] = e.getAttribute('data-state');
        return out;
    }""")


def check_table(page, template, expected, what):
    check(page.locator(".mx-table").count() == 1, "%s: %s: no table" % (template, what))
    if page.locator(".mx-table").count() != 1:
        return
    states = cell_states(page)
    if states != expected:
        check(False, "%s: %s: cells are %r, want %r" % (template, what, states, expected))
    expected_cols = sorted({k.split(">", 1)[1] for k in expected})
    got_cols = page.locator("th[data-col]").evaluate_all("els => els.map(e => e.getAttribute('data-col'))")
    check(sorted(got_cols) == expected_cols, "%s: %s: columns %r, want %r" % (template, what, got_cols, expected_cols))
    # Every button says its word, and the marks differ in shape.
    for key, st in expected.items():
        el = page.locator('[data-cell="%s"]' % key)
        check(el.count() == 1, "%s: %s: %s appears %d times" % (template, what, key, el.count()))
        if el.count() != 1:
            continue
        check(el.get_attribute("data-state") == st, "%s: %s: %s is %s, want %s" % (
            template, what, key, el.get_attribute("data-state"), st))
        txt = el.inner_text().strip()
        check(WORD[st] in txt, "%s: %s: %s says %r, missing %r" % (template, what, key, txt, WORD[st]))
    btns = page.locator("button[data-cell]")
    check(btns.count() == len(expected) - 3, "%s: %s: %d buttons" % (template, what, btns.count()))
    if (page.locator('.mx-cell[data-state="open"]').count() > 0
            and page.locator('.mx-cell[data-state="closed"]').count() > 0
            and page.locator('.mx-cell[data-state="untested"]').count() > 0):
        first = page.locator('.mx-cell[data-state="open"]').first
        open_html = first.locator(".mx-mark").inner_html()
        closed_html = page.locator('.mx-cell[data-state="closed"]').first.locator(".mx-mark").inner_html()
        untested_html = page.locator('.mx-cell[data-state="untested"]').first.locator(".mark").inner_html()
        check(open_html != closed_html and open_html != untested_html and closed_html != untested_html,
              "%s: %s: the marks don't differ in shape" % (template, what))
        check(page.locator('.mx-cell[data-state="untested"] .mark-untested').count() > 0,
              "%s: %s: untested doesn't use the dashed mark" % (template, what))
    # One header label is the terminal's, and allows a break after the colon.
    col_head = page.locator('.mx-col[data-col="server:80/tcp"] .mx-colname')
    check(col_head.count() == 1 and col_head.inner_text() == "server:80",
          "%s: %s: server:80 column name" % (template, what))
    check(page.locator(".mx-table caption").count() == 1, "%s: %s: no caption" % (template, what))
    check(page.locator('.mx-table th[scope="row"]').count() == 4, "%s: %s: row headers" % (template, what))
    check(page.locator('.mx-table th[scope="col"]').count() == 4, "%s: %s: column headers" % (template, what))
    check(page.locator('.mx-panel[aria-live="polite"]').count() == 1,
          "%s: %s: the live panel isn't in the page" % (template, what))
    check("Open: traffic got through. Closed: blocked, and the lab proved it was the policy. "
          "Not tested: the lab couldn't prove either. Only ports lab.yaml declares are here."
          in page.locator(".mx-key").inner_text(), "%s: %s: the key" % (template, what))


def fresh_checks(page, template):
    expect(page.locator(".A-head h1")).to_have_text("Nothing has run yet.")
    not_yet = "Not checked yet. A run of all the tests checks every path at the end."
    check(page.locator(".mx-table").count() == 0, "%s fresh: a table before any run" % template)
    check(not_yet in page.locator(".mx-sec").inner_text(), "%s fresh: before a run text" % template)
    page.locator(".A-run .run-btn").click()
    expect(page.locator(".A-run .run-btn")).to_have_text("Stop", timeout=5000)
    check(page.locator(".mx-table").count() == 0, "%s fresh: a table while the first run is on" % template)
    check(not_yet in page.locator(".mx-sec").inner_text(), "%s fresh: running text" % template)
    page.locator(".A-run .run-btn").click()
    expect(page.locator(".run-stopped")).to_contain_text("Stopped.", timeout=10000)
    expect(page.locator(".A-run .run-btn")).to_have_text("Run the tests", timeout=10000)
    check(page.locator(".mx-table").count() == 0, "%s fresh: a table after a stopped first run" % template)
    check(not_yet in page.locator(".mx-sec").inner_text(), "%s fresh: stopped text" % template)
    page.locator(".A-run .run-btn").click()
    expect(page.locator(".A-run .run-btn")).to_have_text("Stop", timeout=5000)
    write_ctl(template, "fail", "synthetic failure")
    expect(page.locator(".run-failed")).to_contain_text("synthetic failure", timeout=10000)
    expect(page.locator(".A-run .run-btn")).to_have_text("Run the tests", timeout=10000)
    clear_ctl(template, "fail")
    check(page.locator(".mx-table").count() == 0, "%s fresh: a table after a failed first run" % template)
    check(not_yet in page.locator(".mx-sec").inner_text(), "%s fresh: failed text" % template)


def picking_checks(page, template, base):
    # An open cell: the traffic, the rules, the technical detail.
    page.locator('button[data-cell="laptop>server:80/tcp"]').click()
    expect(page.locator(".mx-panel-in")).to_be_visible()
    txt = page.locator(".mx-panel").inner_text()
    check("laptop reached server on TCP 80, over HTTP. server answered by its own name." in txt,
          "open cell evidence: %r" % txt)
    check("Rules that allow it:" in txt and "grant 1" in txt and "Engineers reach the web tier over HTTP." in txt,
          "open cell rules: %r" % txt)
    btn = page.locator('button[data-cell="laptop>server:80/tcp"]')
    check(btn.get_attribute("aria-pressed") == "true", "picked cell aria-pressed")
    check(page.evaluate("() => document.activeElement && document.activeElement.getAttribute('data-cell')")
          == "laptop>server:80/tcp", "picking a cell moved focus")
    page.locator(".mx-panel details.mx-tech summary").click()
    tech = json.loads(page.locator(".mx-panel details.mx-tech pre").inner_text())
    check(tech.get("state") == "open", "open technical detail: %r" % tech)
    # Picking it again closes the panel, and the live region stays in
    # the page while empty.
    btn.click()
    check(page.locator(".mx-panel-in").count() == 0, "picking a cell again didn't close the panel")
    check(btn.get_attribute("aria-pressed") == "false", "unpicked cell aria-pressed")
    panel = page.evaluate("""() => {
        const p = document.querySelector('.mx-panel');
        if (!p) return {ok: false};
        const s = getComputedStyle(p);
        return {ok: true, display: s.display, padding: s.paddingTop,
                border: s.borderTopWidth, text: p.innerText.trim()};
    }""")
    check(panel.get("ok") and panel.get("display") != "none" and panel.get("padding") == "0px"
          and panel.get("border") == "0px" and panel.get("text") == "",
          "the empty live region isn't rendered plainly: %r" % panel)

    # Open without HTTP phrasing.
    page.locator('button[data-cell="server>db:5432/tcp"]').click()
    txt = page.locator(".mx-panel .mx-traffic").inner_text()
    check(txt == "server reached db on TCP 5432. db answered by its own name.", "open non-HTTP evidence: %r" % txt)
    page.locator('button[data-cell="server>db:5432/tcp"]').click()

    # A closed cell with a control that is another device.
    page.locator('button[data-cell="laptop>db:5432/tcp"]').click()
    expect(page.locator(".mx-panel-in")).to_be_visible()
    txt = page.locator(".mx-panel").inner_text()
    check("laptop couldn't reach db on TCP 5432. db's filter lets nothing from laptop in on TCP 5432, "
          "and db was up: it answered server in this run." in txt, "closed evidence: %r" % txt)
    check("No rule on the page allows it." in txt, "closed with no rule: %r" % txt)
    page.locator(".mx-panel details.mx-tech summary").click()
    tech = json.loads(page.locator(".mx-panel details.mx-tech pre").inner_text())
    check(tech.get("state") == "closed" and tech.get("control", {}).get("from") == "server"
          and tech.get("control", {}).get("alive") is True, "closed technical detail: %r" % tech)
    page.locator('button[data-cell="laptop>db:5432/tcp"]').click()

    # A closed cell whose control is the destination itself, with rules on
    # other ports listed after the port's own.
    page.locator('button[data-cell="laptop>server:9000/tcp"]').click()
    expect(page.locator(".mx-panel-in")).to_be_visible()
    txt = page.locator(".mx-panel").inner_text()
    check("laptop couldn't reach server on TCP 9000. server's filter lets nothing from laptop in on TCP 9000, "
          "and server was up: it answered itself. That shows the service was running, "
          "not that any device can reach it." in txt, "closed self-control evidence: %r" % txt)
    check("No rule on the page allows it." in txt, "closed self-control no rule: %r" % txt)
    check("Other rules for laptop and server:" in txt and "grant 1" in txt,
          "closed other-port rules: %r" % txt)
    page.locator('button[data-cell="laptop>server:9000/tcp"]').click()

    # An open cell whose own test is REFUSED says so.
    bobs = page.locator('button[data-cell="bobs-laptop>server:80/tcp"]')
    bobs.click()
    expect(page.locator(".mx-panel-in")).to_be_visible()
    txt = page.locator(".mx-panel").inner_text()
    check("A test of this path isn't proven: a test needs an exact copy of the policy, "
          "and an open path needs only the traffic that got through." in txt, "unproven test note: %r" % txt)
    check("Rules that allow it:" in txt and "grant 1" in txt, "unproven test note rules: %r" % txt)
    bobs.click()

    # A test row of another protocol is not a test of this path: the
    # same REFUSED row as UDP leaves no note on the TCP cell.
    run = copy.deepcopy(base)
    test_in_run(run, "bobs-laptop", 80)["protocols"] = ["udp"]
    show(page, template, run)
    bobs.click()
    expect(page.locator(".mx-panel-in")).to_be_visible()
    txt = page.locator(".mx-panel").inner_text()
    check("Rules that allow it:" in txt and "grant 1" in txt, "UDP row open rules: %r" % txt)
    check("A test of this path isn't proven" not in txt,
          "a UDP test was matched to a TCP path: %r" % txt)
    bobs.click()
    show(page, template, base)

    # A picked cell stays picked when new results arrive, and shows the new result.
    page.locator('button[data-cell="laptop>server:80/tcp"]').click()
    expect(page.locator(".mx-panel-in")).to_be_visible()
    return txt


# Why tofu/ can't be used, as the command writes it: cmd/tailsuite/refused_test.go's
# TestWhyTofuIsRefused has the same words from real folders, and runs the commands.
TOFU_WHY = "a lab can't stand in for production: tofu/ must apply only tailsuite's module (decision 0032), and "
TOFU_REASONS = [
    "tofu/extra.tf:1: a resource block applies something beside tailsuite.tf, so the lab would differ from production",
    "tofu/tailsuite.tf is missing: tailsuite upgrade tofu writes this release's, and its .terraform.lock.hcl over any that's there. OpenTofu's next apply in production then turns on the routes that tailnet.auto.tfvars lists, and turns off every other route of those devices",
    "tofu/tailsuite.tf isn't one this tailsuite knows. If a newer release wrote it, use that release. If it was edited, tailsuite upgrade tofu --force replaces it and .terraform.lock.hcl with this release's: the edits are lost, and OpenTofu's next apply destroys any resource they added. tailnet.auto.tfvars stays. OpenTofu's next apply in production then turns on the routes that tailnet.auto.tfvars lists, and turns off every other route of those devices",
    "tofu/tailsuite.tf is v0.2.1's, and it would ignore the routes in tailnet.auto.tfvars: tailsuite upgrade tofu replaces it and .terraform.lock.hcl with this release's. OpenTofu's next apply in production then turns on the routes that tailnet.auto.tfvars lists, and turns off every other route of those devices",
    "tofu/old.tf:1: a removed block isn't one that a file beside tailsuite.tf may have: only terraform, provider, variable, locals, output, import, data, ephemeral",
    "tofu/old.tf:1: a moved block isn't one that a file beside tailsuite.tf may have: only terraform, provider, variable, locals, output, import, data, ephemeral",
    "tofu/tailsuite.tofu: OpenTofu would load it beside or instead of tailsuite.tf",
    "tofu/team_override.tf is an override file, which can change what tailsuite.tf applies",
    "tofu/zz.auto.tfvars sets \"devices\", tailsuite.tf's value, which lives only in tailnet.auto.tfvars",
]
TOFU_FIX = "Fix that in tofu/, then run the tests again."
# What taking it out can do in production, and the reasons that get each.
TOFU_RISKS = [
    (("a resource block",),
     "Move a resource's state out of there before you take its block out: otherwise OpenTofu's next apply destroys it in production."),
    (("a removed block", "a moved block"),
     "Before you take a removed or a moved block out, make sure that it has been applied in production: until then, taking it out can make OpenTofu's next apply destroy the resource it names. Read the plan before you apply one: a removed block with destroy = true destroys its resource."),
    (("tailsuite.tofu",),
     "If a tailsuite file beside tailsuite.tf has a resource that tailsuite.tf doesn't, move that resource's state out before you take the file out: otherwise OpenTofu's next apply destroys it in production."),
    (("an override file", "which lives only in"),
     "Taking out an override file, or values that tailsuite.tf reads, can make OpenTofu's next apply destroy a resource in production: read its plan first."),
]


def tofu_checks(page, template, refused):
    """The page gives the run's own reason, for a cell and for the tests, and no
    other one: a missing or an edited tailsuite.tf applies nothing more (#157)."""
    many = ["tofu/team.tf:%d: a resource block applies something beside tailsuite.tf" % n for n in range(1, 41)]
    cases = [(p, p + ".") for p in TOFU_REASONS] + [
        ("; ".join(many[:3]), "; ".join(many[:3]) + "."),
        ("; ".join(many), "; ".join(many[:3]) + "; and 37 more. The technical detail lists them all."),
    ]
    for problem, shown in cases:
        run = copy.deepcopy(refused)
        for one in run["tests"] + run["matrix"]["cells"]:
            if one.get("cause") == "tofu":
                one["reason"] = TOFU_WHY + problem
        show(page, template, run)
        want = "A" + TOFU_WHY[1:] + shown
        cell = page.locator('button[data-cell="laptop>server:80/tcp"]')
        cell.click()
        expect(page.locator(".mx-panel-in")).to_be_visible()
        group = page.locator(".A-group").filter(has_text="This project can't be stood in for")
        expect(group).to_have_count(1)
        for where, txt in (("cell", page.locator(".mx-panel").inner_text()), ("tests", group.inner_text())):
            for t in (want, TOFU_FIX):
                check(t in txt, "%s %s: tofu: missing %r: %r" % (template, where, t, txt))
            for reasons, risk in TOFU_RISKS:
                check((risk in txt) == any(r in problem for r in reasons), "%s %s: tofu: the risk %r: %r" % (template, where, risk, txt))
            check("applies more than" not in txt, "%s %s: tofu: blames more resources: %r" % (template, where, txt))
        # The details keep the whole list.
        check(problem in json.loads(page.locator(".mx-tech pre").text_content())["reason"], "%s: tofu: the cell's detail" % template)
        for pre in group.locator(".tech pre").all():
            check(pre.text_content() == TOFU_WHY + problem, "%s: tofu: a row's detail" % template)
        cell.click()


def cause_checks(page, template, base):
    # Both REFUSED cells on startup say why, and never say "No rule".
    for key in ("bobs-laptop>db:5432/tcp", "bobs-laptop>server:9000/tcp"):
        page.locator('button[data-cell="%s"]' % key).click()
        expect(page.locator(".mx-panel-in")).to_be_visible()
        txt = page.locator(".mx-panel").inner_text()
        check("The lab can't say whether this path is open or closed." in txt, "not tested lead: %r" % txt)
        check("grant 3" in txt and ("IP set" in txt or "ipset:office" in txt), "REFUSED cause names: %r" % txt)
        check("No rule" not in txt, "not tested says No rule: %r" % txt)
        check("This needs an engine that takes an IP set." in txt, "REFUSED prove: %r" % txt)
        check(page.locator(".mx-panel .mx-rules-label").count() == 0, "not tested lists rules: %r" % txt)
        page.locator('button[data-cell="%s"]' % key).click()

    # A name that can't be told is tailsuite's to explain, not the engine's to
    # support: the cell shows the refusal's own sentence.
    says = ("names user:*@example.com as a source, and tailsuite can't tell whether that's laptop: "
            "Tailscale reads it as the tailnet's members in that domain, and lab.yaml doesn't say who they are. "
            "Name the people, or a group of them")
    unclear = {"capability": "unclear-name", "rule": "/grants/0", "reason": says}
    ipset = {"engine": "headscale", "capability": "ip-sets", "rule": "/grants/2", "change": "leaves out"}
    in_test = {"capability": "unclear-name",
               "reason": "the test's to is net, and tailsuite can't tell whether that's db"}
    for refusals, want, never in (
        ([unclear], ["tailsuite can't tell who a name means", "Grant 1 (", says + ".", "Do what it says about the name"],
         ["needs an engine", "This lab runs on"]),
        ([in_test], ["The test's to is net, and tailsuite can't tell whether that's db."], ["needs an engine", "This lab runs on"]),
        ([ipset, unclear], ["can't copy grant 3", "an IP set", says + ".", "This needs an engine that takes an IP set.",
                            "Do what it says about the name"], []),
    ):
        run = copy.deepcopy(base)
        c = cell_in_run(run, "laptop>server:80/tcp")
        c.update(state="REFUSED", cause="engine" if ipset in refusals else "unclear-name", reason="synthetic", refusals=refusals)
        show(page, template, run)
        cell = page.locator('[data-cell="laptop>server:80/tcp"]')
        check(cell.get_attribute("data-state") == "untested", "an unclear name looks tested")
        cell.click()
        expect(page.locator(".mx-panel-in")).to_be_visible()
        txt = page.locator(".mx-panel").inner_text()
        for t in want:
            check(t in txt, "%s unclear name: panel missing %r: %r" % (template, t, txt))
        for t in never + ["unclear-name", "undefined", "headscale refused"]:
            check(t not in txt, "%s unclear name: panel says %r: %r" % (template, t, txt))
        cell.click()

    target = "laptop>server:80/tcp"
    for cause, titles in CAUSE_TITLES.items():
        run = copy.deepcopy(base)
        c = cell_in_run(run, target)
        if cause in ("engine", "unclear-name", "tofu"):
            c["state"] = "REFUSED"
        else:
            c["state"] = "UNKNOWN"
        c["cause"] = cause
        c["reason"] = "synthetic reason for " + cause
        if cause == "engine":
            c["refusals"] = [{"engine": "headscale", "capability": "ip-sets", "rule": "/grants/2", "change": "leaves out"}]
        if cause == "unclear-name":
            c["refusals"] = [{"capability": "unclear-name", "rule": "/grants/0", "reason": "names a@ as a source, and nobody can tell"}]
        if cause == "no-probe":
            c["probe"] = ""
            c["protocol"] = "sctp"
        key = target if cause != "no-probe" else "laptop>server:80/sctp"
        show(page, template, run)
        st = page.locator('[data-cell="%s"]' % key).get_attribute("data-state")
        check(st == "untested", "%s %s: data-state %s" % (template, cause, st))
        check(st not in ("open", "closed"), "%s %s: looks %s" % (template, cause, st))
        page.locator('[data-cell="%s"]' % key).click()
        expect(page.locator(".mx-panel-in")).to_be_visible()
        txt = page.locator(".mx-panel").inner_text()
        check("The lab can't say whether this path is open or closed." in txt, "%s %s: lead: %r" % (template, cause, txt))
        for t in titles:
            check(t in txt, "%s %s: panel missing %r: %r" % (template, cause, t, txt))
        check("undefined" not in txt and "undefined" not in page.locator(".mx-sec").inner_text(),
              "%s %s: shows undefined: %r" % (template, cause, txt))
        check(not re.search(r"\b(the|a) (policy's )?test\b", txt, re.I),
              "%s %s: a cell speaks of a test: %r" % (template, cause, txt))
        # Only the runner knows what ran out, and whether listeners changed or
        # nobody could say.
        if cause in ("out-of-time", "moved"):
            check("Synthetic reason for %s." % cause in txt, "%s %s reason: %r" % (template, cause, txt))
        page.locator('[data-cell="%s"]' % key).click()

    # An unknown state, the wrong case, and a missing cell are "not tested".
    for state in ("weird-state", "OPEN"):
        run = copy.deepcopy(base)
        c = cell_in_run(run, target)
        c["state"] = state
        c.pop("cause", None)
        c.pop("reason", None)
        show(page, template, run)
        st = page.locator('[data-cell="%s"]' % target).get_attribute("data-state")
        check(st == "untested", "%s state %r: data-state %s" % (template, state, st))
        check(st not in ("open", "closed"), "%s state %r looks %s" % (template, state, st))
        page.locator('[data-cell="%s"]' % target).click()
        expect(page.locator(".mx-panel-in")).to_be_visible()
        txt = page.locator(".mx-panel").inner_text()
        check("The lab can't say whether this path is open or closed." in txt, "%s state %r lead: %r" % (template, state, txt))
        check("undefined" not in txt, "%s state %r: undefined" % (template, state))
        check("The run doesn't say why." in txt and not re.search(r"\bthe test\b", txt),
              "%s state %r: no reason given: %r" % (template, state, txt))
        page.locator('[data-cell="%s"]' % target).click()

    run = copy.deepcopy(base)
    missing_key = "laptop>server:9000/tcp"
    run["matrix"]["cells"] = [c for c in run["matrix"]["cells"] if "%s>%s:%d/%s" % (
        c["from"], c["to"], c["port"], c["protocol"]) != missing_key]
    show(page, template, run)
    st = page.locator('[data-cell="%s"]' % missing_key).get_attribute("data-state")
    check(st == "untested", "missing cell: data-state %s" % st)
    page.locator('[data-cell="%s"]' % missing_key).click()
    expect(page.locator(".mx-panel-in")).to_be_visible()
    txt = page.locator(".mx-panel").inner_text()
    check("The run has no result for this path." in txt, "missing cell text: %r" % txt)
    check("undefined" not in txt, "missing cell shows undefined")
    page.locator('[data-cell="%s"]' % missing_key).click()

    # UDP cells (0049), beside TCP on the same port: each protocol has its own
    # column, state, rules and words.
    run = copy.deepcopy(base)
    udp = {"to": "server", "protocol": "udp", "port": 80, "probe": "udp"}
    silent = {"outcome": "timeout", "detail": "no reply to 3 datagrams in 3s: a timeout, not a refusal", "sent": 3}
    run["matrix"]["cells"] += [
        dict(udp, **{"from": "laptop", "state": "closed", "outcome": silent,
                     "control": {"from": "server", "alive": True}}),
        dict(udp, **{"from": "db", "state": "open", "outcome": {"outcome": "success", "peer": "server", "sent": 1}}),
        dict(udp, **{"from": "bobs-laptop", "state": "UNKNOWN", "cause": "target-refused", "reason": "synthetic",
                     "outcome": {"outcome": "refused"}}),
    ]
    show(page, template, run)
    head = page.locator('th[data-col="server:80/udp"] .mx-colname')
    check(head.count() == 1 and head.inner_text() == "server:80/udp", "UDP column name")
    want = dict(STARTUP_CELLS, **{"laptop>server:80/udp": "closed", "db>server:80/udp": "open",
                                  "bobs-laptop>server:80/udp": "untested", "server>server:80/udp": "self"})
    check(cell_states(page) == want, "UDP cells: %r" % cell_states(page))
    for src, wants, never in (
        ("laptop", ["laptop couldn't reach server on UDP 80. server's filter lets nothing from laptop in on UDP 80, "
                    "and server was up: it answered itself.", "No rule on the page allows it.",
                    "Other rules for laptop and server:", "TCP 80"], ["look as if they allow it", "on that port"]),
        ("db", ["db reached server on UDP 80. server answered by its own name.",
                "No rule on the page explains it."], ["Rules that allow it", "HTTP"]),
        ("bobs-laptop", ["Port unreachable came back", "lab.yaml declares a UDP listener there"], ["No rule"]),
    ):
        cell = page.locator('button[data-cell="%s>server:80/udp"]' % src)
        cell.click()
        expect(page.locator(".mx-panel-in")).to_be_visible()
        txt = page.locator(".mx-panel").inner_text()
        for t in wants:
            check(t in txt, "UDP cell from %s lacks %r: %r" % (src, t, txt))
        for t in never:
            check(t not in txt, "UDP cell from %s says %r: %r" % (src, t, txt))
        cell.click()


def evaluate_checks(page):
    res = page.evaluate("""async () => {
      const m = await import('/matrix.mjs');
      // The rules' own reading is Go's (rules.py checks the page against it).
      const opens = (rule, protocol, port) => ({rule, protocols: [protocol], first: port, last: port, spec: protocol + ':' + port});
      const view = {
        devices: [{name: 'a'}, {name: 'b'}],
        rules: [
          {id: 'grant 1', pointer: '/grants/0', src: ['*'], dst: ['*'], ports: ['tcp:80']},
          {id: 'grant 2', pointer: '/grants/1', src: ['*'], dst: ['*'], ports: ['tcp:81']},
        ],
        paths: [{from: 'a', to: 'b', ports: ['tcp:80', 'tcp:81'], rules: ['grant 1', 'grant 2']}],
        reads: [{from: 'a', to: 'b', opens: [opens('grant 1', 'tcp', 80), opens('grant 2', 'tcp', 81)]}],
      };
      const cell = (over) => Object.assign({from: 'a', to: 'b', port: 80, protocol: 'tcp', probe: 'tcp'}, over);
      const tu = m.matrixOf({devices: [{name: 'a'}, {name: 'b'}]}, {matrix: {cells: [
        {from: 'a', to: 'b', port: 53, protocol: 'tcp', probe: 'tcp', state: 'open'},
        {from: 'a', to: 'b', port: 53, protocol: 'udp', probe: 'udp', state: 'closed'},
      ]}});
      const note = (ps, causeCode = 'engine') => m.cellSays(view, cell({state: 'open'}),
        [{from: 'a', to: 'b', port: 80, causeCode, protocols: ps}]).refusedTest;
      return {
        open: m.cellSays(view, cell({state: 'open'}), []),
        openNoRule: m.cellSays(view, cell({state: 'open', port: 999}), []),
        closed: m.cellSays(view, cell({state: 'closed', control: {from: 'a', alive: true}}), []),
        closedNone: m.cellSays(view, cell({state: 'closed', port: 443}), []),
        untested: m.cellSays(view, cell({state: 'UNKNOWN', cause: 'moved'}), []),
        untestedNone: m.cellSays(view, cell({state: 'UNKNOWN', cause: 'moved', port: 999}), []),
        tcpudp: {kind: tu.kind, cols: tu.cols.map(c => c.key),
                 rows: tu.rows.map(r => [r.name, r.cells.map(c => c.state)])},
        older: {
          closed: m.cellSays(view, cell({state: 'closed', control: {from: 'c', alive: true}}), [], true).traffic,
          skipped: m.matrixOf(view, {matrix: {cells: [], skipped: 'only smoke'}}, true).text,
          norecord: m.matrixOf(view, {}, true).text,
        },
        note: {
          noteUdp: note(['udp']),
          noteTcp: note(['tcp']),
          noteBoth: note(['tcp', 'udp']),
          noteName: note(['tcp'], 'unclear-name'),
        },
      };
    }""")
    check(res["open"]["rules"]["label"] == "Rules that allow it:", "evaluate open rules label")
    check([r["id"] for r in res["open"]["rules"]["rules"]] == ["grant 1"], "evaluate open rules")
    check(res["openNoRule"]["rules"]["label"] == "No rule on the page explains it.", "evaluate open no rule")
    check(res["closed"]["rules"]["label"] == "These look as if they allow it, but the lab proved the path closed:",
          "evaluate closed covering rules")
    check(res["closed"]["traffic"].endswith("db was up: it answered a in this run.") or
          "it answered a in this run." in res["closed"]["traffic"], "evaluate closed control wording: %r" % res["closed"]["traffic"])
    check(res["closedNone"]["rules"]["label"] == "No rule on the page allows it.", "evaluate closed no rule")
    check(res["closedNone"]["otherRules"]["label"] == "Other rules for a and b:",
          "evaluate closed other rules label")
    check(len(res["closedNone"]["otherRules"]["rules"]) == 2, "evaluate closed other ports rules")
    check(res["untested"]["rules"]["label"] == "On paper these allow it. No traffic has shown it:",
          "evaluate untested rules label")
    check(res["untestedNone"]["rules"] is None, "evaluate untested without rules says nothing")
    check(res["tcpudp"]["kind"] == "table", "evaluate tcp/udp kind")
    check(res["tcpudp"]["cols"] == ["b:53/tcp", "b:53/udp"], "evaluate tcp/udp columns: %r" % res["tcpudp"]["cols"])
    rows = dict(res["tcpudp"]["rows"])
    check(rows.get("a") == ["open", "closed"] and rows.get("b") == ["self", "self"],
          "evaluate tcp/udp states: %r" % rows)
    # An older run is never "this run".
    for k, t in (("closed", "it answered c in that run."), ("skipped", "Not checked in that run (only smoke)."),
                 ("norecord", "That run didn't record which paths are open.")):
        check(t in res["older"][k] and "his run" not in res["older"][k], "older %s: %r" % (k, res["older"][k]))
    pr = res["note"]
    check(not pr["noteUdp"] and pr["noteTcp"] and pr["noteBoth"],
          "REFUSED test note matched across protocols: %r" % pr)
    check("an exact copy of the policy" in pr["noteTcp"] and "tailsuite can't tell who a name" in pr["noteName"]
          and "copy of the policy" not in pr["noteName"], "REFUSED test note for an unclear name: %r" % pr)


# baseline is the pack's section (0053), as a run on the lab has it: its paths
# go to ports lab.yaml doesn't declare, and disagree with nothing in the matrix.
def baseline(fails=False):
    path = {"from": "laptop", "to": "server", "protocol": "tcp", "probe": "tcp"}
    return {
        "fails": fails,
        "checks": [
            {"name": "baseline: admin ports", "check": "admin-ports", "labels": ["baseline-admin-ports", "source:baseline"],
             "result": "finding", "proof": "traffic", "title": "Synthetic finding on admin ports.",
             "summary": {"open": 1, "expected": 0, "closed": 1, "unknown": 0, "refused": 0},
             "paths": [dict(path, port=22, state="open", service="SSH", standIn=True),
                       dict(path, port=6379, state="closed", service="Redis", standIn=True)]},
            {"name": "baseline: wildcard sources", "check": "wildcard-sources",
             "labels": ["baseline-wildcard-sources", "source:baseline"],
             "result": "clean", "proof": "config", "title": "Synthetic clean result."},
        ],
        "summary": {"findings": 1, "clean": 1, "unknown": 0, "refused": 0, "skipped": 0},
    }


# The baseline checks beside the matrix: they change no cell and no column,
# and the matrix stays where 0054 puts it.
def baseline_checks(page, template, base, expected):
    def sections():
        return page.evaluate("""() => [...document.querySelectorAll('main > .A-sec')].map((e) =>
            ['A-sec-failed', 'mx-sec', 'A-sec-untested', 'A-sec-held', 'A-sec-baseline'].find((c) => e.classList.contains(c)))
            .filter(Boolean)""")

    for fails in (False, True):
        run = dict(copy.deepcopy(base), baseline=baseline(fails), exit=1 if fails else 0)
        show(page, template, run)
        expect(page.locator(".A-sec-baseline")).to_contain_text("Synthetic finding on admin ports.")
        check_table(page, template, expected, "with baseline checks")
        got = sections()
        check(got[0] == "mx-sec" and got[-1] == "A-sec-baseline",
              "%s: sections with a finding (fails: %s): %r" % (template, fails, got))
    if template == "startup":
        show(page, template, dict(read_run(template, "failed"), baseline=baseline(True)))
        got = sections()
        check(got == ["A-sec-failed", "mx-sec", "A-sec-untested", "A-sec-held", "A-sec-baseline"],
              "sections with a failed test and a finding: %r" % got)
        # A run of the pack alone proved paths, but none of the matrix's.
        run = dict(copy.deepcopy(base), baseline=baseline())
        run["matrix"] = {"cells": [], "skipped": "only source:baseline",
                         "skippedBy": {"flag": "only", "value": "source:baseline"}}
        show(page, template, run)
        check(page.locator(".mx-table").count() == 0, "a run of the baseline checks alone has a table")
        check("Not checked in this run (only source:baseline)." in page.locator(".mx-sec").inner_text(),
              "baseline checks alone: %r" % page.locator(".mx-sec").inner_text())
    show(page, template, base)


def color_checks(page, template):
    bad = page.evaluate("""() => {
      const css = (v) => { const e = document.createElement('i'); e.style.color = `var(${v})`;
        document.querySelector('.ui').append(e); const c = getComputedStyle(e).color; e.remove(); return c; };
      const verdict = new Set([css('--v-held'), css('--v-failed')]);
      const out = [];
      for (const e of document.querySelectorAll('.mx-cell[data-state="open"], .mx-cell[data-state="closed"], .mx-cell[data-state="open"] *, .mx-cell[data-state="closed"] *')) {
        const s = getComputedStyle(e);
        for (const v of [s.color, s.backgroundColor, s.borderTopColor, s.borderRightColor, s.borderBottomColor, s.borderLeftColor, s.fill, s.stroke]) {
          if (verdict.has(v)) out.push([e.className, v]);
        }
      }
      return out;
    }""")
    check(not bad, "%s: open/closed use a verdict color: %s" % (template, bad))


def keyboard_checks(page):
    found = None
    for _ in range(400):
        page.keyboard.press("Tab")
        key = page.evaluate("""() => { const a = document.activeElement;
          return a && a.matches && a.matches('button.mx-cell') ? a.getAttribute('data-cell') : ''; }""")
        if key:
            found = key
            break
    check(found is not None, "Tab doesn't reach a matrix cell")
    if not found:
        return
    page.keyboard.press("Enter")
    expect(page.locator(".mx-panel-in")).to_be_visible()
    check(page.evaluate("() => document.activeElement && document.activeElement.getAttribute('data-cell')") == found,
          "focus left the cell after Enter")
    check(page.locator(".mx-panel .mx-panel-h").count() == 1, "Enter didn't open the panel")
    page.keyboard.press("Enter")
    check(page.locator(".mx-panel-in").count() == 0, "Enter again didn't close the panel")
    page.keyboard.press("Space")
    check(page.locator(".mx-panel-in").count() == 1, "Space didn't open the panel")
    check(page.evaluate("() => document.activeElement && document.activeElement.getAttribute('data-cell')") == found,
          "focus left the cell after Space")
    page.keyboard.press("Space")
    check(page.locator(".mx-panel-in").count() == 0, "Space again didn't close the panel")


def layout_checks(page, template, shots_prefix=""):
    for scheme in ("light", "dark"):
        page.emulate_media(color_scheme=scheme)
        for width in (1280, 390):
            page.set_viewport_size({"width": width, "height": 800})
            wide = page.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth]")
            check(wide[0] <= wide[1], "%s: scrolls sideways at %d px %s: %s" % (template, width, scheme, wide))
            cut = page.evaluate("""() => [...document.querySelectorAll('.mx-word, .mx-colname, .mx-cap, .mx-key, .mx-text')]
                .filter(e => e.scrollWidth > e.clientWidth + 1).map(e => e.textContent)""")
            check(not cut, "%s: a word is cut off at %d px %s: %r" % (template, width, scheme, cut))
            if shots_prefix:
                page.screenshot(path="%s-%d-%s.png" % (shots_prefix, width, scheme))
    page.emulate_media(color_scheme="light")
    page.set_viewport_size({"width": 1280, "height": 800})


def extra_ports_check(page, template, base):
    run = copy.deepcopy(base)
    cells = run["matrix"]["cells"]
    for port in range(8001, 8009):
        for src in ("laptop", "bobs-laptop", "db"):
            cells.append({"from": src, "to": "server", "protocol": "tcp", "port": port,
                          "probe": "tcp", "state": "open"})
    show(page, template, run)
    check(page.locator('th[data-col="server:8008/tcp"]').count() == 1, "eight more ports: no last column")
    for scheme in ("light", "dark"):
        page.emulate_media(color_scheme=scheme)
        for width in (1280, 390):
            page.set_viewport_size({"width": width, "height": 800})
            wide = page.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth]")
            check(wide[0] <= wide[1], "extra ports: scrolls sideways at %d px %s" % (width, scheme))
            page.evaluate("""() => {
              if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
              const sc = document.querySelector('.mx-scroll');
              sc.scrollLeft = sc.scrollWidth;
              const el = document.querySelector('button[data-cell="laptop>server:80/tcp"]');
              el.focus();
            }""")
            page.wait_for_timeout(50)
            res = page.evaluate("""() => {
              const el = document.activeElement;
              const th = document.querySelector('.mx-table thead .mx-dev');
              if (!el || !th) return {ok: false};
              const a = el.getBoundingClientRect(), b = th.getBoundingClientRect();
              return {ok: true, key: el.getAttribute('data-cell'), left: a.left, right: b.right};
            }""")
            check(res.get("key") == "laptop>server:80/tcp", "extra ports: focus: %r" % res)
            check(res.get("left", 0) >= res.get("right", 0) - 1.5,
                  "extra ports: focused cell behind the device column at %d px %s: %r" % (width, scheme, res))
    page.emulate_media(color_scheme="light")
    page.set_viewport_size({"width": 1280, "height": 800})


with sync_playwright() as p:
    browser = p.chromium.launch()
    for template in ("startup", "wide-open"):
        main_link, fresh_link = LINKS[template]
        origin = urlparse(main_link)
        base = read_run(template, "run")
        expected = STARTUP_CELLS if template == "startup" else WIDE_CELLS

        # The fresh server: no run yet, first run in progress, stopped, failed.
        fctx = browser.new_context(color_scheme="light", viewport={"width": 1280, "height": 800})
        fpage = fctx.new_page()
        forigin = urlparse(fresh_link)
        fexternal, ferrors = [], []
        fpage.on("request", lambda r: fexternal.append(r.url) if urlparse(r.url).netloc != forigin.netloc else None)
        fpage.on("console", lambda m: ferrors.append(m.text) if m.type == "error" else None)
        fpage.on("pageerror", lambda e: ferrors.append(str(e)))
        fpage.goto(fresh_link)
        fresh_checks(fpage, template)
        check(not fexternal, "%s fresh: requests outside the UI: %s" % (template, fexternal))
        check(not ferrors, "%s fresh: console errors: %s" % (template, ferrors))
        fctx.close()

        ctx = browser.new_context(color_scheme="light", viewport={"width": 1280, "height": 800})
        page = ctx.new_page()
        external, errors = [], []
        page.on("request", lambda r: external.append(r.url) if urlparse(r.url).netloc != origin.netloc else None)
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(main_link)
        expect(page.locator(".A-head h1")).to_have_text("Nothing has run yet.")
        check(page.locator(".mx-table").count() == 0, "%s: a table before any run" % template)
        check("Not checked yet. A run of all the tests checks every path at the end."
              in page.locator(".mx-sec").inner_text(), "%s: before a run text" % template)

        show(page, template, base)
        check_table(page, template, expected, "run")
        check("What can reach what" in (page.locator(".mx-sec h2").text_content() or ""),
              "%s: section title" % template)
        check(page.locator(".mx-sec .mx-note").count() == 0, "%s: a label on a current run" % template)
        check(page.locator('button[data-cell="laptop>server:80/tcp"]').get_attribute("aria-label")
              == "laptop to server on TCP 80: open", "%s: aria-label" % template)
        if shots:
            page.screenshot(path="%s/matrix-%s-base.png" % (shots, template))

        # Changing one cell's state in the results file changes only that cell.
        changed = copy.deepcopy(base)
        tgt = cell_in_run(changed, "laptop>server:80/tcp")
        tgt["state"] = "closed"
        show(page, template, changed)
        want = dict(expected)
        want["laptop>server:80/tcp"] = "closed"
        check(cell_states(page) == want, "%s: changing one cell changed others: %r" % (template, cell_states(page)))
        check("closed" in page.locator('[data-cell="laptop>server:80/tcp"]').inner_text(),
              "%s: changed cell's word" % template)
        show(page, template, base)

        # Each way the section shows no table, and the one-test run that
        # never keeps the last full table.
        if template == "startup":
            for flag, by, skipped, prove in (
                ("test", {"flag": "test", "value": "engineers reach the web tier"},
                 "test engineers reach the web tier", "Run the tests to check every path."),
                ("run", {"flag": "run", "value": "web"}, "--run web",
                 "Run without that filter, or under another profile."),
                ("only", {"flag": "only", "value": "smoke"}, "only smoke",
                 "Run without that filter, or under another profile."),
            ):
                run = copy.deepcopy(base)
                run["matrix"] = {"cells": [], "skipped": skipped, "skippedBy": by}
                show(page, template, run)
                check(page.locator(".mx-table").count() == 0, "skipped %s: kept the table" % flag)
                txt = page.locator(".mx-sec").inner_text()
                check("Not checked in this run (%s)" % skipped in txt, "skipped %s text: %r" % (flag, txt))
                check("A run of chosen tests leaves this out." in txt, "skipped %s leave text" % flag)
                check(prove in txt, "skipped %s prove text: %r" % (flag, txt))
            show(page, template, base)
            check(page.locator(".mx-table").count() == 1, "restoring the run didn't bring the table back")
            show(page, template, read_run(template, "one"))
            check(page.locator(".mx-table").count() == 0, "a one-test run kept the last table")
            check("Not checked in this run (test engineers reach the web tier)." in page.locator(".mx-sec").inner_text(),
                  "one-test run text: %r" % page.locator(".mx-sec").inner_text())
            run = copy.deepcopy(base)
            run.pop("matrix", None)
            show(page, template, run)
            check(page.locator(".mx-table").count() == 0, "no matrix key: has table")
            check("This run didn't record which paths are open." in page.locator(".mx-sec").inner_text(),
                  "no matrix key text")
            run = copy.deepcopy(base)
            run["matrix"] = {"cells": []}
            show(page, template, run)
            check(page.locator(".mx-table").count() == 0, "no cells: has table")
            check("No path to check: that takes two devices, and a listen: entry or ssh: true in lab.yaml."
                  in page.locator(".mx-sec").inner_text(), "no cells text")
            check(
                "No path to check: that takes two devices, and a listen: entry or ssh: true in lab.yaml."
                in page.locator(".mx-sec").inner_text(), "no cells text")
            run = copy.deepcopy(base)
        for tpl_run in ("refused",):
            run = read_run(template, tpl_run)
            show(page, template, run)
            check(page.locator(".mx-table").count() == 1, "%s: %s has no table" % (template, tpl_run))
            states = cell_states(page)
            check(all(v in ("untested", "self") for v in states.values()),
                  "%s: %s has an open or closed cell: %r" % (template, tpl_run, states))
            page.locator('button[data-cell="laptop>server:80/tcp"]').click()
            expect(page.locator(".mx-panel-in")).to_be_visible()
            txt = page.locator(".mx-panel").inner_text()
            check("This project can't be stood in for" in txt, "%s: tofu cause: %r" % (template, txt))
            page.locator('button[data-cell="laptop>server:80/tcp"]').click()
            tofu_checks(page, template, run)
        show(page, template, base)

        if template == "startup":
            picking_checks(page, template, base)
            # The picked cell stays picked across new results and shows the new one.
            changed = copy.deepcopy(base)
            cell_in_run(changed, "laptop>server:80/tcp")["state"] = "closed"
            show(page, template, changed)
            check(page.locator('button[data-cell="laptop>server:80/tcp"]').get_attribute("aria-pressed") == "true",
                  "a picked cell lost its pick on new results")
            txt = page.locator(".mx-panel").inner_text()
            check("laptop couldn't reach server on TCP 80." in txt, "a picked cell didn't show the new result: %r" % txt)
            show(page, template, base)
            check("laptop reached server" in page.locator(".mx-panel").inner_text(),
                  "a picked cell didn't show the restored result")
            page.locator('button[data-cell="laptop>server:80/tcp"]').click()
            check(page.locator(".mx-panel-in").count() == 0, "closing the picked cell")
            cause_checks(page, template, base)
            # Back to the base run for the rest.
            show(page, template, base)
            # A failed test still leads, and the table comes before "Couldn't be tested here".
            show(page, template, read_run(template, "failed"))
            check(page.locator(".A-head h1.is-failed").count() == 1, "failed run: no red h1")
            tops = page.evaluate("""() => {
                const top = (sel) => { const e = document.querySelector(sel); return e ? e.getBoundingClientRect().top : null; };
                return {h1: top('.A-head h1.is-failed'), failed: top('.A-sec-failed'), mx: top('.mx-sec'),
                        untested: top('.A-sec-untested')};
            }""")
            check(tops["h1"] is not None and tops["failed"] is not None and tops["mx"] is not None,
                  "failed run: missing pieces: %r" % tops)
            if tops["h1"] is not None and tops["failed"] is not None and tops["mx"] is not None:
                check(tops["h1"] < tops["mx"] and tops["failed"] < tops["mx"],
                      "failed test doesn't lead the table: %r" % tops)
                if tops["untested"] is not None:
                    check(tops["mx"] < tops["untested"], "table isn't before Couldn't be tested here: %r" % tops)
            show(page, template, base)
            check(page.locator(".A-sec-failed").count() == 0, "base run has a failed section")
            # With no failure the table comes before "Couldn't be tested here".
            order = page.evaluate("""() => {
                const a = document.querySelector('.mx-sec'), b = document.querySelector('.A-sec-untested');
                return a && b ? a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING : 0;
            }""")
            check(order != 0, "the table isn't before Couldn't be tested here")
        else:
            # A picked cell on the all-open template.
            page.locator('button[data-cell="laptop>server:80/tcp"]').click()
            expect(page.locator(".mx-panel-in")).to_be_visible()
            txt = page.locator(".mx-panel").inner_text()
            check("laptop reached server on TCP 80, over HTTP. server answered by its own name." in txt,
                  "wide-open open evidence: %r" % txt)
            check("Rules that allow it:" in txt and "grant 1" in txt, "wide-open rules: %r" % txt)
            page.locator('button[data-cell="laptop>server:80/tcp"]').click()

        baseline_checks(page, template, base, expected)
        color_checks(page, template)
        if template == "startup":
            # Keyboard checks start from a known place: reload with base run.
            page.reload()
            expect(page.locator(".state")).to_contain_text("results", timeout=10000)
            expect(page.locator(".mx-table")).to_have_count(1, timeout=10000)
            keyboard_checks(page)
        evaluate_checks(page)
        layout_checks(page, template,
                      ("%s/matrix-%s" % (shots, template)) if shots else "")
        if template == "startup":
            extra_ports_check(page, template, base)
            show(page, template, base)
            if shots:
                page.locator('button[data-cell="laptop>server:80/tcp"]').click()
                page.emulate_media(color_scheme="light")
                page.set_viewport_size({"width": 1280, "height": 800})
                page.screenshot(path="%s/matrix-startup-panel.png" % shots)
                page.locator('button[data-cell="laptop>server:80/tcp"]').click()

        # A run on, stopped or failed with an older result keeps the table, labelled.
        show(page, template, base)
        page.locator(".A-run .run-btn").click()
        expect(page.locator(".A-run .run-btn")).to_have_text("Stop", timeout=5000)
        expect(page.locator(".mx-sec .mx-note")).to_contain_text("From the run before this one", timeout=5000)
        check(page.locator(".mx-table").count() == 1, "%s: no older table while running" % template)
        page.locator(".A-run .run-btn").click()
        expect(page.locator(".run-stopped")).to_contain_text("Stopped.", timeout=10000)
        expect(page.locator(".A-run .run-btn")).to_have_text("Run the tests", timeout=10000)
        expect(page.locator(".mx-sec .mx-note")).to_contain_text("From the run before this one")
        check(page.locator(".mx-table").count() == 1, "%s: no older table after stop" % template)
        page.locator(".A-run .run-btn").click()
        expect(page.locator(".A-run .run-btn")).to_have_text("Stop", timeout=5000)
        write_ctl(template, "fail", "synthetic failure")
        expect(page.locator(".run-failed")).to_contain_text("synthetic failure", timeout=10000)
        expect(page.locator(".A-run .run-btn")).to_have_text("Run the tests", timeout=10000)
        clear_ctl(template, "fail")
        expect(page.locator(".mx-sec .mx-note")).to_contain_text("From the run before this one")
        check(page.locator(".mx-table").count() == 1, "%s: no older table after failure" % template)

        # The same words for a run that left the matrix out.
        if template == "startup":
            show(page, template, read_run(template, "one"))
            page.locator(".A-run .run-btn").click()
            # The failed run before this one shows the same note, so wait for Stop too: a
            # click before that starts a run a second time.
            expect(page.locator(".A-run .run-btn")).to_have_text("Stop", timeout=5000)
            expect(page.locator(".mx-sec")).to_contain_text("Not checked in that run", timeout=5000)
            page.locator(".A-run .run-btn").click()
            expect(page.locator(".A-run .run-btn")).to_have_text("Run the tests", timeout=10000)
            check("this run" not in page.locator(".mx-sec").inner_text(), "a stopped run's older result is this run")
            show(page, template, base)

        # The page loses its connection: the table stays, labelled.
        write_ctl(template, "close", "close")
        expect(page.locator(".mx-sec")).to_contain_text(
            "The page is disconnected, so this may be out of date", timeout=10000)
        check(page.locator(".mx-table").count() == 1, "%s: no table when disconnected" % template)

        check(not external, "%s: requests outside the UI: %s" % (template, external))
        check(not errors, "%s: console errors: %s" % (template, errors))
        ctx.close()
    browser.close()

if failures:
    print("FAIL:", *failures, sep="\n  ")
    sys.exit(1)
print("ok")
