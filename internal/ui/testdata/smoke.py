# The UI's Playwright smoke test (#11, #93). smoke_test.go runs it in the
# pinned Playwright image, against a server it started, as:
#   python3 smoke.py <link> <a second link> <no-profile link> <results file> [screenshots folder]
# Synthetic data only.
import copy
import json
import os
import sys
import time
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright

link, link2, link3, results = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
shots = sys.argv[5] if len(sys.argv) > 5 else ""  # a folder for screenshots, to look at by hand
origin = urlparse(link)
failures = []

IPSET = ("headscale refuses ip-sets: rule /grants/2 names ipset:office; headscale's copy of the "
         "policy leaves out /grants/2 (ip-sets): it names an IP set (ipset:office), which headscale "
         "has no section for")
REFUSALS = [
    {"engine": "headscale", "capability": "ip-sets", "rule": "/grants/2"},
    {"engine": "headscale", "capability": "ip-sets", "rule": "/grants/2", "change": "leaves out"},
]


def no_udp(device, port):
    return ("nothing listens on %s UDP %d in the lab; add `{ udp: %d }` to devices.%s.listen, or give the "
            "policy's test `\"proto\": \"tcp\"` if only TCP matters" % (device, port, port, device))


NOREPLY = "no reply to 3 datagrams in 3s: a timeout, not a refusal"
NOROUTE = "no route: the policy gives the two devices no path, so they aren't peers"

A = "engineers reach the web tier"
B = "laptops can't reach the database"
C = "the web tier reaches the database"
D = "the web tier's admin port is closed to engineers"
E = "policy tests[0]: alice@example.com → tag:prod:80"
F = "policy tests[0]: alice@example.com → tag:db:5432"
G = "policy tests[1]: carol@example.com → tag:prod:80"
H = "the server can't reach the laptop on TCP 443"
U = "the server can't reach the laptop on UDP 443"
P = "laptops can't ping the database"

# The reverse test H is planned in the view but omitted from this run, so
# its row carries "not in the last run" and the map still has its cycle.
RUN = {
    "engine": "headscale", "version": "headscale 0.29.5", "profile": "pr", "strict": False,
    "tests": [
        {"name": A, "source": "tests", "where": "tests/startup.yaml:4", "labels": ["source:tests", "probe:http"],
         "expect": "allow", "port": 80, "from": "group:eng", "to": "tag:prod", "protocols": ["tcp"],
         "result": "REFUSED", "reason": "bobs-laptop → server: " + IPSET,
         "pairs": [
             {"from": "bobs-laptop", "to": "server", "probe": "http", "result": "REFUSED", "cause": "engine",
              "reason": IPSET, "refusals": REFUSALS},
             {"from": "laptop", "to": "server", "probe": "http", "result": "PASS", "cause": "halves",
              "halves": [{"protocol": "tcp", "saw": "reached"}]},
         ]},
        {"name": B, "source": "tests", "where": "tests/startup.yaml:11", "labels": ["source:tests", "probe:tcp"],
         "expect": "deny", "port": 5432, "from": "laptop", "to": "db", "protocols": ["tcp"],
         "result": "FAIL", "reason": "expected deny, and the traffic got through over TCP",
         "pairs": [
             {"from": "laptop", "to": "db", "probe": "tcp", "result": "FAIL", "cause": "halves",
              "reason": "expected deny, and the traffic got through over TCP",
              "halves": [{"protocol": "tcp", "saw": "reached"}]},
         ]},
        {"name": C, "source": "tests", "where": "tests/startup.yaml:17", "labels": ["source:tests", "probe:tcp", "slow"],
         "expect": "allow", "port": 5432, "from": "server", "to": "db", "protocols": ["tcp"],
         "skipped": "skip slow", "skippedBy": {"flag": "skip", "value": "slow"}},
        {"name": D, "source": "tests", "where": "tests/startup.yaml:24", "labels": ["source:tests", "probe:tcp"],
         "expect": "deny", "port": 9000, "from": "group:eng", "to": "server", "protocols": ["tcp"],
         "result": "REFUSED", "reason": "bobs-laptop → server: " + IPSET,
         "pairs": [
             {"from": "bobs-laptop", "to": "server", "probe": "tcp", "result": "REFUSED", "cause": "engine",
              "reason": IPSET, "refusals": REFUSALS},
             {"from": "laptop", "to": "server", "probe": "tcp", "result": "PASS", "cause": "halves",
              "halves": [{"protocol": "tcp", "saw": "blocked", "reason": NOROUTE,
                          "control": {"from": "server", "alive": True}}]},
         ]},
        {"name": E, "source": "policy", "where": "/tests/0/accept/0", "labels": ["source:policy", "probe:http"],
         "expect": "allow", "port": 80, "from": "alice@example.com", "to": "tag:prod",
         "protocols": ["tcp", "udp"], "result": "PASS",
         "pairs": [
             {"from": "laptop", "to": "server", "probe": "http", "result": "PASS", "cause": "halves",
              "halves": [{"protocol": "tcp", "probe": "http", "saw": "reached"},
                         {"protocol": "udp", "saw": "unknown", "cause": "no-listener",
                          "reason": no_udp("server", 80)}]},
         ]},
        {"name": F, "source": "policy", "where": "/tests/0/deny/0", "labels": ["source:policy", "probe:tcp"],
         "expect": "deny", "port": 5432, "from": "alice@example.com", "to": "tag:db",
         "protocols": ["tcp", "udp"], "result": "UNKNOWN", "reason": "tcp: " + NOROUTE + "; udp: " + no_udp("db", 5432),
         "pairs": [
             {"from": "laptop", "to": "db", "probe": "tcp", "result": "UNKNOWN", "cause": "halves",
              "reason": "tcp: " + NOROUTE + "; udp: " + no_udp("db", 5432),
              "halves": [{"protocol": "tcp", "saw": "blocked", "reason": NOROUTE,
                          "control": {"from": "server", "alive": True}},
                         {"protocol": "udp", "saw": "unknown", "cause": "no-listener",
                          "reason": no_udp("db", 5432)}]},
         ]},
        {"name": G, "source": "policy", "where": "/tests/1/accept/0", "labels": ["source:policy"],
         "expect": "allow", "port": 80, "from": "carol@example.com", "to": "tag:prod",
         "protocols": ["tcp", "udp"], "result": "UNKNOWN", "cause": "unresolved", "identity": "no-device",
         "reason": "from carol@example.com: matches no device in the lab"},
        {"name": U, "source": "tests", "where": "tests/startup.yaml:39", "labels": ["source:tests", "probe:udp"],
         "expect": "deny", "port": 443, "from": "server", "to": "laptop", "protocols": ["udp"], "result": "PASS",
         "pairs": [
             {"from": "server", "to": "laptop", "probe": "udp", "result": "PASS", "cause": "halves",
              "halves": [{"protocol": "udp", "probe": "udp", "saw": "blocked", "reason": NOREPLY,
                          "control": {"from": "laptop", "alive": True}}]},
         ]},
        {"name": P, "source": "tests", "where": "tests/startup.yaml:46", "labels": ["source:tests", "probe:icmp"],
         "expect": "deny", "from": "laptop", "to": "db", "protocols": ["icmp"], "result": "PASS",
         "pairs": [
             {"from": "laptop", "to": "db", "probe": "icmp", "result": "PASS", "cause": "halves",
              "halves": [{"protocol": "icmp", "probe": "icmp", "saw": "blocked", "reason": NOROUTE,
                          "control": {"from": "server", "alive": True}}]},
         ]},
    ],
    "summary": {"pass": 3, "fail": 1, "unknown": 2, "refused": 2, "skipped": 1}, "exit": 1,
}


# The baseline pack's section (decision 0053): the run's own sentences.
BASE_TITLES = {
    "admin-ports": "The policy lets devices through on 84 of the 84 paths to an admin port. Your tests expect 1 of them.",
    "wildcard-sources": "No grant or accepting acl has * or autogroup:danger-all as a source. One can still cover every device another way, such as by an address range, and so can several together.",
    "funnel": "No nodeAttrs entry allows Funnel.",
}
RUN["baseline"] = {
    "fails": False,
    "checks": [
        {"name": "baseline: admin ports", "check": "admin-ports", "labels": ["baseline-admin-ports", "source:baseline"],
         "result": "finding", "proof": "traffic", "title": BASE_TITLES["admin-ports"],
         "summary": {"open": 84, "expected": 1, "closed": 0, "unknown": 0, "refused": 0}},
        {"name": "baseline: wildcard sources", "check": "wildcard-sources",
         "labels": ["baseline-wildcard-sources", "source:baseline"],
         "result": "clean", "proof": "config", "title": BASE_TITLES["wildcard-sources"]},
        {"name": "baseline: Funnel", "check": "funnel", "labels": ["baseline-funnel", "source:baseline"],
         "skipped": "skip baseline-funnel", "skippedBy": {"flag": "skip", "value": "baseline-funnel"}},
    ],
    "summary": {"findings": 1, "clean": 1, "unknown": 0, "refused": 0, "skipped": 1},
}


# Page run fixtures (decision 0038).
ONE_TEST = "laptops can't reach the database"
RUN_PAGE = copy.deepcopy(RUN)
_b = next(t for t in RUN_PAGE["tests"] if t["name"] == B)
_b["result"] = "PASS"
_b["reason"] = ""
_b["pairs"][0].update({
    "result": "PASS", "reason": "",
    "halves": [{"protocol": "tcp", "saw": "blocked", "reason": NOROUTE,
                "control": {"from": "server", "alive": True}}],
})
RUN_PAGE["summary"]["pass"] = 4
RUN_PAGE["summary"]["fail"] = 0
RUN_PAGE["exit"] = 0
RUN_PAGE.pop("baseline")  # as a run saved by an older version
RUN_PAGE["warnings"] = ['skip "slwo" matches no test']

ONE = copy.deepcopy(RUN)
ONE["profile"] = "pr"
ONE["strict"] = False
for _c in ONE["baseline"]["checks"]:
    for _k in ("result", "proof", "title", "summary"):
        _c.pop(_k, None)
    _c["skipped"] = "test " + ONE_TEST
    _c["skippedBy"] = {"flag": "test", "value": ONE_TEST}
ONE["exit"] = 0
ONE["warnings"] = []
for _t in ONE["tests"]:
    if _t["name"] == ONE_TEST:
        _t["result"] = "PASS"
        _t["reason"] = ""
        _t["pairs"] = [{
            "from": "laptop", "to": "db", "probe": "tcp", "result": "PASS", "cause": "halves",
            "halves": [{"protocol": "tcp", "saw": "blocked", "reason": NOROUTE,
                        "control": {"from": "server", "alive": True}}],
        }]
    else:
        _t.pop("result", None)
        _t.pop("reason", None)
        _t.pop("pairs", None)
        _t["skipped"] = "test " + ONE_TEST
        _t["skippedBy"] = {"flag": "test", "value": ONE_TEST}
ONE["tests"].append({
    "name": H, "source": "tests", "where": "tests/startup.yaml:32",
    "labels": ["source:tests", "probe:tcp"], "expect": "deny", "port": 443,
    "from": "server", "to": "laptop", "protocols": ["tcp"],
    "skipped": "test " + ONE_TEST, "skippedBy": {"flag": "test", "value": ONE_TEST},
})
ONE["summary"] = {"pass": 1, "fail": 0, "unknown": 0, "refused": 0, "skipped": 9}

CTL = os.path.join(os.path.dirname(results), "ctl")


def write_ctl(name, text):
    path = os.path.join(CTL, name)
    with open(path + ".tmp", "w") as f:
        f.write(text)
    os.replace(path + ".tmp", path)


def check(cond, what):
    if not cond:
        failures.append(what)


def click_line(page, key):
    """Click the middle of a line, found by its data-line key."""
    sel = '.line[data-line="%s"] .line-way' % key
    page.locator(sel).scroll_into_view_if_needed()
    at = page.evaluate("""sel => {
        const el = document.querySelector(sel);
        if (!el) return null;
        const p = el.getPointAtLength(el.getTotalLength() / 2);
        const q = new DOMPoint(p.x, p.y).matrixTransform(el.getScreenCTM());
        return {x: q.x, y: q.y};
    }""", sel)
    if at is None:
        failures.append("no line on the map for %s" % key)
        return
    page.mouse.click(at["x"], at["y"])


with sync_playwright() as p:
    browser = p.chromium.launch()
    ctx = browser.new_context(color_scheme="light", viewport={"width": 1280, "height": 800})
    page = ctx.new_page()
    external, errors = [], []
    run_posts, run_dels = [], []

    def on_request(r):
        u = urlparse(r.url)
        if u.netloc != origin.netloc:
            external.append(r.url)
        if u.path == "/api/run":
            entry = {"method": r.method, "body": r.post_data or ""}
            (run_posts if r.method == "POST" else run_dels).append(entry)

    page.on("request", on_request)
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(link)
    expect(page.locator(".state")).to_contain_text("lab up, no run yet")
    check("#" not in page.url, "the secret stayed in the address bar")
    expect(page.locator(".A-head h1")).to_have_text("Nothing has run yet.")
    expect(page.locator(".state")).not_to_contain_text("Connecting")
    # Every intent is said in a plain sentence, before any traffic.
    sentences = [
        "laptop should not connect to db on TCP 5432",
        "laptop should connect to server on TCP 80",
        "server should connect to db on TCP 5432",
        "laptop should not connect to server on TCP 9000",
        "laptop should connect to server on port 80 (TCP and UDP)",
        "laptop should not connect to db on port 5432 (TCP and UDP)",
        "carol@example.com should connect to tag:prod on port 80 (TCP and UDP)",
        "server should not connect to laptop on TCP 443",
        "server should not connect to laptop on UDP 443",
        "laptop should not ping db",
    ]
    body = page.locator(".ui").inner_text()
    for s in sentences:
        check(s in body, "before a run, missing sentence %r" % s)
    # The policy's rules are listed in words, with comments and the
    # entries the map can't draw, and undrawn rules are in the no-test pile.
    rules_text = page.locator(".A-sec-rules").inner_text()
    for w in ("grant 1", "Engineers reach the web tier over HTTP.",
              "group:eng can reach tag:prod on TCP 80.",
              "can't tell: which lab devices ipset:office names"):
        check(w.lower() in rules_text.lower(), "the policy's rules list lacks %r" % w)
    notest_text = page.locator(".A-sec-notest").inner_text().lower()
    check("grant 3" in notest_text and "can't tell: which lab devices ipset:office names" in notest_text,
          "the no-test pile lacks an undrawn rule and its note")
    # A deny row never names an allow rule.
    for deny_test in (B, D, F, H, U, P):
        for src in page.locator('.row[data-test="%s"] .src' % deny_test).all_inner_texts():
            check("grant 1" not in src and "grant 3" not in src,
                  "a deny row names an allow rule: %r" % src)
    # A rule in the list filters and lights its allow lines only: grant 1 is
    # tcp:80 on group:eng -> tag:prod, so the 2 test-A rows and test E's row
    # match, not the deny rows for port 9000. Undrawn rules follow the pick.
    page.locator('.rule-btn[data-rule="grant 1"]').click()
    expect(page.locator(".A-pick")).to_contain_text("Showing 3 intents")
    expect(page.locator(".A-pick")).to_contain_text("grant 1")
    expect(page.locator(".row")).to_have_count(3)
    expect(page.locator('.row[data-test="%s"]' % D)).to_have_count(0)
    expect(page.locator('.line.on[data-from="laptop"][data-to="server"][data-deny="false"]')).to_have_count(1)
    check(page.locator('.line.on[data-deny="true"]').count() == 0, "picking a rule lit a deny wall")
    check(not page.locator('.line[data-line="laptop>server>not"]').evaluate("el => el.classList.contains('on')"),
          "picking a rule lit the deny wall")
    check(page.locator(".A-sec-notest").count() == 0, "picking a rule still showed the undrawn rule")
    page.locator(".A-pick button").click()
    expect(page.locator(".row")).to_have_count(12)
    expect(page.locator(".A-sec-notest")).to_contain_text("grant 3")
    # Before any run every line is dotted grey, and every chip idle.
    check(page.locator(".line.tone-idle").count() >= 6, "before a run the lines aren't grey")
    check(page.locator(".line.tone-held, .line.tone-failed, .line.tone-untested").count() == 0,
          "a line already has a verdict before a run")
    check(page.locator(".chip.tone-held, .chip.tone-failed, .chip.tone-untested").count() == 0,
          "a chip already has a verdict before a run")
    # A waiting ghost is dotted grey, not dashed amber.
    ghost_style = page.evaluate("""() => {
        const g = document.querySelector('.ghost.ghost-waiting');
        if (!g) return null;
        const s = getComputedStyle(g);
        return {style: s.borderTopStyle, color: s.borderTopColor};
    }""")
    check(ghost_style is not None and ghost_style["style"] == "dotted",
          "a waiting ghost isn't dotted: %s" % ghost_style)
    check(ghost_style is not None and ghost_style["color"] == "rgb(83, 91, 99)",
          "a waiting ghost isn't grey: %s" % ghost_style)
    page.screenshot(path=(shots + "/before-run.png")) if shots else None

    with open(results, "w") as f:
        json.dump(RUN, f)
    expect(page.locator(".A-head h1")).to_have_text("1 intent failed.", timeout=10000)
    expect(page.locator(".state")).to_contain_text("results")
    expect(page.locator(".row")).to_have_count(12)
    # The baseline checks come after the user's intents, count in no tally,
    # and carry no verdict's color.
    base = page.locator(".A-sec-baseline")
    expect(base).to_contain_text("A finding doesn't fail the run.")
    for key, tag, config, says in (
            ("admin-ports", "finding", False, BASE_TITLES["admin-ports"]),
            ("wildcard-sources", "clean", True, BASE_TITLES["wildcard-sources"]),
            ("funnel", "skipped", False, "Left out of this run (skip baseline-funnel).")):
        li = base.locator('li[data-check="%s"]' % key)
        expect(li.locator(".base-tag")).to_have_text(tag)
        expect(li.locator(".base-t")).to_have_text(says)
        check(("read from the policy file" in li.inner_text()) == config, "%s: says the wrong thing of its proof" % key)
    tags = base.locator(".base-tag").evaluate_all("els => [...new Set(els.map(e => getComputedStyle(e).color))]")
    check(tags == ["rgb(83, 91, 99)"], "the baseline tags aren't grey: %s" % tags)
    check(base.evaluate("e => { const rows = [...document.querySelectorAll('.row')].at(-1);"
                        " return !!(rows.compareDocumentPosition(e) & Node.DOCUMENT_POSITION_FOLLOWING); }"),
          "the baseline checks aren't below the intents")
    # The tally counts the same intents the map's chips do, ghosts included.
    tally_total = page.evaluate("""() => [...document.querySelectorAll('.A-tally .seg-n')]
        .reduce((s, e) => s + Number(e.textContent), 0)""")
    chip_total = page.evaluate("""() => [...document.querySelectorAll('[data-chip-count]')]
        .reduce((s, e) => s + Number(e.getAttribute('data-chip-count')), 0)""")
    check(tally_total == 12, "tally total is %s, want 12" % tally_total)
    check(chip_total == tally_total, "chip total %s doesn't equal tally total %s" % (chip_total, tally_total))
    check(page.locator(".seg-failed .seg-n").inner_text() == "1", "the failed tally isn't 1")
    text = page.locator(".ui").inner_text()
    for w in sentences:
        check(w in text, "after the run, missing sentence %r" % w)
    for w in ("The block failed", "The block held", "The allow held"):
        check(w in text, "missing verdict words %r" % w)
    for w in ("PASS", "FAIL", "UNKNOWN", "REFUSED"):
        check(any(w == t.strip() for t in page.locator(".row .cli").all_inner_texts()),
              "missing small %s tag on a row" % w)
    # Small outcome tags are keyboard focusable and explain themselves on
    # hover and focus.
    pass_tag = page.locator('.row .cli[tabindex="0"]').filter(has_text="PASS").first
    check(pass_tag.get_attribute("tabindex") == "0", "PASS tag isn't focusable")
    expect(pass_tag).to_have_attribute("aria-label", "PASS: " + "Passed: the traffic did what the test expects, whether that's getting through, being blocked or being asked for a check.")
    pass_tag.scroll_into_view_if_needed()
    pass_tag.hover()
    pass_tip = pass_tag.locator("xpath=following-sibling::*[contains(@class,'tip')]")
    expect(pass_tip).to_be_visible()
    expect(pass_tip).to_contain_text("Passed: the traffic did what the test expects")
    page.mouse.move(2, 2)
    expect(pass_tip).to_be_hidden()
    pass_tag.focus()
    expect(pass_tip).to_be_visible()
    expect(pass_tag).to_be_focused()
    page.evaluate("document.activeElement && document.activeElement.blur()")
    # The legend's tags explain UNKNOWN, REFUSED and skipped too.
    legend_text = page.locator(".legend:visible").first.inner_text()
    for w in ("couldn't set it up", "can't do it or a name in it isn't clear", "filter left it out"):
        check(w in legend_text, "legend lacks tag explanation %r" % w)
    # A held deny carries its positive control, over its own protocol; the
    # held allow says UDP wasn't probed.
    held_deny = page.locator('.row[data-test="%s"][data-from="laptop"][data-to="server"]' % D)
    expect(held_deny).to_contain_text("The block held.")
    expect(held_deny).to_contain_text("server was up (it answered itself)")
    held_allow = page.locator('.row[data-test="%s"][data-from="laptop"][data-to="server"]' % E)
    expect(held_allow).to_contain_text("The allow held.")
    expect(held_allow).to_contain_text("laptop connected to server over HTTP on TCP 80. "
                                       "UDP wasn't probed: nothing listens for it in the lab.")
    expect(page.locator('.row[data-test="%s"]' % U)).to_contain_text(
        "server couldn't connect to laptop on UDP 443. laptop was up (it answered itself), so the block is real.")
    expect(page.locator('.row[data-test="%s"]' % P)).to_contain_text(
        "laptop couldn't ping db. db was up (it answered server's ping), so the block is real.")
    for port in ("ping", "UDP 443", "443"):
        expect(page.locator('.chip[data-port="%s"]' % port)).to_have_count(1)
    failed = page.locator('.row[data-test="%s"]' % B)
    expect(failed).to_contain_text("The block failed.")
    expect(failed).to_contain_text("laptop connected to db on TCP 5432")
    # The piles: failed, couldn't be tested (grouped by cause), held, policy only.
    udp = page.locator(".A-group").filter(has_text="Nothing listens on db's UDP 5432 in the lab")
    expect(udp).to_have_count(1)
    expect(udp).to_contain_text("The test covers TCP and UDP.")
    expect(udp).to_contain_text("so UDP wasn't probed")
    expect(udp).to_contain_text('Add { udp: 5432 } to devices.db.listen in lab.yaml, or give the policy\'s test '
                                '"proto": "tcp" if only TCP matters.')
    # The half that was read is said on the row, and is never a verdict.
    expect(udp.locator(".row")).to_contain_text(
        "Couldn't be tested here. On TCP, laptop was blocked (db was up: it answered server).")
    eng = page.locator(".A-group").filter(has_text="headscale can't copy grant 3")
    expect(eng).to_have_count(1)
    expect(eng).to_contain_text("an IP set")
    expect(eng).to_contain_text("2 intents")
    skip = page.locator(".A-group").filter(has_text="Left out of this run")
    expect(skip).to_contain_text("skipped")
    expect(skip).to_contain_text("labelled slow (the pr profile)")
    nodev = page.locator(".A-group").filter(has_text="No device for carol@example.com in this lab")
    expect(nodev).to_contain_text("Add a device for carol@example.com to lab.yaml")
    notrun = page.locator(".A-group").filter(has_text="Not in the last run")
    expect(notrun).to_contain_text(H)
    hrow = page.locator('.row[data-test="%s"]' % H)
    expect(hrow).to_contain_text("not in the last run")
    hrow.locator("summary").click()
    expect(hrow).to_contain_text("The laptop's admin port is for Alice only.")

    # Map: shape is the intent, tone is the verdict, chips match rows.
    check(page.locator(".line-arrow").count() > 0 and page.locator(".line-wall").count() > 0,
          "the map doesn't use arrows and walls for the intent")
    check(page.locator(".line.tone-held").count() > 0, "no held line")
    check(page.locator(".line.tone-failed").count() > 0, "no failed line")
    check(page.locator(".line.tone-untested").count() > 0, "no not-tested line")
    check(page.locator(".line.tone-idle").count() == 0, "an idle line after the run")
    check(page.locator(".chip[data-chip-count='2']").count() >= 1, "two rows on one port weren't grouped ×2")
    # After a run an unresolved ghost is still dashed amber.
    ghost_after = page.evaluate("""() => {
        const g = document.querySelector('.ghost.ghost-untested');
        if (!g) return null;
        const s = getComputedStyle(g);
        return {style: s.borderTopStyle, color: s.borderTopColor};
    }""")
    check(ghost_after is not None and ghost_after["style"] == "dashed"
          and ghost_after["color"] == "rgb(138, 90, 0)",
          "an unresolved ghost isn't dashed amber: %s" % ghost_after)

    # The map's lines and nodes are keyboard operable: Enter and Space
    # pick them, as a click does.
    line_el = page.locator('.line[data-line="laptop>server>may"]')
    check(line_el.get_attribute("tabindex") == "0" and line_el.get_attribute("role") == "button",
          "a map line isn't keyboard focusable as a button")
    line_el.focus()
    page.keyboard.press("Enter")
    expect(page.locator(".A-pick")).to_contain_text("Showing 2 intents")
    expect(page.locator(".A-pick")).to_contain_text("laptop should connect to server")
    page.locator(".A-pick button").click()
    expect(page.locator(".row")).to_have_count(12)
    node_el = page.locator('.node[data-node="server"]')
    check(node_el.get_attribute("tabindex") == "0" and node_el.get_attribute("role") == "button",
          "a map node isn't keyboard focusable as a button")
    node_el.focus()
    page.keyboard.press("Space")
    expect(page.locator(".A-pick")).to_contain_text("Showing 8 intents")
    expect(page.locator(".A-pick b")).to_have_text("everything from or to server")
    page.locator(".A-pick button").click()
    expect(page.locator(".row")).to_have_count(12)

    # A line that holds a ping beside connections says both, in its label
    # and when it's picked.
    mixed = page.locator('.line[data-line="laptop>db>not"]')
    expect(mixed).to_have_attribute("aria-label", "laptop should not connect to or ping db: failed")
    mixed.focus()
    page.keyboard.press("Enter")
    expect(page.locator(".A-pick b")).to_have_text("laptop should not connect to or ping db")
    page.locator(".A-pick button").click()
    expect(page.locator(".row")).to_have_count(12)

    # Picking a line filters the piles and brings the Showing bar into view;
    # then picking a device filters them again.
    click_line(page, "laptop>server>may")
    expect(page.locator(".A-pick")).to_contain_text("Showing 2 intents")
    expect(page.locator(".A-pick")).to_contain_text("laptop should connect to server")
    expect(page.locator(".row")).to_have_count(2)
    page.locator('.node[data-node="server"]').scroll_into_view_if_needed()
    page.locator('.node[data-node="server"]').click()
    expect(page.locator(".A-pick")).to_contain_text("Showing 8 intents")
    expect(page.locator(".A-pick b")).to_have_text("everything from or to server")
    expect(page.locator(".row")).to_have_count(8)
    in_view = page.evaluate("""() => {
        const r = document.querySelector('.A-pick').getBoundingClientRect();
        return r.top >= 0 && r.bottom <= window.innerHeight;
    }""")
    check(in_view, "the Showing bar isn't in the viewport after picking a device")
    page.locator(".A-pick button").click()
    expect(page.locator(".row")).to_have_count(12)
    # A ghost for a test with no device in this lab filters to its one intent.
    page.locator(".ghost").first.click()
    expect(page.locator(".A-pick")).to_contain_text("Showing 1 intent")
    expect(page.locator(".row")).to_have_count(1)
    page.locator(".A-pick button").click()
    expect(page.locator(".row")).to_have_count(12)

    # Pointing at a row lights its line.
    row = page.locator('.row[data-test="%s"]' % B)
    row.scroll_into_view_if_needed()
    row.hover()
    try:
        page.wait_for_function("""() => {
            const el = document.querySelector('.line[data-from="laptop"][data-to="db"][data-deny="true"]');
            return el && el.classList.contains('on');
        }""", timeout=5000)
    except Exception:
        failures.append("hovering a row didn't light its line")
    page.mouse.move(2, 2)
    time.sleep(0.1)

    # The layout is cycle-safe and returns finite positions for 2- and 3-cycles.
    lay = page.evaluate("""async () => {
        const { layout } = await import('/map.mjs');
        const finite = (r) => Object.values(r.at).every(p => Array.isArray(p) && p.length === 2 && p.every(Number.isFinite));
        const d2 = [{name: 'a'}, {name: 'b'}];
        const l2 = [
            {from: 'a', to: 'b', deny: false, chips: []},
            {from: 'b', to: 'a', deny: true, chips: []},
        ];
        const d3 = [{name: 'a'}, {name: 'b'}, {name: 'c'}];
        const l3 = [
            {from: 'a', to: 'b', deny: false, chips: []},
            {from: 'b', to: 'c', deny: false, chips: []},
            {from: 'c', to: 'a', deny: false, chips: []},
            {from: 'a', to: 'c', deny: true, chips: []},
        ];
        const r2 = layout(d2, l2, false), r2d = layout(d2, l2, true);
        const r3 = layout(d3, l3, false), r3d = layout(d3, l3, true);
        const across = Math.abs(r2.at.b[0] - r2.at.a[0]) > Math.abs(r2.at.b[1] - r2.at.a[1]);
        const downward = Math.abs(r2d.at.b[1] - r2d.at.a[1]) > Math.abs(r2d.at.b[0] - r2d.at.a[0]);
        return {two: finite(r2), three: finite(r3), threeDown: finite(r3d), across, downward};
    }""")
    check(lay["two"] and lay["three"] and lay["threeDown"], "layout returned a non-finite position: %s" % lay)
    check(lay["across"] and lay["downward"], "layout didn't switch orientation: %s" % lay)

    # The page's model: policy-only coverage respects a bare port's protocols,
    # policy chips ride an existing allow line, and an old result without a
    # cause falls back to the runner's own words.
    model = page.evaluate("""async () => {
        const { rows, policyOnly } = await import('/model.mjs');
        const { lines } = await import('/map.mjs');
        const view = {
            devices: [{name: 'a'}, {name: 'b'}],
            paths: [{from: 'a', to: 'b', ports: ['80', 'tcp:443', '*'], rules: ['grant 1']}],
            rules: [{id: 'grant 1', src: ['a'], dst: ['b'], ports: ['80', 'tcp:443', '*']}],
            reads: [{from: 'a', to: 'b', opens: [
                {rule: 'grant 1', protocols: ['tcp', 'udp'], first: 80, last: 80, spec: '80'},
                {rule: 'grant 1', protocols: ['tcp'], first: 443, last: 443, spec: 'tcp:443'},
                {rule: 'grant 1', protocols: ['tcp', 'udp'], first: 0, last: 65535, spec: '*'}]}],
            tests: [],
        };
        const r = {loose: false, from: 'a', to: 'b', deny: false, test: {port: 80, protocols: ['tcp']},
                   testId: 't0', state: 'held', verdict: 'held'};
        const p = policyOnly(view, [r]);
        const ls = lines(view, [r], p);
        const old = rows({devices: [{name: 'a'}, {name: 'b'}], tests: []}, {tests: [
            {name: 'old', source: 'tests', where: 't', expect: 'allow', port: 1, result: 'UNKNOWN',
             from: 'a', to: 'b', pairs: [{from: 'a', to: 'b', probe: 'tcp', result: 'UNKNOWN',
                                          reason: 'the lab lost its mind'}]},
        ]});
        return {
            ports: p.map(x => x.port),
            oneLine: ls.length === 1 && ls[0].claims.length === 1,
            tone: ls[0].tone,
            chips: ls[0].chips.map(c => [c.port, c.policy]),
            oldText: old[0] && old[0].why && old[0].why.text,
            oldFrom: old[0] && old[0].from,
        };
    }""")
    check(len(model["ports"]) == 3, "policy-only ports = %s" % model["ports"])
    check(any(x.get("except") == ["tcp"] for x in model["ports"] if isinstance(x, dict)),
          "a bare port left TCP covered only: %s" % model["ports"])
    check(model["oneLine"] and len(model["chips"]) == 4 and sum(1 for c in model["chips"] if c[1]) == 3,
          "policy chips didn't ride the allow line: %s" % model)
    check(model["tone"] == "untested", "a policy-only chip let its line look held: %s" % model)
    check(model["oldFrom"] == "a" and model["oldText"] == "The lab lost its mind.",
          "an old result's free text fallback = %s" % model)

    # Stale POST responses never move a run backwards, zero-pair runs leave
    # "Getting the lab ready", and no runnable profile leaves no choice.
    helpers = page.evaluate("""async () => {
        const { mergeJob, pickProfile, runPhase, runAnnounce } = await import('/model.mjs');
        const running = {id: 1, status: 'running', done: 3, total: 7};
        const stopped = {id: 1, status: 'stopped'};
        return {
            staleProgress: mergeJob(running, {id: 1, status: 'running', done: 0, total: 0}),
            staleStatus: mergeJob({id: 1, status: 'done', done: 7, total: 7}, running),
            staleStop: mergeJob(stopped, running),
            newer: mergeJob(running, {id: 2, status: 'running', done: 0, total: -1}),
            pickUser: pickProfile([{name: 'default', runnable: true}, {name: 'pr', runnable: true}], 'pr'),
            pickDefault: pickProfile([{name: 'pr', runnable: true}, {name: 'default', runnable: true}], ''),
            pickFirst: pickProfile([{name: 'nightly', runnable: true}, {name: 'pr', runnable: true}], 'default'),
            pickNone: pickProfile([{name: 'nightly', runnable: false}], 'default'),
            phaseStarting: runPhase({status: 'running', total: -1}),
            phaseZero: runPhase({status: 'running', done: 0, total: 0}),
            phaseProbing: runPhase({status: 'running', done: 3, total: 7}),
            phaseHolding: runPhase({status: 'running', done: 7, total: 7}),
            announceStarting: runAnnounce({status: 'running', total: -1}),
            announceZero: runAnnounce({status: 'running', done: 0, total: 0}),
        };
    }""")
    check(helpers["staleProgress"]["done"] == 3 and helpers["staleProgress"]["total"] == 7,
          "a stale POST response moved progress backwards: %s" % helpers["staleProgress"])
    check(helpers["staleStatus"]["status"] == "done" and helpers["staleStop"]["status"] == "stopped",
          "a stale running state overwrote a finished run: %s %s" % (helpers["staleStatus"], helpers["staleStop"]))
    check(helpers["newer"]["id"] == 2 and helpers["newer"]["total"] == -1,
          "a newer run didn't replace the old one: %s" % helpers["newer"])
    check(helpers["pickUser"] == "pr" and helpers["pickDefault"] == "default"
          and helpers["pickFirst"] == "nightly" and helpers["pickNone"] == "",
          "profile choice = %s" % helpers)
    check(helpers["phaseStarting"] == "Getting the lab ready"
          and helpers["phaseZero"] == "Checking the results still hold"
          and helpers["phaseProbing"] == "Probing 3 of 7"
          and helpers["phaseHolding"] == "Checking the results still hold"
          and helpers["announceStarting"] == "Getting the lab ready"
          and helpers["announceZero"] == "Checking the results still hold",
          "run phases = %s" % helpers)

    # The model's edge cases: ACL ports on a failed deny, port 0, a test
    # unresolved on `to`, and several refusal reasons in one group.
    edges = page.evaluate("""async () => {
        const { rows, groups, rulesFor } = await import('/model.mjs');
        const { sentence } = await import('/model.mjs');
        const { sideSelector } = await import('/words.mjs');
        const { picked, lines } = await import('/map.mjs');
        const aclView = {
            devices: [{name: 'a'}, {name: 'b'}],
            rules: [
                {id: 'acl 1', pointer: '/acls/0', src: ['a'], dst: ['tag:b:8000-9000']},
                {id: 'acl 2', pointer: '/acls/1', src: ['a'], dst: ['tag:b:80']},
            ],
            paths: [
                {from: 'a', to: 'b', ports: ['8000-9000', '80'], rules: ['acl 1', 'acl 2']},
            ],
            reads: [{from: 'a', to: 'b', opens: [
                {rule: 'acl 1', protocols: ['tcp', 'udp'], first: 8000, last: 9000, spec: '8000-9000'},
                {rule: 'acl 2', protocols: ['tcp', 'udp'], first: 80, last: 80, spec: '80'}]}],
            tests: [],
        };
        const aclRun = (port, expect = 'deny') => ({profile: 'default', tests: [{
            name: 'acl ' + expect, from: 'a', to: 'b', port, protocols: ['tcp'], expect,
            source: 'tests', where: 't', result: expect === 'deny' ? 'FAIL' : 'PASS',
            pairs: [{from: 'a', to: 'b', probe: 'tcp', result: expect === 'deny' ? 'FAIL' : 'PASS',
                     cause: 'halves', halves: [{protocol: 'tcp', saw: 'reached'}]}],
        }]});
        const rangeSay = rows(aclView, aclRun(8080))[0].says;
        const exactSay = rows(aclView, aclRun(80))[0].says;
        const aclDenyRules = rows(aclView, aclRun(8080))[0].rules;
        const aclAllowRules = rows(aclView, aclRun(8080, 'allow'))[0].rules;
        const aclAllow80Rules = rows(aclView, aclRun(80, 'allow'))[0].rules;
        const covers = (port, protocol) => rulesFor(aclView, 'a', 'b', {port, protocols: [protocol]}).map(r => r.id).join();
        const coversBare = covers(80, 'udp') === 'acl 2';
        const coversRange = covers(8080, 'tcp') === 'acl 1';
        const coversOutside = covers(7999, 'tcp') !== '';

        const zeroRows = rows({devices: [{name: 'a'}, {name: 'b'}], tests: [{
            name: 'z', from: 'a', to: 'b', port: 0, protocols: ['tcp', 'udp'], expect: 'allow',
            source: 'policy', where: '/tests/0/accept/0',
        }]}, null);
        const zeroTcp = rows({devices: [{name: 'a'}, {name: 'b'}], tests: [{
            name: 'z', from: 'a', to: 'b', port: 0, protocols: ['tcp'], expect: 'allow',
            source: 'policy', where: '/tests/0/accept/0',
        }]}, null)[0];
        const zeroMapView = {devices: [{name: 'a'}, {name: 'b'}], tests: [{
            name: 'z', from: 'a', to: 'b', port: 0, protocols: ['tcp', 'udp'], expect: 'allow',
            source: 'policy', where: '/tests/0/accept/0', pairs: [{from: 'a', to: 'b'}],
        }]};
        const zeroChip = lines(zeroMapView, rows(zeroMapView, null), []).flatMap(l => l.chips.map(c => c.port));

        const toPlan = {
            name: 'to-unresolved', from: 'laptop', to: 'tag:db', port: 80, protocols: ['tcp'],
            expect: 'allow', source: 'policy', where: '/tests/0/accept/0',
            cause: 'unresolved', identity: 'no-device', side: 'to',
        };
        const toRow = rows({devices: [{name: 'laptop'}], tests: []}, {profile: 'default', tests: [{
            ...toPlan, result: 'UNKNOWN', reason: 'to tag:db: matches no device in the lab',
        }]})[0];
        const who = sideSelector(toRow);

        const refView = {
            devices: [], paths: [], tests: [],
            rules: [
                {id: 'grant 2', pointer: '/grants/1', src: ['a'], dst: ['b'], ports: ['tcp:1']},
                {id: 'acl 3', pointer: '/acls/2', src: ['a'], dst: ['c:2']},
            ],
        };
        const refTest = (name, refusals) => ({
            name, from: 'a', to: 'b', port: 1, protocols: ['tcp'], expect: 'allow',
            source: 'tests', where: 't', result: 'REFUSED',
            pairs: [{from: 'a', to: 'b', probe: 'tcp', result: 'REFUSED', cause: 'engine', refusals}],
        });
        const two = [
            {engine: 'headscale', capability: 'ip-sets', rule: '/grants/1', change: 'leaves out'},
            {engine: 'headscale', capability: 'ssh-check', rule: '/acls/2'},
        ];
        const refRows = rows(refView, {profile: 'default', tests: [
            refTest('two reasons', two),
            refTest('one reason', [two[0]]),
        ]});
        const gs = groups(refRows);
        return {
            rangeSay, exactSay, aclDenyRules, aclAllowRules, aclAllow80Rules,
            coversBare, coversRange, coversOutside,
            zeroOn: zeroRows[0].tail, zeroSentence: sentence(zeroRows[0]),
            zeroTcpOn: zeroTcp.tail, zeroChip,
            toTitle: toRow.why.title, toText: toRow.why.text, toProve: toRow.why.prove,
            toWho: who, toPick: picked({intent: 't', who}),
            groupCount: gs.length,
            groupTitles: gs.map(g => g.why.title),
            groupTexts: gs.map(g => g.why.text),
            groupKeys: gs.map(g => g.key),
        };
    }""")
    # REFUSED isn't always the engine's doing, and only an engine's reason says so.
    refused = page.evaluate("""async () => {
        const { MEANING } = await import('/words.mjs');
        const { rows } = await import('/model.mjs');
        const why = (cause, refusals) => rows({devices: [], rules: [], tests: [], paths: []}, {profile: 'default', tests: [{
            name: 'n', from: 'user:*@example.com', to: 'b', port: 1, protocols: ['tcp'], expect: 'allow', source: 'tests', where: 't',
            result: 'REFUSED', pairs: [{from: 'a', to: 'b', probe: 'tcp', result: 'REFUSED', cause, refusals}],
        }]})[0].why;
        const name = {capability: 'unclear-name', reason: "the test's from is user:*@example.com, and nobody can tell"};
        return {meaning: MEANING.REFUSED, name: why('unclear-name', [name]),
            both: why('engine', [name, {engine: 'headscale', capability: 'ip-sets'}])};
    }""")
    check("a name in the policy or the test" in refused["meaning"] and "engine" not in refused["meaning"],
          "REFUSED's meaning: %s" % refused["meaning"])
    check(refused["name"]["code"] == "unclear-name" and "engine" not in str(refused["name"]) and "nobody can tell" in refused["name"]["text"],
          "a test refused for a name: %s" % refused["name"])
    check("headscale" in refused["both"]["title"] and "nobody can tell" in refused["both"]["text"], "a test refused for both: %s" % refused["both"])
    # A policy test that gives one field twice says which, in the runner's words.
    twice = page.evaluate("""async () => {
        const { rows, groups } = await import('/model.mjs');
        const test = (n, reason) => ({name: n, from: 'a', to: 'b', port: 1, protocols: ['tcp'], expect: 'allow', source: 'policy',
            where: '/tests/0/accept/0', result: 'UNKNOWN', cause: 'two-spellings', reason});
        const rs = rows({devices: [{name: 'a'}, {name: 'b'}], rules: [], tests: [], paths: []}, {profile: 'default',
            tests: [test('x', 'it gives its source as both src and user'), test('y', 'it gives its allowed destinations as both accept and allow')]});
        return {why: rs[0].why, groups: groups(rs).length};
    }""")
    check(twice["why"]["code"] == "two-spellings" and "one field twice" in twice["why"]["title"]
          and twice["why"]["text"] == "It gives its source as both src and user." and twice["groups"] == 2,
          "a policy test with both spellings: %s" % twice)
    # One that says too little says what it leaves out, and is still a policy test
    # when the whole entry is the place.
    little = page.evaluate("""async () => {
        const { rows } = await import('/model.mjs');
        const row = rows({devices: [], rules: [], tests: [], paths: []}, {profile: 'default', tests: [{
            name: 'policy sshTests[0]: nobody named → nobody named as nobody named', from: '', to: '', port: 22, protocols: ['tcp'], expect: 'allow',
            source: 'policy', where: '/sshTests/0', result: 'UNKNOWN', cause: 'incomplete', reason: "it's null, so it asserts nothing"}]})[0];
        return row.why;
    }""")
    check(little["code"] == "incomplete" and "doesn't say enough" in little["title"] and little["text"] == "It's null, so it asserts nothing.",
          "a policy test that says too little: %s" % little)
    check("acl 1 allows it" in edges["rangeSay"].lower(),
          "an ACL range failed deny didn't name its rule: %s" % edges["rangeSay"])
    check("acl 2 allows it" in edges["exactSay"].lower(),
          "an ACL port failed deny didn't name its rule: %s" % edges["exactSay"])
    check(edges["aclDenyRules"] == [], "deny row rules = %s" % edges["aclDenyRules"])
    check(edges["aclAllowRules"] == ["acl 1"], "allow range row rules = %s" % edges["aclAllowRules"])
    check(edges["aclAllow80Rules"] == ["acl 2"], "allow port row rules = %s" % edges["aclAllow80Rules"])
    check(edges["coversBare"] and edges["coversRange"] and not edges["coversOutside"],
          "ACL port coverage = %s" % edges)
    check("port 0" not in edges["zeroSentence"] and "TCP 0" not in edges["zeroSentence"]
          and "can't be probed" in edges["zeroSentence"], "port 0 sentence = %s" % edges["zeroSentence"])
    check("TCP 0" not in edges["zeroTcpOn"] and "port 0" not in edges["zeroTcpOn"],
          "port 0 tail = %s" % edges["zeroTcpOn"])
    check(edges["zeroChip"] == ["no port"], "port 0 map chip = %s" % edges["zeroChip"])
    check(edges["toWho"] == "tag:db" and edges["toTitle"] == "No device for tag:db in this lab"
          and "nowhere for this traffic to go" in edges["toText"]
          and "fix the test's to" in edges["toProve"]
          and edges["toPick"].startswith("tag:db, which has no device"),
          "unresolved-on-to explanation = %s" % edges)
    check(edges["groupCount"] == 2 and len(set(edges["groupKeys"])) == 2,
          "distinct refusal reason sets merged or split: %s" % edges)
    both = [t for t in edges["groupTexts"] if "grant 2" in t and "acl 3" in t]
    check(len(both) == 1 and "an IP set" in both[0] and "SSH check mode" in both[0],
          "a pair's refusal reasons weren't all shown: %s" % edges["groupTexts"])
    check(any("grant 2" in t and "acl 3" not in t for t in edges["groupTitles"]),
          "single-reason group title wrong: %s" % edges["groupTitles"])

    # What UDP and pings saw. A row is worded from the protocol that decided
    # it, no protocol its test covers goes unsaid, and only a control over
    # the same protocol shows a target up.
    protos = page.evaluate("""async () => {
        const { rows, groups, sentence, rulesFor } = await import('/model.mjs');
        const { lines, matches, picked } = await import('/map.mjs');
        const view = {
            devices: [{name: 'a'}, {name: 'b'}, {name: 'c'}],
            rules: [
                {id: 'grant 1', pointer: '/grants/0', src: ['a'], dst: ['b'], ports: ['udp:53']},
                {id: 'grant 2', pointer: '/grants/1', src: ['a'], dst: ['b'], ports: ['tcp:80']},
                {id: 'grant 3', pointer: '/grants/2', src: ['a'], dst: ['b'], ports: ['app']},
            ],
            paths: [{from: 'a', to: 'b', ports: ['udp:53', 'tcp:80', 'app'], rules: ['grant 1', 'grant 2', 'grant 3']}],
            // As Go reads them: an app capability opens nothing.
            reads: [{from: 'a', to: 'b', opens: [
                {rule: 'grant 1', protocols: ['udp'], first: 53, last: 53, spec: 'udp:53'},
                {rule: 'grant 2', protocols: ['tcp'], first: 80, last: 80, spec: 'tcp:80'},
            ]}],
            tests: [],
        };
        const by = (from, alive = true) => ({from, alive});
        const row = (expect, result, port, halves, reason) => rows(view, {profile: 'default', tests: [{
            name: 'x', from: 'a', to: 'b', port, protocols: halves.map(h => h.protocol), expect, source: 'policy',
            where: '/tests/0/deny/0', result, reason,
            pairs: [{from: 'a', to: 'b', probe: halves[0].probe || '', result, cause: 'halves', reason, halves}],
        }]})[0];
        const tcp = (saw, more) => ({protocol: 'tcp', probe: 'tcp', saw, ...more});
        const udp = (saw, more) => ({protocol: 'udp', probe: 'udp', saw, ...more});
        const icmp = (saw, more) => ({protocol: 'icmp', probe: 'icmp', saw, ...more});
        const ping = (expect, result, half, reason) => row(expect, result, 0, [half], reason);
        const unknown = (half, port = 53) => row('deny', 'UNKNOWN', port, [half]);
        const sctp = unknown({protocol: 'sctp', saw: 'unknown', cause: 'no-probe', reason: 'r'});
        const why = (r) => [r.why.title, r.why.text, r.why.prove].join(' | ');
        const failedPing = ping('deny', 'FAIL', icmp('reached'));
        const pinged = ping('allow', 'PASS', icmp('reached'));
        const connected = row('allow', 'PASS', 80, [tcp('reached')]);
        const stopped = row('deny', 'PASS', 9, [tcp('blocked', {control: by('c')})]);
        // What the map says for one line's rows: its label, then what
        // picking it says.
        const line = (...rs) => {
            const [l] = lines(view, rs, []);
            const sel = {line: l.key, from: l.from, to: l.to, deny: l.deny, policy: false};
            return [l.says, picked(sel, rs.filter(r => matches(sel, r)))];
        };
        const dead = {cause: 'control-dead', control: by('b', false)};
        const two = (t, u, port = 53) => row('deny', 'UNKNOWN', port, [tcp('unknown', t), udp('unknown', u)]);
        return {
            onlyUDP: row('deny', 'FAIL', 53, [tcp('blocked', {control: by('c')}), udp('reached')]).says,
            onlyTCP: row('deny', 'FAIL', 80, [tcp('reached'), udp('unknown', {cause: 'no-listener'})]).says,
            both: row('deny', 'FAIL', 9, [tcp('reached'), udp('reached')]).says,
            held: row('deny', 'PASS', 9, [tcp('blocked', {control: by('c')}), udp('blocked', {control: by('c')})]).says,
            heldTwo: row('deny', 'PASS', 9, [tcp('blocked', {control: by('c')}), udp('blocked', {control: by('b')})]).says,
            heldOne: row('deny', 'PASS', 9, [tcp('blocked', {control: by('c')}), udp('blocked', {control: by('b', false)})]).says,
            allow: row('allow', 'PASS', 53, [tcp('blocked'), udp('reached')]).says,
            allowBlocked: row('allow', 'FAIL', 9, [tcp('blocked'), udp('blocked')], 'why').says,
            pinged: ping('allow', 'PASS', icmp('reached')).says,
            pingHeld: ping('deny', 'PASS', icmp('blocked', {control: by('b')})).says,
            pingFailed: failedPing.says,
            pingSentence: sentence(failedPing),
            pingRules: ping('allow', 'PASS', icmp('reached')).rules,
            pingApp: rulesFor(view, 'a', 'b', {protocols: ['icmp']}).some(r => r.id === 'grant 3'),
            sctp: why(sctp),
            udpRefused: why(unknown(udp('unknown', {cause: 'target-refused'}))),
            udpDead: why(unknown(udp('unknown', {cause: 'control-dead', control: by('b', false)}))),
            pingDead: why(unknown(icmp('unknown', {cause: 'control-dead', control: by('b', false)}), 0)),
            pingFilter: why(unknown(icmp('unknown', {cause: 'filter-may-admit'}), 0)),
            noneProven: row('deny', 'UNKNOWN', 9, [
                tcp('unknown', {cause: 'control-dead', control: by('b', false)}),
                udp('unknown', {cause: 'no-listener'})]).says,
            linePing: line(pinged),
            lineNoPing: line(failedPing),
            lineConnect: line(connected),
            lineMixed: line(connected, pinged),
            lineNoMixed: line(failedPing, stopped),
            twoCauses: why(two(dead, {cause: 'no-listener'})),
            twoSwapped: why(two({cause: 'no-listener'}, {cause: 'silent'})),
            twoPorts: why(two(dead, dead)),
            twoSame: why(two({cause: 'filter-unreadable'}, {cause: 'filter-unreadable'})),
            twoNew: why(two(dead, {cause: 'from-the-future', reason: 'a new reason'})),
            twoGroups: groups([
                two(dead, {cause: 'no-listener'}), two(dead, {cause: 'no-listener'}),
                two(dead, {cause: 'silent'}), unknown(tcp('unknown', dead)),
            ]).map(g => g.rows.length),
            split: groups([
                unknown(udp('unknown', {cause: 'control-dead'})), unknown(tcp('unknown', {cause: 'control-dead'})),
                unknown(udp('unknown', {cause: 'no-listener'})), unknown(udp('unknown', {cause: 'no-listener'}), 54),
            ]).length,
        };
    }""")
    ping_rule = "Tailscale lets a ping through when any rule opens anything from "
    for key, want in {
        "onlyUDP": "a connected to b on UDP 53. Grant 1 allows it. TCP was blocked.",
        "onlyTCP": "a connected to b on TCP 80. Grant 2 allows it. "
                   "UDP wasn't probed: nothing listens for it in the lab.",
        "both": "a connected to b on port 9 (TCP and UDP). No rule on the page explains it.",
        "held": "a couldn't connect to b on port 9 (TCP and UDP). "
                "b was up (it answered c on TCP and UDP), so the block is real.",
        "heldTwo": "a couldn't connect to b on port 9 (TCP and UDP). "
                   "b was up (it answered c on TCP and itself on UDP), so the block is real.",
        "heldOne": "a couldn't connect to b on port 9 (TCP and UDP).",
        "allow": "a connected to b on UDP 53. TCP was blocked.",
        "allowBlocked": "a couldn't connect to b on port 9 (TCP and UDP). Why.",
        "pinged": "a pinged b.",
        "pingHeld": "a couldn't ping b. b was up (it answered its own ping), so the block is real.",
        "pingFailed": "a pinged b. Grant 1 and grant 2 allow it. " + ping_rule + "a to b.",
        "pingSentence": "a should not ping b",
        "pingRules": ["grant 1", "grant 2"],
        "pingApp": False,
        "sctp": "tailsuite has no SCTP probe | The test covers SCTP. tailsuite sends TCP, UDP and pings, "
                "so SCTP wasn't probed and the test isn't proven. | ",
        "noneProven": "",
        "linePing": ["a should ping b"] * 2,
        "lineNoPing": ["a should not ping b"] * 2,
        "lineConnect": ["a should connect to b"] * 2,
        "lineMixed": ["a should connect to and ping b"] * 2,
        "lineNoMixed": ["a should not connect to or ping b"] * 2,
        # Both protocols unproven: each one's reason and fix, and what's the
        # same for both said once.
        "twoCauses": "The target couldn't be shown alive, and nothing listens on b's UDP 53 in the lab | "
                     "TCP: The probe was blocked, but the positive control didn't show the target up on that port, "
                     "so a dead service can't be ruled out. "
                     "UDP: The test covers TCP and UDP. lab.yaml declares no UDP listener on that port, "
                     "so UDP wasn't probed: silence couldn't tell a deny from a dead service. | "
                     "TCP: Check the target's listener, then run the tests again. "
                     "UDP: Add { udp: 53 } to devices.b.listen in lab.yaml, or give the policy's test "
                     '"proto": "tcp" if only TCP matters.',
        "twoPorts": "The target couldn't be shown alive | "
                    "TCP: The probe was blocked, but the positive control didn't show the target up on that port, "
                    "so a dead service can't be ruled out. "
                    "UDP: The probe was blocked, but the positive control didn't show the target up on that UDP port, "
                    "so a dead service can't be ruled out. | "
                    "Check the target's listener, then run the tests again.",
        "twoSame": "The target's filter couldn't be read | "
                   "The probe was blocked, but the target's compiled filter couldn't be read to rule out a lab fault, "
                   "so the block isn't proven. | "
                   "Run the tests again; if it keeps failing, check the engine's filter dump.",
        "twoGroups": [2, 1, 1],
        "split": 4,
    }.items():
        check(protos[key] == want, "%s = %r, want %r" % (key, protos[key], want))
    for key, wants in {
        "udpRefused": ["Port unreachable came back", "lab.yaml declares a UDP listener there"],
        "udpDead": ["on that UDP port, so a dead service can't be ruled out"],
        "pingDead": ["didn't answer the positive control's ping", "Check that the target answers pings"],
        "pingFilter": ["The ping was blocked", ping_rule + "the source to the target."],
        "twoSwapped": ["Nothing listens on b's TCP 53 in the lab, and the connection opened, then went quiet",
                       "TCP: Add { tcp: 53 }", "UDP: Check the listener the target serves"],
        "twoNew": ["and the lab couldn't set this up", "UDP: A new reason."],
    }.items():
        for want in wants:
            check(want in protos[key], "%s = %r, lacks %r" % (key, protos[key], want))

    # Light and dark, at desktop and phone widths; no sideways scroll.
    shots_by = [("light", 1280, "desktop-light"), ("dark", 1280, "desktop-dark"),
                ("light", 390, "phone-light"), ("dark", 390, "phone-dark")]
    for scheme, width, name in shots_by:
        page.set_viewport_size({"width": width, "height": 800})
        page.emulate_media(color_scheme=scheme)
        time.sleep(0.25)
        check(page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"),
              "the page scrolls sideways at %dpx (%s)" % (width, scheme))
        if scheme == "dark":
            bg = page.evaluate("getComputedStyle(document.body).backgroundColor")
            check(bg == "rgb(21, 25, 29)", "dark mode background at %dpx is %s" % (width, bg))
        check(page.evaluate("""() => [...document.querySelectorAll('.line-way')].every(p => {
            const m = p.getTotalLength(); const q = p.getPointAtLength(m / 2);
            return Number.isFinite(q.x) && Number.isFinite(q.y);
        })"""), "a line has a non-finite point at %s" % name)
        if shots:
            page.screenshot(path=shots + "/" + name + ".png", full_page=True)

    page.set_viewport_size({"width": 1280, "height": 800})
    page.emulate_media(color_scheme="light")
    page.evaluate("scrollTo(0, 0)")
    # A reload keeps the session, without trading again.
    page.reload()
    expect(page.locator(".row")).to_have_count(12, timeout=10000)
    expect(page.locator(".A-head h1")).to_have_text("1 intent failed.", timeout=10000)
    # A fresh link pasted into the open tab is traded, and leaves the address bar.
    page.goto(link2)
    page.wait_for_function("location.hash === ''", timeout=10000)
    expect(page.locator(".row")).to_have_count(12, timeout=10000)
    check(not page.locator("[role=alert]").is_visible(), "an error after pasting a fresh link")

    # Page runs (decision 0038): Run by mouse and keyboard, busy/disabled,
    # the count, reload mid-run, results update, warnings, an error keeping
    # the older results labelled, Stop, and Run this test.
    check(run_posts == [], "loading, reloading or reconnecting sent a run POST: %s" % run_posts)
    run_btn = page.locator(".A-run .run-btn")
    expect(run_btn).to_be_visible()
    expect(run_btn).to_have_text("Run the tests")
    prof = page.locator(".A-run .run-profile")
    expect(prof).to_be_visible()
    expect(prof).to_have_value("default")
    nightly = prof.locator('option[value="nightly"]')
    check(nightly.evaluate("o => o.disabled") is True, "the nightly profile isn't disabled")
    check("nightly: needs the tailscale engine" in prof.inner_text(),
          "the disabled profile doesn't say why: %r" % prof.inner_text())

    # Run the suite by mouse; the fake holds at 3 of 7.
    write_ctl("next-results.json", json.dumps(RUN_PAGE))
    run_btn.click()
    expect(page.locator(".A-run .run-btn")).to_have_text("Stop", timeout=5000)
    expect(page.locator(".A-run .run-now")).to_contain_text("Probing 3 of 7", timeout=5000)
    check(prof.is_disabled(), "the profile picker isn't disabled while busy")
    run_tests = page.locator(".run-test")
    check(run_tests.count() > 0 and all(b.is_disabled() for b in run_tests.all()),
          "a Run this test button isn't disabled while busy")
    expect(page.locator(".A-older")).to_have_text("From the run before this one")
    check(len(run_posts) == 1, "the Run click sent %d POSTs" % len(run_posts))
    body0 = json.loads(run_posts[0]["body"])
    check(body0.get("after") == 0 and body0.get("profile") == "default" and "test" not in body0,
          "the Run POST body = %s" % body0)

    # A reload mid-run is still busy, and sends no second POST.
    page.reload()
    expect(page.locator(".A-run .run-btn")).to_have_text("Stop", timeout=10000)
    expect(page.locator(".A-run .run-now")).to_contain_text("Probing 3 of 7", timeout=10000)
    check(len(run_posts) == 1, "a reload mid-run sent another POST: %s" % run_posts)
    expect(page.locator(".A-older")).to_have_text("From the run before this one")
    write_ctl("1.release", "ok")
    expect(page.locator(".A-head h1")).to_have_text("No intent failed.", timeout=10000)
    expect(page.locator(".A-run .run-btn")).to_have_text("Run the tests", timeout=10000)
    expect(page.locator(".A-older")).to_have_count(0)
    expect(page.locator(".A-warnings")).to_contain_text('skip "slwo" matches no test')
    expect(page.locator('.row[data-test="%s"]' % B)).to_contain_text("The block held.")
    line_cls = page.locator('.line[data-from="laptop"][data-to="db"][data-deny="true"]').get_attribute("class")
    check("tone-failed" not in line_cls and "tone-untested" in line_cls,
          "the map didn't update after the page run: %r" % line_cls)

    # Run by keyboard: focus stays on the same button when it becomes Stop.
    write_ctl("next-results.json", json.dumps(RUN_PAGE))
    page.locator(".A-run .run-btn").focus()
    page.keyboard.press("Enter")
    expect(page.locator(".A-run .run-btn")).to_have_text("Stop", timeout=5000)
    active = page.evaluate("""() => {
        const e = document.activeElement;
        return e ? {tag: e.tagName, cls: e.className, text: e.textContent} : null;
    }""")
    check(active is not None and active["tag"] == "BUTTON" and "run-btn" in active["cls"] and active["text"] == "Stop",
          "focus didn't stay on Run/Stop: %s" % active)
    expect(page.locator(".A-run .run-now")).to_contain_text("Probing 3 of 7", timeout=5000)
    write_ctl("2.release", "error:the suite can't load (synthetic)")
    expect(page.locator(".run-failed")).to_contain_text("the suite can't load (synthetic)", timeout=10000)
    expect(page.locator(".A-run .run-btn")).to_have_text("Run the tests", timeout=10000)
    expect(page.locator(".A-older")).to_contain_text("From the run before this one")
    expect(page.locator(".A-head h1")).to_have_text("No intent failed.", timeout=5000)
    expect(page.locator(".A-warnings")).to_have_count(0)  # those were of the run before
    expect(page.locator(".A-sec-baseline")).to_have_count(0)  # an older run has none
    expect(page.locator('.row[data-test="%s"]' % B)).to_contain_text("The block held.")
    check(len(run_posts) == 2 and json.loads(run_posts[1]["body"]).get("after") == 1,
          "the keyboard Run POST: %s" % run_posts)

    # Stop: the run's results are dropped and the older results stay labelled.
    page.locator(".A-run .run-btn").click()
    expect(page.locator(".A-run .run-btn")).to_have_text("Stop", timeout=5000)
    expect(page.locator(".A-run .run-now")).to_contain_text("Probing 3 of 7", timeout=5000)
    page.locator(".A-run .run-btn").click()
    expect(page.locator(".run-stopped")).to_contain_text(
        "Stopped. A stopped run proves nothing, so its results were dropped", timeout=10000)
    expect(page.locator(".A-run .run-btn")).to_have_text("Run the tests", timeout=10000)
    expect(page.locator(".A-older")).to_contain_text("From the run before this one")
    expect(page.locator(".A-warnings")).to_have_count(0)  # those were of the run before
    check(len(run_dels) == 1 and json.loads(run_dels[0]["body"]).get("id") == 3,
          "the Stop DELETE: %s" % run_dels)

    # Run this test: opens from the row, posts its exact name with the
    # chosen profile, and shows that run only with the rest left out and
    # Run all one click away.
    prof.select_option("pr")
    expect(prof).to_have_value("pr")
    row_b = page.locator('.row[data-test="%s"]' % B)
    row_b.locator("summary").click()
    test_btn = row_b.locator(".run-test")
    expect(test_btn).to_be_visible()
    expect(row_b.locator(".run-test-note")).to_contain_text("Runs this test alone")
    write_ctl("next-results.json", json.dumps(ONE))
    test_btn.click()
    expect(page.locator(".A-run .run-btn")).to_have_text("Stop", timeout=5000)
    expect(page.locator(".A-run .run-now")).to_contain_text("Probing 3 of 7", timeout=5000)
    expect(test_btn).to_be_disabled()
    body3 = json.loads(run_posts[-1]["body"])
    check(body3.get("test") == ONE_TEST and body3.get("after") == 3 and body3.get("profile") == "pr",
          "the Run this test POST body = %s" % body3)
    check(len(run_posts) == 4, "Run this test sent %d POSTs" % len(run_posts))
    write_ctl("4.release", "ok")
    expect(page.locator(".A-run .run-btn")).to_have_text("Run the tests", timeout=10000)
    expect(row_b).to_contain_text("The block held.", timeout=10000)
    expect(page.locator(".A-sec-baseline")).to_contain_text("They weren't run (test %s)." % ONE_TEST)
    expect(page.locator(".A-base li")).to_have_count(0)
    other = page.locator('.row[data-test="%s"]' % A).first
    expect(other).to_contain_text("Left out of this run")
    skipped = page.locator(".A-group").filter(has=page.locator("h3", has_text="Left out of this run"))
    expect(skipped).to_contain_text("This run only runs the test")
    expect(skipped).to_contain_text(ONE_TEST)
    expect(page.locator(".A-run .run-btn")).to_be_enabled()

    check(not external, "requests outside the UI: %s" % external)
    check(not errors, "console errors: %s" % errors)
    ctx.close()

    # A fresh tab without the link says how to get one.
    ctx2 = browser.new_context(viewport={"width": 390, "height": 800}, color_scheme="dark")
    page2 = ctx2.new_page()
    page2.goto(origin.scheme + "://" + origin.netloc + "/")
    expect(page2.get_by_role("alert")).to_contain_text("Open the link tailsuite up printed")
    ctx2.close()

    # With no runnable profile for this lab, Run and every "Run this test"
    # are disabled.
    ctx3 = browser.new_context(viewport={"width": 1280, "height": 800})
    page3 = ctx3.new_page()
    page3.goto(link3)
    expect(page3.locator(".A-run .run-btn")).to_be_disabled()
    page3.locator(".row summary").first.click()
    expect(page3.locator(".run-test").first).to_be_disabled()
    ctx3.close()
    browser.close()

if failures:
    print("FAIL:", *failures, sep="\n  ")
    sys.exit(1)
print("ok")
