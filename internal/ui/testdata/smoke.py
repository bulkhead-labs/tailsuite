# The UI's Playwright smoke test (#11, #93). smoke_test.go runs it in the
# pinned Playwright image, against a server it started, as:
#   python3 smoke.py <link> <a second link> <results file> [screenshots folder]
# Synthetic data only.
import json
import sys
import time
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright

link, link2, results = sys.argv[1], sys.argv[2], sys.argv[3]
shots = sys.argv[4] if len(sys.argv) > 4 else ""  # a folder for screenshots, to look at by hand
origin = urlparse(link)
failures = []

IPSET = ("headscale refuses ip-sets: rule /grants/2 names ipset:office; headscale's copy of the "
         "policy leaves out /grants/2 (ip-sets): it names an IP set (ipset:office), which headscale "
         "has no section for")
REFUSALS = [
    {"engine": "headscale", "capability": "ip-sets", "rule": "/grants/2"},
    {"engine": "headscale", "capability": "ip-sets", "rule": "/grants/2", "change": "leaves out"},
]
NOUDP = "there's no udp probe yet (#56)"
NOROUTE = "no route: the policy gives the two devices no path, so they aren't peers"

A = "engineers reach the web tier"
B = "laptops can't reach the database"
C = "the web tier reaches the database"
D = "the web tier's admin port is closed to engineers"
E = "policy tests[0]: alice@example.com → tag:prod:80"
F = "policy tests[0]: alice@example.com → tag:db:5432"
G = "policy tests[1]: carol@example.com → tag:prod:80"
H = "the server can't reach the laptop on TCP 443"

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
         "result": "FAIL", "reason": "expected deny, and the traffic got through",
         "pairs": [
             {"from": "laptop", "to": "db", "probe": "tcp", "result": "FAIL", "cause": "halves",
              "reason": "expected deny, and the traffic got through",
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
              "halves": [{"protocol": "tcp", "saw": "reached"},
                         {"protocol": "udp", "saw": "unknown", "cause": "no-probe", "issue": 56,
                          "reason": NOUDP}]},
         ]},
        {"name": F, "source": "policy", "where": "/tests/0/deny/0", "labels": ["source:policy", "probe:tcp"],
         "expect": "deny", "port": 5432, "from": "alice@example.com", "to": "tag:db",
         "protocols": ["tcp", "udp"], "result": "UNKNOWN", "reason": "tcp: " + NOROUTE + "; udp: " + NOUDP,
         "pairs": [
             {"from": "laptop", "to": "db", "probe": "tcp", "result": "UNKNOWN", "cause": "halves",
              "reason": "tcp: " + NOROUTE + "; udp: " + NOUDP,
              "halves": [{"protocol": "tcp", "saw": "blocked", "reason": NOROUTE,
                          "control": {"from": "server", "alive": True}},
                         {"protocol": "udp", "saw": "unknown", "cause": "no-probe", "issue": 56,
                          "reason": NOUDP}]},
         ]},
        {"name": G, "source": "policy", "where": "/tests/1/accept/0", "labels": ["source:policy"],
         "expect": "allow", "port": 80, "from": "carol@example.com", "to": "tag:prod",
         "protocols": ["tcp", "udp"], "result": "UNKNOWN", "cause": "unresolved", "identity": "no-device",
         "reason": "from carol@example.com: matches no device in the lab"},
    ],
    "summary": {"pass": 1, "fail": 1, "unknown": 2, "refused": 2, "skipped": 1}, "exit": 1,
}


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
    page.on("request", lambda r: external.append(r.url) if urlparse(r.url).netloc != origin.netloc else None)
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
    ]
    body = page.locator(".ui").inner_text()
    for s in sentences:
        check(s in body, "before a run, missing sentence %r" % s)
    # Before any run every line is dotted grey, and every chip idle.
    check(page.locator(".line.tone-idle").count() >= 6, "before a run the lines aren't grey")
    check(page.locator(".line.tone-held, .line.tone-failed, .line.tone-untested").count() == 0,
          "a line already has a verdict before a run")
    check(page.locator(".chip.tone-held, .chip.tone-failed, .chip.tone-untested").count() == 0,
          "a chip already has a verdict before a run")
    page.screenshot(path=(shots + "/before-run.png")) if shots else None

    with open(results, "w") as f:
        json.dump(RUN, f)
    expect(page.locator(".A-head h1")).to_have_text("1 intent failed.", timeout=10000)
    expect(page.locator(".state")).to_contain_text("results")
    expect(page.locator(".row")).to_have_count(10)
    # The tally counts the same intents the map's chips do, ghosts included.
    tally_total = page.evaluate("""() => [...document.querySelectorAll('.A-tally .seg-n')]
        .reduce((s, e) => s + Number(e.textContent), 0)""")
    chip_total = page.evaluate("""() => [...document.querySelectorAll('[data-chip-count]')]
        .reduce((s, e) => s + Number(e.getAttribute('data-chip-count')), 0)""")
    check(tally_total == 10, "tally total is %s, want 10" % tally_total)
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
    # The held deny carries its positive control; the held allow says UDP wasn't probed.
    held_deny = page.locator('.row[data-test="%s"][data-from="laptop"][data-to="server"]' % D)
    expect(held_deny).to_contain_text("The block held.")
    expect(held_deny).to_contain_text("server was up (it answered itself)")
    held_allow = page.locator('.row[data-test="%s"][data-from="laptop"][data-to="server"]' % E)
    expect(held_allow).to_contain_text("The allow held.")
    expect(held_allow).to_contain_text("UDP wasn't probed")
    failed = page.locator('.row[data-test="%s"]' % B)
    expect(failed).to_contain_text("The block failed.")
    expect(failed).to_contain_text("laptop connected to db on TCP 5432")
    # The piles: failed, couldn't be tested (grouped by cause), held, policy only.
    udp = page.locator(".A-group").filter(has_text="tailsuite can't probe UDP yet")
    expect(udp).to_have_count(1)
    expect(udp).to_contain_text("The test covers TCP and UDP.")
    expect(udp).to_contain_text("UDP couldn't be probed")
    expect(udp).to_contain_text("Waits on #56")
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

    # Picking a line filters the piles and brings the Showing bar into view;
    # then picking a device filters them again.
    click_line(page, "laptop>server>may")
    expect(page.locator(".A-pick")).to_contain_text("Showing 2 intents")
    expect(page.locator(".A-pick")).to_contain_text("laptop should connect to server")
    expect(page.locator(".row")).to_have_count(2)
    page.locator('.node[data-node="server"]').scroll_into_view_if_needed()
    page.locator('.node[data-node="server"]').click()
    expect(page.locator(".A-pick")).to_contain_text("Showing 7 intents")
    expect(page.locator(".A-pick b")).to_have_text("everything from or to server")
    expect(page.locator(".row")).to_have_count(7)
    in_view = page.evaluate("""() => {
        const r = document.querySelector('.A-pick').getBoundingClientRect();
        return r.top >= 0 && r.bottom <= window.innerHeight;
    }""")
    check(in_view, "the Showing bar isn't in the viewport after picking a device")
    page.locator(".A-pick button").click()
    expect(page.locator(".row")).to_have_count(10)
    # A ghost for a test with no device in this lab filters to its one intent.
    page.locator(".ghost").first.click()
    expect(page.locator(".A-pick")).to_contain_text("Showing 1 intent")
    expect(page.locator(".row")).to_have_count(1)
    page.locator(".A-pick button").click()
    expect(page.locator(".row")).to_have_count(10)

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
    expect(page.locator(".row")).to_have_count(10, timeout=10000)
    expect(page.locator(".A-head h1")).to_have_text("1 intent failed.", timeout=10000)
    # A fresh link pasted into the open tab is traded, and leaves the address bar.
    page.goto(link2)
    page.wait_for_function("location.hash === ''", timeout=10000)
    expect(page.locator(".row")).to_have_count(10, timeout=10000)
    check(not page.locator("[role=alert]").is_visible(), "an error after pasting a fresh link")
    check(not external, "requests outside the UI: %s" % external)
    check(not errors, "console errors: %s" % errors)
    ctx.close()

    # A fresh tab without the link says how to get one.
    ctx2 = browser.new_context(viewport={"width": 390, "height": 800}, color_scheme="dark")
    page2 = ctx2.new_page()
    page2.goto(origin.scheme + "://" + origin.netloc + "/")
    expect(page2.get_by_role("alert")).to_contain_text("Open the link tailsuite up printed")
    ctx2.close()
    browser.close()

if failures:
    print("FAIL:", *failures, sep="\n  ")
    sys.exit(1)
print("ok")
