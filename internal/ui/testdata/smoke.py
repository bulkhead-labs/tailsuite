# The UI's Playwright smoke test (#11). smoke_test.go runs it in the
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

RUN = {
    "engine": "headscale", "version": "headscale 0.29.5", "profile": "default", "strict": False,
    "tests": [
        {"name": "engineers reach the web tier", "source": "tests", "where": "t", "labels": [], "expect": "allow", "port": 80,
         "result": "PASS", "pairs": [{"from": "laptop", "to": "server", "probe": "http", "result": "PASS"}]},
        {"name": "laptops can't reach the database", "source": "tests", "where": "t", "labels": [], "expect": "deny", "port": 5432,
         "result": "FAIL", "reason": "laptop reached db:5432", "pairs": [{"from": "laptop", "to": "db", "probe": "tcp", "result": "FAIL"}]},
        {"name": "the web tier's admin port is closed to engineers", "source": "tests", "where": "t", "labels": [], "expect": "deny", "port": 9000,
         "result": "REFUSED", "reason": "bobs-laptop → server: headscale's copy of the policy leaves out /grants/2 (ip-sets)",
         "pairs": [{"from": "bobs-laptop", "to": "server", "probe": "tcp", "result": "REFUSED",
                    "reason": "headscale refuses ip-sets: rule /grants/2 names ipset:office; headscale's copy of the policy leaves out /grants/2 (ip-sets)",
                    "refusals": [{"engine": "headscale", "capability": "ip-sets", "rule": "/grants/2"},
                                 {"engine": "headscale", "capability": "ip-sets", "rule": "/grants/2", "change": "leaves out"}]},
                   {"from": "laptop", "to": "server", "probe": "tcp", "result": "PASS",
                    "halves": [{"protocol": "tcp", "saw": "blocked", "control": {"from": "server", "alive": True}}]}]},
        {"name": "the web tier reaches the database", "source": "tests", "where": "t", "labels": [], "expect": "allow", "port": 5432,
         "result": "UNKNOWN", "reason": "db's listener changed during the run",
         "pairs": [{"from": "server", "to": "db", "probe": "tcp", "result": "UNKNOWN", "reason": "db's listener changed during the run"}]},
        {"name": "policy test 1", "source": "policy", "where": "p", "labels": [], "expect": "deny", "port": 53, "protocols": ["udp"],
         "result": "REFUSED", "reason": "db has no UDP listener on 53",
         "pairs": [{"from": "laptop", "to": "db", "probe": "tcp", "result": "REFUSED", "reason": "db has no UDP listener on 53"}]},
        {"name": "bob reaches the office", "source": "tests", "where": "t", "labels": [], "expect": "allow", "port": 443,
         "result": "REFUSED", "reason": "headscale can't take an IP set"},
        {"name": "ssh to the server", "source": "tests", "where": "t", "labels": ["slow"], "expect": "allow", "port": 22,
         "skipped": "left out by profile default"},
    ],
    "summary": {"pass": 1, "fail": 1, "unknown": 1, "refused": 3, "skipped": 1}, "exit": 1,
}


# click_line clicks the middle of a line on the map, found through
# Cytoscape's own registry on the container.
def click_line(page, pred):
    at = page.evaluate("""pred => {
        const box = document.querySelector('.map'), cy = box._cyreg.cy;
        const e = cy.edges().filter(x => Object.keys(pred).every(k => x.data(k) === pred[k]))[0];
        if (!e) return null;
        const m = e.midpoint(), pan = cy.pan(), z = cy.zoom(), r = box.getBoundingClientRect();
        return {x: r.left + m.x * z + pan.x, y: r.top + m.y * z + pan.y};
    }""", pred)
    if at is None:
        failures.append("no line on the map for %s" % pred)
        return
    page.mouse.click(at["x"], at["y"])


# expect_lines waits for the map's selected lines to be want.
def expect_lines(page, want, what):
    try:
        page.wait_for_function("""want => JSON.stringify(document.querySelector('.map')._cyreg.cy
            .edges('.sel').map(e => e.data('label'))) === JSON.stringify(want)""", arg=want, timeout=5000)
    except Exception:
        failures.append(what + " didn't select only %s" % want)


def check(cond, what):
    if not cond:
        failures.append(what)


with sync_playwright() as p:
    browser = p.chromium.launch()
    for scheme, width in (("light", 1280), ("dark", 390)):
        ctx = browser.new_context(color_scheme=scheme, viewport={"width": width, "height": 800})
        page = ctx.new_page()
        external, errors = [], []
        page.on("request", lambda r: external.append(r.url) if urlparse(r.url).netloc != origin.netloc else None)
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: errors.append(str(e)))
        if scheme == "light":
            page.goto(link)
        else:
            # The link was traded: a fresh tab without it is told what to do.
            page.goto(origin.scheme + "://" + origin.netloc + "/")
            expect(page.get_by_role("alert")).to_contain_text("Open the link tailsuite up printed")
            ctx.close()
            continue
        expect(page.locator(".state")).to_contain_text("unverified")
        check("#" not in page.url, "the secret stayed in the address bar")
        expect(page.locator(".map canvas").first).to_be_attached()
        expect(page.locator(".summary")).to_contain_text("Waiting for results")
        with open(results, "w") as f:
            json.dump(RUN, f)
        expect(page.locator(".tests li")).to_have_count(7, timeout=10000)
        expect(page.locator(".tests .result.FAIL")).to_have_text("FAIL")
        expect(page.locator(".state")).to_contain_text("results")
        # An outcome says what it means on focus (#89).
        page.locator(".tests .outcome").nth(1).focus()
        expect(page.locator(".tests .outcome").nth(1).locator(".tip")).to_be_visible()
        expect(page.locator(".tests .outcome").nth(1).locator(".tip")).to_contain_text("Failed: the traffic didn't do what the test expects.")
        # So do UNKNOWN, REFUSED and skipped.
        for i, want in ((3, "Unknown: the lab couldn't set up"), (4, "Not run: the lab's engine can't do something this test depends on"), (6, "Skipped: a profile or flag left this test out")):
            page.locator(".tests .outcome").nth(i).focus()
            expect(page.locator(".tests .outcome").nth(i).locator(".tip")).to_contain_text(want)
        # A refused test says why in plain words in the list.
        expect(page.locator(".tests li").nth(2)).to_contain_text("bobs-laptop → server wasn't run: this lab runs on headscale, which can't copy grant 3 (it uses an IP set)")
        # One line per direction, each port marked: ✓ allowed or ✕ blocked,
        # then ? not proven or ! failed.
        lines = page.evaluate("""Object.fromEntries(document.querySelector('.map')._cyreg.cy.edges()
            .map(e => [e.data('from') + '>' + e.data('to'), e.data('label') + ' ' + e.classes().join(' ')]))""")
        check(lines == {"bobs-laptop>server": "TCP 9000 ✕?\nTCP 80 ✓? unproven allows", "laptop>db": "TCP 5432 ✕!\nUDP 53 ✕? fail blocks",
                        "laptop>server": "HTTP 80 ✓\nTCP 9000 ✕ proven allows", "server>db": "TCP 5432 ✓? unproven allows"}, "lines are %s" % lines)
        # Clicking a line says what it means, and picks its tests.
        click_line(page, {"from": "laptop", "to": "db"})
        expect(page.locator(".proves h3")).to_have_text("laptop → db")
        expect(page.locator(".proves")).to_contain_text("One way: what laptop can open on db.")
        expect(page.locator(".proves")).to_contain_text("No rule on the map lets laptop reach db.")
        expect(page.locator(".proves")).to_contain_text("Failed: the test expects laptop to be blocked from db on TCP 5432, but it got through.")
        expect(page.locator(".proves")).to_contain_text("Not run on UDP 53: db has no UDP listener on 53")
        expect(page.locator(".tests li.sel")).to_have_count(2)
        expect(page.locator(".tests li.sel").first).to_contain_text("laptops can't reach the database")
        # A refused pair says, once, which rule the engine can't copy.
        click_line(page, {"from": "bobs-laptop", "to": "server"})
        expect(page.locator(".proves")).to_contain_text("this lab runs on headscale, which can't copy grant 3 (“Bob reaches the office LAN")
        check(page.locator(".proves > ul").inner_text().count("can't copy grant 3") == 1, "the refusal is said twice")
        expect(page.locator(".proves")).to_contain_text("The policy lets bobs-laptop reach server on TCP 80, but no test has sent traffic to prove it.")
        expect(page.locator(".rules li.sel")).to_have_count(1)
        # An UNKNOWN proves nothing: the policy's port stays unverified.
        click_line(page, {"from": "server", "to": "db"})
        expect(page.locator(".proves")).to_contain_text("Not proven either way on TCP 5432: db's listener changed during the run")
        expect(page.locator(".proves")).to_contain_text("The policy lets server reach db on TCP 5432, but no test has sent traffic to prove it.")
        if shots:
            page.screenshot(path=shots + "/desktop-light.png", full_page=True)
        # Picking a test picks its lines.
        page.get_by_role("button", name="the web tier's admin port is closed to engineers").click()
        expect(page.locator(".proves")).to_contain_text("Blocked, as expected: laptop couldn't connect to server on TCP 9000, and server was shown to be up (it answered itself), so the block is real.")
        expect_lines(page, ["TCP 9000 ✕?\nTCP 80 ✓?", "HTTP 80 ✓\nTCP 9000 ✕"], "picking a test")
        # Picking a rule says it in words, and picks the lines it draws.
        page.get_by_role("button", name="grant 1 Engineers reach the web tier over HTTP.").click()
        expect(page.locator(".proves h3")).to_have_text("grant 1")
        expect(page.locator(".proves")).to_contain_text("group:eng can reach tag:prod on TCP 80.")
        expect(page.locator(".proves")).to_contain_text("On the map, that's bobs-laptop → server, laptop → server.")
        expect_lines(page, ["TCP 9000 ✕?\nTCP 80 ✓?", "HTTP 80 ✓\nTCP 9000 ✕"], "picking a rule")
        page.get_by_role("button", name="grant 3 Bob reaches the office LAN").click()
        expect(page.locator(".proves")).to_contain_text("Not on the map: ipset:office names no lab device.")
        # A REFUSED test with no pairs, and a skipped one, say why.
        page.get_by_role("button", name="bob reaches the office", exact=True).click()
        expect(page.locator(".proves")).to_contain_text("headscale can't take an IP set")
        page.get_by_role("button", name="ssh to the server").click()
        expect(page.locator(".proves")).to_contain_text("left out by profile default")
        # By keyboard: the lines as a list.
        page.locator(".paths summary").focus()
        page.keyboard.press("Enter")
        page.get_by_role("button", name="server → db").focus()
        page.keyboard.press("Enter")
        expect(page.locator(".proves h3")).to_have_text("server → db")
        expect_lines(page, ["TCP 5432 ✓?"], "the keyboard's line")
        # The map starts locked: the wheel scrolls the page, not the map.
        expect(page.locator(".lock")).to_have_attribute("aria-pressed", "true")
        zoom = "document.querySelector('.map')._cyreg.cy.zoom()"
        z0 = page.evaluate(zoom)
        box = page.locator(".map").bounding_box()
        page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
        page.mouse.wheel(0, 200)
        time.sleep(0.3)
        check(page.evaluate(zoom) == z0, "a locked map zoomed")
        page.locator(".lock").click()
        expect(page.locator(".lock")).to_contain_text("Unlocked")
        zooms = "document.querySelector('.map')._cyreg.cy.userZoomingEnabled()"
        try:
            page.wait_for_function("() => " + zooms, timeout=5000)
        except Exception:
            failures.append("an unlocked map can't zoom")
        page.locator(".lock").click()
        expect(page.locator(".lock")).to_have_attribute("aria-pressed", "true")
        # Locking again centres it, after the page has drawn.
        page.wait_for_function("() => !" + zooms, timeout=5000)
        page.evaluate("scrollTo(0, 0)")
        # A reload keeps the session, without trading again.
        page.reload()
        expect(page.locator(".tests li")).to_have_count(7, timeout=10000)
        # A fresh link pasted into the open tab is traded, and leaves the
        # address bar.
        page.goto(link2)
        page.wait_for_function("location.hash === ''", timeout=10000)
        expect(page.locator(".tests li")).to_have_count(7, timeout=10000)
        check(not page.locator("[role=alert]").is_visible(), "an error after pasting a fresh link")
        # Phone width, dark: no sideways scroll.
        page.set_viewport_size({"width": 390, "height": 800})
        page.emulate_media(color_scheme="dark")
        time.sleep(0.3)
        check(page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), "the page scrolls sideways at 390px")
        # A tap on a line works at phone width too.
        page.locator(".map").scroll_into_view_if_needed()
        click_line(page, {"from": "laptop", "to": "db"})
        expect(page.locator(".proves h3")).to_have_text("laptop → db")
        if shots:
            page.screenshot(path=shots + "/phone-dark.png", full_page=True)
        bg = page.evaluate("getComputedStyle(document.body).backgroundColor")
        check(bg == "rgb(21, 25, 29)", "dark mode background is " + bg)
        check(not external, "requests outside the UI: %s" % external)
        check(not errors, "console errors: %s" % errors)
        ctx.close()
    browser.close()

if failures:
    print("FAIL:", *failures, sep="\n  ")
    sys.exit(1)
print("ok")
