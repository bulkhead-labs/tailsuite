# The internet, behind an exit node, on the page (#172, decision 0071).
# internet_page_test.go runs it in the pinned Playwright image, as:
#   python3 internet.py <link> <other links, as JSON> [screenshots folder]
# The other links are to pages of the same project in another state: each with the words
# under the box's name, and who the box's label says it's behind.
# /out/run.json is the run to show, and /out/old.json one from before there were
# exit nodes. Synthetic data only.
import json
import os
import shutil
import sys
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright

shots = sys.argv[3] if len(sys.argv) > 3 else ""
failures = []


def check(cond, what):
    if not cond:
        failures.append(what)


# Each group of unproven rows: its title, and words its text has to have.
GROUPS = {
    "Nothing shows that exit-1 was carrying traffic to the internet":
        "exit-1 wasn't on as an exit node, desk wasn't using it, or the check that it forwards to the lab's stand-in for the internet and its own LANs, and nowhere else, failed.",
    "exit-1's filter couldn't be read": "but exit-1's compiled filter couldn't be read",
    "The target refused the connection": "even though the lab's stand-in for the internet was told to, so a block can't be told from a dead service.",
    "The connection opened, then went quiet": "Run the tests again. If it stays so, start a new lab",
    "The target couldn't be shown alive": "so a dead service can't be ruled out.To prove it Run the tests again. If it stays so, start a new lab",
    "The route to internet isn't on": "tofu/ doesn't turn on 0.0.0.0/0 for it, so nobody reaches the internet through it.",
}

# What the page says of a path to the internet that's proven.
ROWS = {
    "Alice gets out": "laptop connected to internet on TCP 443.",
    "Carol stays in": "desk couldn't connect to internet on TCP 443. internet was up (it answered laptop), so the block is real.",
    "Carol stays in on the alternate port": "desk couldn't connect to internet on TCP 8443. internet was up (it answered exit-1 from outside the tailnet), so the block is real.",
}


def put(name, as_="results.json"):
    shutil.copy("/out/" + name, "/out/" + as_ + ".tmp")
    os.replace("/out/" + as_ + ".tmp", "/out/" + as_)


with sync_playwright() as p:
    browser = p.chromium.launch()
    page = browser.new_context(viewport={"width": 1280, "height": 900}).new_page()
    origin, external, errors, waiting = urlparse(sys.argv[1]), [], [], []
    page.on("request", lambda r: external.append(r.url) if urlparse(r.url).netloc != origin.netloc else None)
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))

    # Until the page has its view, it says nothing of an internet.
    page.route("**/api/events", lambda route: waiting.append(route))
    page.goto(sys.argv[1])
    expect(page.locator(".state")).to_have_text("Connecting…")
    page.wait_for_timeout(300)
    check(len(waiting) == 1, "the page asked for its events %d times" % len(waiting))
    check(page.locator(".node").count() == 0, "the map has boxes before there's a view")
    waiting[0].continue_()
    page.unroute("**/api/events")

    box = page.locator('.node-internet[data-node="internet"]')
    expect(box).to_have_count(1, timeout=10000)
    check(box.locator(".node-s").text_content() == "behind exit-1", "the box doesn't name its exit node")
    said = box.get_attribute("aria-label")
    check(said == "internet, behind the exit node exit-1: show its intents", "the box's label is %r" % said)
    check(page.locator(".node").count() == 5, "four devices and the internet are %d boxes" % page.locator(".node").count())
    expect(page.locator('.line[data-from="laptop"][data-to="internet"][data-deny="false"]')).to_have_count(1)
    expect(page.locator(".A-map .A-hint")).to_have_text("Pick a line, a device or the internet to see its intents.")
    text = page.locator(".ui").inner_text()
    check("names no lab device" not in text and page.locator(".ghosts").count() == 0, "something is said not to be in the lab")

    # A run from before there were exit nodes still loads.
    put("old.json")
    expect(page.locator(".state")).to_contain_text("results", timeout=10000)
    expect(page.locator('.row-held[data-to="server"]')).to_have_count(1)
    check(page.locator('.row-held[data-to="internet"], .row-failed[data-to="internet"]').count() == 0, "the older run proves something of the internet")
    expect(box).to_have_count(1)

    put("run.json")
    for title, words in GROUPS.items():
        group = page.locator(".A-group").filter(has=page.locator("h3", has_text=title))
        expect(group).to_have_count(1, timeout=10000)
        got = group.text_content()
        check(words in got, "%r doesn't say %r: %s" % (title, words, got))
        check("lab.yaml declares" not in got and "its LAN " not in got, "%r speaks of a LAN or a declared listener: %s" % (title, got))

    def proven(when):
        for name, words in ROWS.items():
            row = page.locator('.row-held[data-test="%s"]' % name)
            check(row.count() == 1, "%s: %s has %d rows" % (when, name, row.count()))
            for said in row.locator(".row-v").all_text_contents():
                check(said.endswith(words), "%s: %s says %r" % (when, name, said))

    proven("with its results")
    # Picking the box leaves the intents of the internet alone.
    box.click()
    expect(page.locator('.row[data-to="server"]')).to_have_count(0)
    expect(page.locator('.row-held[data-to="internet"]')).to_have_count(3)
    box.click()
    expect(page.locator('.row[data-to="server"]')).to_have_count(1)

    for scheme in ("light", "dark"):
        page.emulate_media(color_scheme=scheme)
        for width in (1280, 390):
            page.set_viewport_size({"width": width, "height": 900})
            wide = page.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth]")
            check(wide[0] <= wide[1], "scrolls sideways at %d px: %s" % (width, wide))
            if shots:
                page.screenshot(path="%s/internet-%d-%s.png" % (shots, width, scheme), full_page=True)
    page.set_viewport_size({"width": 1280, "height": 900})

    # While the next run is on, and once it fails, what's there is the older run's.
    page.locator(".A-run .run-btn").click()
    expect(page.locator(".A-older")).to_have_text("From the run before this one", timeout=5000)
    proven("while a run is on")
    open("/out/fail", "w").close()
    expect(page.locator(".run-failed")).to_contain_text("the lab went away", timeout=10000)
    expect(page.locator(".A-older")).to_have_text("From the run before this one")
    proven("after a run that failed")

    check(not errors, "console errors: %s" % errors)
    # Once the lab is gone the page says so, and can't start anything.
    open("/out/gone", "w").close()
    expect(page.locator(".state")).to_contain_text("Disconnected", timeout=10000)
    expect(page.get_by_role("alert").first).to_be_visible()
    expect(page.locator(".A-run .run-btn")).to_be_disabled()
    expect(box).to_have_count(1)
    proven("once disconnected")
    check(not external, "requests outside the UI: %s" % external)

    # In every state the page says who the internet is behind, and never that the lab has a
    # stand-in there: on some engines, and with two exit nodes on, it has none.
    for name, link, under, behind in json.loads(sys.argv[2]):
        other = browser.new_context(viewport={"width": 1280, "height": 900}).new_page()
        other.goto(link)
        if not behind:
            expect(other.locator(".node").first).to_be_visible(timeout=10000)
            check(other.locator(".node-internet").count() == 0, "%s: there's a box for the internet" % name)
        else:
            box = other.locator('.node-internet[data-node="internet"]')
            expect(box).to_have_count(1, timeout=10000)
            check(box.locator(".node-s").text_content() == under, "%s: the box says %r" % (name, box.locator(".node-s").text_content()))
            check(box.get_attribute("aria-label") == "internet, %s: show its intents" % behind, "%s: the box's label is %r" % (name, box.get_attribute("aria-label")))
        labels = other.locator("[aria-label]").evaluate_all("es => es.map((e) => e.getAttribute('aria-label'))")
        said = " ".join(labels) + other.locator(".ui").inner_text()
        check("stand-in" not in said, "%s: the page speaks of a stand-in: %s" % (name, said))
        map_says = "The lab: its devices, and a line for every pair a test or a rule names" + (", to the internet too" if behind else "")
        check(map_says in labels, "%s: the map's label isn't %r: %s" % (name, map_says, labels))
    browser.close()

if failures:
    print("FAIL:", *failures, sep="\n  ")
    sys.exit(1)
print("ok")
