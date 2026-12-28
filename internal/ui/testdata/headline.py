# The run's headline on the page (#33, decision 0050). headline_test.go runs
# it in the pinned Playwright image, against a server for each template, as:
#   python3 headline.py <startup's link> <wide-open's link> [screenshots folder]
# Each template has a folder in /out with the runs to show. Synthetic data
# only.
import json
import os
import sys
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright

shots = sys.argv[3] if len(sys.argv) > 3 else ""
failures = []

# What a person reads, word for word. The page must also show the strings of
# whatever run it's given, so a word changed on one side only is caught.
SAYS = {
    "startup": {
        "run": ["3 of 9 paths are open, 4 are closed, and 2 couldn't be proven.",
                "4 devices. 1 of the open paths reaches an admin port (Postgres, 5432). "
                "1 more path to an admin port couldn't be proven.",
                "This policy has no allow-all rule (* to * on every port)."],
        "failed": ["4 of 9 paths are open, 3 are closed, and 2 couldn't be proven.",
                   "4 devices. 2 of the open paths reach an admin port (Postgres, 5432). "
                   "1 more path to an admin port couldn't be proven.",
                   "This policy has no allow-all rule (* to * on every port)."],
        "one": ["Open paths weren't checked in this run (test engineers reach the web tier).",
                "This policy has no allow-all rule (* to * on every port)."],
        "h1": {"run": "No intent failed.", "failed": "2 intents failed.", "one": "No intent failed.",
               "refused": "No intent failed."},
    },
    "wide-open": {
        "run": ["All 9 paths checked are open.",
                "4 devices. 3 of the open paths reach an admin port (Postgres, 5432).",
                "This policy is allow-all: grant 1 lets every device reach every other on every port."],
        "failed": ["All 9 paths checked are open.",
                   "4 devices. 3 of the open paths reach an admin port (Postgres, 5432).",
                   "This policy is allow-all: grant 1 lets every device reach every other on every port."],
        "one": ["Open paths weren't checked in this run (test engineers reach the web tier).",
                "This policy is allow-all: grant 1 lets every device reach every other on every port."],
        "h1": {"run": "All 3 intents held.", "failed": "1 intent failed.", "one": "No intent failed.",
               "refused": "No intent failed."},
    },
}
REFUSED = ["None of the 9 paths could be proven open or closed.",
           "4 devices. None of the 3 paths to an admin port (Postgres, 5432) could be proven open or closed.",
           "Can't tell whether this policy is allow-all: tofu/ isn't tailsuite's module alone, so this policy may not be what it applies."]
UNIT = "A path is one device reaching one other on one port and protocol that lab.yaml declares."


def check(cond, what):
    if not cond:
        failures.append(what)


def lines(page):
    """The page's lines, as written: text-transform doesn't change these."""
    return page.locator(".A-open > *").evaluate_all("els => els.map(e => e.textContent)")


def order(page):
    """The parts of the top of the page, from the top down."""
    return page.locator(".A-top > *").evaluate_all("""els => els
        .map(e => [e.getBoundingClientRect().top, e.matches('.A-open') ? 'open' : e.matches('.A-head') ? 'head'
            : e.querySelector('.A-tally') ? 'tally' : e.matches('.A-run') ? 'run' : e.className])
        .sort((a, b) => a[0] - b[0]).map(x => x[1])""")


def show(page, template, run, h1):
    """Save a run as the server's results, and wait until the page has it.
    Its version is only a name for the wait: the page shows it as it is."""
    show.n += 1
    run = dict(run, version="headscale 0.29.6, shown %d" % show.n)
    path = "/out/%s/results.json" % template
    with open(path + ".tmp", "w") as f:
        json.dump(run, f)
    os.replace(path + ".tmp", path)
    expect(page.locator(".state")).to_contain_text("shown %d," % show.n, timeout=10000)
    expect(page.locator(".A-head h1")).to_have_text(h1)


show.n = 0

with sync_playwright() as p:
    browser = p.chromium.launch()
    for template, link in (("startup", sys.argv[1]), ("wide-open", sys.argv[2])):
        says, origin = SAYS[template], urlparse(link)
        runs = {}
        for name in ("run", "failed", "one", "refused"):
            with open("/out/%s/%s.json" % (template, name)) as f:
                runs[name] = json.load(f)
        ctx = browser.new_context(color_scheme="light", viewport={"width": 1280, "height": 800})
        page = ctx.new_page()
        external, errors = [], []
        page.on("request", lambda r: external.append(r.url) if urlparse(r.url).netloc != origin.netloc else None)
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(link)
        expect(page.locator(".A-head h1")).to_have_text("Nothing has run yet.")
        check(page.locator(".A-open").count() == 0, "%s: a headline before any run" % template)

        for name in ("run", "refused", "failed", "one"):
            run, h, what = runs[name], runs[name]["headline"], "%s, %s" % (template, name)
            show(page, template, run, says["h1"][name])
            # The three lines, as the JSON has them, and as they should read.
            told = [s for s in (h["title"], h.get("detail"), h["policy"]) if s]
            check(told == (REFUSED if name == "refused" else says[name]), "%s: the run says %r" % (what, told))
            want = told + ([UNIT] if h.get("detail") else [])
            check(lines(page) == want, "%s: the page says %r, want %r" % (what, lines(page), want))
            # They lead when nothing failed. A failed test always does.
            leads = name in ("run", "refused")
            check(h["leads"] == leads, "%s: leads is %s" % (what, h["leads"]))
            at = [x for x in order(page) if x in ("open", "head", "tally", "run")]
            check(at == (["open", "head", "tally", "run"] if leads else ["head", "tally", "open", "run"]),
                  "%s: from the top down it's %s" % (what, at))
            check(page.locator("h1").count() == 1 and page.locator(".A-open h2").count() == 1,
                  "%s: the tests' verdict isn't the only h1" % what)
            red = page.locator(".A-head h1.is-failed").count()
            check(red == (1 if name == "failed" else 0), "%s: %d red headlines" % (what, red))
            # Color means a verdict, and an open path isn't one.
            colors = page.evaluate("""() => {
                const css = (v) => { const e = document.createElement('i'); e.style.color = `var(${v})`;
                    document.querySelector('.ui').append(e); const c = getComputedStyle(e).color; e.remove(); return c; };
                return { plain: [css('--bh-text'), css('--bh-muted')], used: [...document.querySelectorAll('.A-open, .A-open *')]
                    .flatMap(e => { const s = getComputedStyle(e); return [s.color, s.backgroundColor]; }) };
            }""")
            check(set(colors["used"]) <= set(colors["plain"] + ["rgba(0, 0, 0, 0)"]), "%s: colored: %s" % (what, colors))
            for scheme in ("light", "dark"):
                page.emulate_media(color_scheme=scheme)
                for width in (1280, 390):
                    page.set_viewport_size({"width": width, "height": 800})
                    wide = page.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth]")
                    check(wide[0] <= wide[1], "%s: scrolls sideways at %d px: %s" % (what, width, wide))
                    cut = page.locator(".A-open > *").evaluate_all("els => els.filter(e => e.scrollWidth > e.clientWidth + 1).length")
                    check(cut == 0, "%s: a line is cut off at %d px" % (what, width))
                    if shots:
                        page.screenshot(path="%s/headline-%s-%s-%d-%s.png" % (shots, template, name, width, scheme))
            page.emulate_media(color_scheme="light")
            page.set_viewport_size({"width": 1280, "height": 800})

        # Whatever the run says, the page prints: it doesn't write its own.
        other = json.loads(json.dumps(runs["run"]))
        other["headline"].update(title="Another title <b>.", detail="Another detail.", policy="Another policy line.")
        show(page, template, other, says["h1"]["run"])
        check(lines(page) == ["Another title <b>.", "Another detail.", "Another policy line.", UNIT],
              "%s: the page doesn't show the run's own lines: %r" % (template, lines(page)))

        # Findings the baseline pack may add (#32) change nothing here.
        show(page, template, runs["run"], says["h1"]["run"])
        top = page.locator(".A-top").inner_html()
        extra = dict(runs["run"], baseline={"standIns": [{"from": "laptop", "to": "db", "port": 6379, "state": "open"}]})
        show(page, template, extra, says["h1"]["run"])
        check(page.locator(".A-top").inner_html() == top, "%s: a baseline key changed the top of the page" % template)

        # A run saved by an older version has cells and no headline: the page
        # is as it was then, and works nothing out.
        old = {k: v for k, v in runs["run"].items() if k != "headline"}
        show(page, template, old, says["h1"]["run"])
        check(page.locator(".A-open").count() == 0, "%s: an older run has a headline" % template)
        check(order(page) == ["head", "tally", "run"], "%s: an older run's page: %s" % (template, order(page)))
        check("paths" not in page.locator(".A-top").inner_text().lower(), "%s: an older run counts paths" % template)

        check(not external, "%s: requests outside the UI: %s" % (template, external))
        check(not errors, "%s: console errors: %s" % (template, errors))
        ctx.close()
    browser.close()

if failures:
    print("FAIL:", *failures, sep="\n  ")
    sys.exit(1)
print("ok")
