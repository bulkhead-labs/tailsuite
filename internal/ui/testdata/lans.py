# Machines behind subnet routers on the page (#232, decision 0066).
# lans_page_test.go runs it in the pinned Playwright image, as:
#   python3 lans.py <link> [screenshots folder]
# /out/run.json is the run to show. Synthetic data only.
import os
import shutil
import sys
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright

shots = sys.argv[2] if len(sys.argv) > 2 else ""
failures = []


def check(cond, what):
    if not cond:
        failures.append(what)


# Each group of unproven rows: its title, and words its text has to have.
GROUPS = {
    "headscale doesn't support two routers with a route to the same place":
        "This lab runs on headscale. It doesn't support two routers with a route to the same place, which this needs.",
    "Nothing shows that office-router was carrying traffic to its LAN": "the router of nas didn't serve the route, or the check that it forwards to its LANs and nowhere else failed",
    "office-router's filter couldn't be read": "but office-router's compiled filter couldn't be read",
    "The route to scale isn't on": "depot-router advertises 10.30.0.0/16, and tofu/ doesn't turn it on, so nobody reaches scale through it.",
    "The source is the router of that LAN": "office-router is the router of the LAN office",
    "The source is an exit node": "office-router is an exit node, so what it sends to the internet never goes through the tailnet.",
    "The lab sends nothing from printer": "printer is behind a subnet router, and the lab sends nothing from there.",
    "nas is both a machine on a LAN and a host": "In the policy's own tests, nas is the policy's host, and nothing in the lab has that host's address. The machine that lab.yaml calls nas is another one.",
}

# What the page says of a path to a machine that's proven.
ROWS = {
    "The office can print": "laptop connected to printer on TCP 9100.",
    "Guests can't print": "guest couldn't connect to printer on TCP 9100. printer was up (it answered laptop), so the block is real.",
    "Nobody opens the printer's shell": "couldn't connect to printer on TCP 22. printer was up (it answered office-router from inside the LAN), so the block is real.",
}

# What the page says when the target may be a machine: the cause, which of its
# sentences, the row, and words that have to be there.
WORDS = [
    ("unresolved", "prove", {"identity": "no-device", "side": "to", "test": {"to": "x"}}, "Add a device for x to lab.yaml, or a host on one of its LANs, or fix the test's to."),
    ("unresolved", "prove", {"identity": "no-device", "side": "from", "test": {"from": "x"}}, "Add a device for x to lab.yaml, or fix the test's from."),
    ("unresolved", "prove", {"identity": "lan-conflict", "side": "to", "test": {"to": "x"}}, "Add a device with that host's address to lab.yaml, or a host on one of its LANs. If the policy means the machine, correct the machine's ip in lab.yaml."),
    ("unresolved", "prove", {"identity": "lan-conflict", "side": "from", "test": {"from": "x"}}, "Add a device with that host's address to lab.yaml. The lab sends nothing from a LAN's machine."),
    ("unresolved", "title", {"identity": "no-host", "side": "to", "test": {"to": "10.20.0.0/29"}}, "No machine on that LAN is at 10.20.0.0/29"),
    ("unresolved", "text", {"identity": "no-host", "side": "to", "test": {"to": "10.20.0.0/29"}}, "none of its hosts is there"),
    ("unresolved", "prove", {"identity": "no-host", "side": "to", "test": {"to": "10.20.0.0/29"}}, "Add a host there to its LAN in lab.yaml"),
    ("unresolved", "text", {"identity": "unclear", "side": "to", "test": {"to": "x"}}, "x names nothing in the lab for sure"),
    ("unresolved", "prove", {"identity": "unclear", "side": "to", "test": {"to": "x"}}, "such as by a name lab.yaml has"),
    ("own-exit", "text", {}, "never goes through the tailnet"),
    ("own-exit", "prove", {}, "Test from a device that isn't an exit node."),
    ("unresolved", "text", {"identity": "unbuildable", "side": "to", "test": {"to": "autogroup:internet"}}, "autogroup:internet is behind an exit node, and lab.yaml has none."),
    ("unresolved", "prove", {"identity": "unbuildable", "side": "to", "test": {"to": "autogroup:internet"}}, "Write exit_node: true in lab.yaml"),
    ("unresolved", "text", {"identity": "unbuildable", "side": "from", "test": {"from": "autogroup:internet"}}, "is only ever a destination"),
    ("unresolved", "text", {"identity": "unbuildable", "side": "to", "test": {"to": "ipset:x"}}, "ipset:x isn't something the lab builds"),
    ("route-not-enabled", "text", {"to": "printer"}, "nobody reaches it through its router"),
    ("no-listener", "prove", {"to": "printer"}, "Add the listener to the target in lab.yaml."),
    ("no-listener", "prove", {"to": "printer", "port": 9100, "half": {"protocol": "udp"}, "pair": {"through": {"lan": "office"}}, "test": {"source": "tests", "protocols": ["tcp", "udp"]}},
     "Add { udp: 9100 } to lans.office.hosts.printer.listen in lab.yaml, or give the test probe: tcp if only TCP matters."),
    ("no-listener", "prove", {"to": "db", "port": 53, "half": {"protocol": "udp"}, "test": {"source": "policy", "protocols": ["tcp", "udp"]}},
     "Add { udp: 53 } to devices.db.listen in lab.yaml, or give the policy's test \"proto\": \"tcp\" if only TCP matters."),
    ("no-ssh-server", "text", {"to": "printer", "half": {"protocol": "tcp"}, "pair": {"through": {"router": "office-router", "lan": "office"}}},
     "printer is behind office-router and runs no Tailscale, so it has no Tailscale SSH server to log in to"),
    ("no-ssh-server", "prove", {"to": "printer", "half": {"protocol": "tcp"}, "pair": {"through": {"router": "office-router", "lan": "office"}}},
     "Test a login to a device, or who reaches port 22 there, with no login."),
    ("no-ssh-server", "prove", {"to": "server", "half": {"protocol": "tcp"}, "pair": {}}, "ssh: true under devices.server"),
    ("other-peer", "text", {}, "shown to be from the target"),
    ("target-refused", "prove", {"half": {"protocol": "tcp"}}, "starts on the target"),
    ("control-dead", "text", {"half": {"protocol": "icmp"}}, "a target that answers none"),
    ("filter-may-admit", "title", {"half": {"protocol": "tcp"}, "pair": {"through": {"router": "office-router", "lan": "office"}}}, "office-router's filter may admit the source"),
    ("filter-may-admit", "text", {"half": {"protocol": "tcp"}, "pair": {"through": {"router": "office-router", "lan": "office"}}}, "but office-router's compiled filter has a rule"),
    ("filter-may-admit", "title", {"half": {"protocol": "tcp"}, "pair": {}}, "The target's filter may admit the source"),
]

with sync_playwright() as p:
    browser = p.chromium.launch()
    page = browser.new_context(viewport={"width": 1280, "height": 900}).new_page()
    origin, external, errors = urlparse(sys.argv[1]), [], []
    page.on("request", lambda r: external.append(r.url) if urlparse(r.url).netloc != origin.netloc else None)
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(sys.argv[1])
    expect(page.locator(".A-head h1")).to_have_text("Nothing has run yet.")

    expect(page.locator(".ui")).to_contain_text("checks every path between devices at the end")
    expect(page.locator(".A-warnings")).to_have_count(0)  # up has said them in the terminal

    # Every machine is a box with its LAN's name, and the devices look as ever.
    for name, lan in (("printer", "office"), ("nas", "office"), ("scale", "depot")):
        box = page.locator('.node-lan[data-node="%s"]' % name)
        expect(box).to_have_count(1)
        check(box.locator(".node-s").text_content() == "LAN " + lan, "%s's box doesn't name its LAN" % name)
        said = box.get_attribute("aria-label")
        check(said == "%s, on the LAN %s behind %s-router: show its intents" % (name, lan, lan), "%s's label is %r" % (name, said))
    check(page.locator(".node:not(.node-lan)").count() == 5, "the lab's five devices aren't five boxes")
    # The rule to the LAN's range draws a line, and names something in the lab.
    expect(page.locator('.line[data-from="laptop"][data-to="printer"][data-deny="false"]')).to_have_count(1)
    expect(page.locator('.line[data-from="laptop"][data-to="nas"][data-policy="true"]')).to_have_count(1)
    check("names no lab device" not in page.locator(".ui").inner_text(), "a rule for a LAN's range names nothing")

    expect(page.locator(".A-map .A-hint")).to_have_text("Pick a line, a device or a machine to see its intents.")

    for cause, part, row, words in WORDS:
        said = page.evaluate("async ([cause, part, row]) => (await import('/words.mjs')).CAUSE[cause][part](row)", [cause, part, row])
        check(words in said, "%s's %s doesn't say %r: %s" % (cause, part, words, said))

    for view, words in (({"internet": True}, "every path between devices"), ({}, "checks every path at the end")):
        said = page.evaluate("async (view) => (await import('/matrix.mjs')).matrixOf(view, null).text", view)
        check(words in said, "with %s, the matrix says %r" % (view, said))

    shutil.copy("/out/run.json", "/out/results.json.tmp")
    os.replace("/out/results.json.tmp", "/out/results.json")
    expect(page.locator(".state")).to_contain_text("results", timeout=10000)
    for title, text in GROUPS.items():
        group = page.locator(".A-group").filter(has_text=title)
        expect(group).to_have_count(1)
        check(text in group.text_content(), "%r doesn't say %r: %s" % (title, text, group.text_content()))
    for name, words in ROWS.items():
        rows = page.locator('.row[data-test="%s"]' % name)
        check(rows.count() == (4 if "Nobody" in name else 1), "%s has %d rows" % (name, rows.count()))
        for said in rows.locator(".row-v").all_text_contents():
            check(said.endswith(words), "%s says %r" % (name, said))
    check(page.locator('.row-held[data-from="laptop"][data-to="server"]').count() == 1, "the path between devices didn't hold")
    expect(page.locator(".A-tally + .A-unit")).to_contain_text("An intent is one device reaching one other, or a machine behind one, on one port")
    # What's counted is said to be between devices, and the run says what isn't.
    # A router, and a machine behind one, are in the lab whatever a test of them says.
    check(page.locator(".ghosts").count() == 0, "a box of the map is said not to be in the lab")
    expect(page.locator(".A-open")).to_contain_text("paths checked between devices")
    expect(page.locator(".A-warnings")).to_contain_text("Machines behind routers aren't in the matrix or the baseline yet (#173)")
    # A route that an approver may turn on in production and tofu/ doesn't list (#44).
    expect(page.locator(".A-warnings b")).to_have_text("Warnings from this run")
    approved = page.locator(".A-warnings li").filter(has_text="autoApprovers")
    expect(approved).to_have_count(1)
    expect(approved).to_contain_text("policy.hujson, line 6: autoApprovers.routes has tag:router for 10.0.0.0/8, so Tailscale may turn on office-router's 10.20.0.0/24 "
                                     "without anyone approving it, and tofu/tailnet.auto.tfvars doesn't list 10.20.0.0/24 for office-router.")

    for scheme in ("light", "dark"):
        page.emulate_media(color_scheme=scheme)
        for width in (1280, 390):
            page.set_viewport_size({"width": width, "height": 900})
            wide = page.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth]")
            check(wide[0] <= wide[1], "scrolls sideways at %d px: %s" % (width, wide))
            if shots:
                page.screenshot(path="%s/lans-%d-%s.png" % (shots, width, scheme), full_page=True)
    check(not external, "requests outside the UI: %s" % external)
    check(not errors, "console errors: %s" % errors)
    browser.close()

if failures:
    print("FAIL:", *failures, sep="\n  ")
    sys.exit(1)
print("ok")
