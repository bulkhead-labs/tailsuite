# SSH logins on the page (#221). logins_test.go runs it in the pinned Playwright
# image, as:
#   python3 logins.py <link> [screenshots folder]
# /out/run.json is the run of internal/suite/testdata/logins. Synthetic data only.
import copy
import json
import os
import sys

from playwright.sync_api import expect, sync_playwright

shots = sys.argv[2] if len(sys.argv) > 2 else ""
failures = []


def check(ok, what):
    if not ok:
        failures.append(what)


def same(what, got, want):
    check(got == want, "%s:\n    %r, want\n    %r" % (what, got, want))


with open("/out/run.json") as f:
    BASE = json.load(f)
OWN_WORD = ("vault's filter lets no other device of this lab in on TCP 22, so all that shows its SSH server was "
            "running is its own Tailscale client's word.")

# Every test's sentence, and what the page says came of it.
ROWS = {
    "laptop logs in as root": ("laptop should log in to server as root", "The allow held. laptop logged in to server as root."),
    "laptop logs in as admin": ("laptop should log in to server as admin", "The allow held. laptop logged in to server as admin."),
    "phone logs in as deploy": ("phone should log in to server as deploy", "The allow held. phone logged in to server as deploy."),
    "phone reaches the server": ("phone should connect to server on TCP 22", "The allow held. phone connected to server on TCP 22."),
    "phone can't log in as root": ("phone should not log in to server as root",
        "The block held. phone couldn't log in to server as root. It was refused at the SSH rule: server's SSH server "
        "answered phone, and turned this login down."),
    "kiosk can't log in as root": ("kiosk should not log in to server as root",
        "The block held. kiosk couldn't log in to server as root. It was refused at the SSH rule: server's SSH server "
        "answered kiosk, and turned this login down."),
    "the server logs in to the database": ("server should log in to db as root", "The allow held. server logged in to db as root."),
    "laptop can't log in to the database": ("laptop should not log in to db as root",
        "The block held. laptop couldn't log in to db as root. It was refused at the network: nothing from laptop gets "
        "through to port 22. db's SSH server was up: it answered server."),
    "phone can't log in to the database": ("phone should not log in to db as root",
        "The block held. phone couldn't log in to db as root. It was refused at the network: nothing from phone gets "
        "through to port 22. db's SSH server was up: it answered server."),
    "phone can't reach the database's SSH server": ("phone should not connect to db on TCP 22",
        "The block held. phone couldn't connect to db on TCP 22. db was up (it answered server), so the block is real."),
    "laptop logs in to its owner's desk": ("laptop should log in to desk as alice", "The allow held. laptop logged in to desk as alice."),
    "nobody logs in to the vault": ("laptop should not log in to vault as root",
        "The block held. laptop couldn't log in to vault as root. It was refused at the network: nothing from laptop gets "
        "through to port 22. " + OWN_WORD),
    "alice is held up as ops": ("laptop should need a check to log in to server as ops",
        "The check held. server's SSH server asked laptop for a check before the login as ops. The lab never completes one."),
    "policy sshTests[0]: bob@example.com → tag:prod as deploy": ("phone should log in to server as deploy",
        "The allow held. phone logged in to server as deploy."),
    "policy sshTests[0]: bob@example.com → tag:prod as root": ("phone should not log in to server as root",
        "The block held. phone couldn't log in to server as root. It was refused at the SSH rule: server's SSH server "
        "answered phone, and turned this login down."),
    # Nobody can try these. The first names no login, and is no test of the port.
    "policy sshTests[0]: bob@example.com → tag:prod as nobody named, in its accept": ("bob@example.com should log in to tag:prod", "Couldn't be tested here. "),
    "policy sshTests[1]: bob@example.com → tag:prod as Root": ("bob@example.com should log in to tag:prod as Root", "Couldn't be tested here. "),
    "policy sshTests[2]: bob@example.com → tag:kiosk as root": ("bob@example.com should not log in to tag:kiosk as root", "Couldn't be tested here. "),
}
LOGINS = [name for name, (says, _) in ROWS.items() if " log in to " in says]

NEW_LAB = "start a new lab: tailsuite down, then tailsuite up."
FIX_SERVER = "Run the tests again. If something turned Tailscale SSH off on that device, " + NEW_LAB
# Why those three aren't tested, and what would prove them.
WHY = {
    "The policy's test doesn't say enough to try it": (
        "Its accept has an empty login or a null, so nobody can say whose login it's about.",
        "Write what the policy's test leaves out, or remove the test, then run the tests again."),
    "The lab can't try this login": (
        "Its login is Root, and the lab can't make an account with that name, or can't tell whose it is: write an "
        "account's name, such as root or deploy (a lower-case letter or _, then up to 31 of a-z, 0-9, \".\", \"_\" and \"-\").",
        "Do what it says about the name, then run the tests again."),
    "No Tailscale SSH server there in this lab": (
        "kiosk runs no Tailscale SSH server in the lab, so nobody can log in there; add ssh: true under devices.kiosk in lab.yaml.",
        "Do what it says. If that changes lab.yaml, " + NEW_LAB),
}
# Every cause that can stop a login which the lab tried or would have tried. The
# words fit an SSH server: no listener of lab.yaml's, and never a TCP probe.
CAUSES = {
    "probe-error": ("The SSH server gave no answer that counts",
        "Nothing that came back shows what the policy does. The technical detail says what happened.",
        "Run the tests again; if it keeps failing, the lab's nodes need a look."),
    "other-peer": ("Something else answered",
        "An answer came back that couldn't be shown to be from the target, so the result can't be trusted.",
        "Check the lab's addresses and listeners, then run the tests again."),
    "silent": ("The connection opened, then went quiet",
        "The target accepted the connection but never answered, so the result is unknown.", FIX_SERVER),
    "target-refused": ("The target refused the connection",
        "Nothing listened on that port, even though lab.yaml gives the device an SSH server, so a block can't be told from a dead service.", FIX_SERVER),
    "filter-may-admit": ("The target's filter may admit the source",
        "The probe was blocked, but the target's compiled filter has a rule that might let the source in, so the block may be "
        "the lab's fault rather than the policy's.", "Run the tests again, after the lab's peers have settled."),
    "filter-unreadable": ("The target's filter couldn't be read",
        "The probe was blocked, but the target's compiled filter couldn't be read to rule out a lab fault, so the block isn't proven.",
        "Run the tests again; if it keeps failing, check the engine's filter dump."),
    "control-dead": ("The target couldn't be shown alive",
        "The probe was blocked, but nothing showed the target's SSH server running, so a dead one can't be ruled out.", FIX_SERVER),
    "no-ssh-server": ("No Tailscale SSH server there in this lab",
        "server runs no Tailscale SSH server in this lab, so nobody can log in there, whatever the policy says.",
        "Check that lab.yaml has ssh: true under devices.server, then " + NEW_LAB),
    "no-account": ("server has no account root in this lab",
        "A server without the account can refuse a login that the policy allows, in the policy's own words. So nothing here shows what the policy does.",
        "Run the tests again: each run makes the accounts its logins need. If this one can't be made, the technical detail says why."),
    "ssh-may-accept": ("The server's SSH rules may let this login in",
        "The SSH server refused the login, but the rules it holds have one that might let it in. So the refusal may be the lab's fault rather than the policy's.",
        "Run the tests again."),
    "ssh-unreadable": ("The server's SSH rules can't be vouched for",
        "The SSH server answered, but nothing shows that the rules it holds are this policy's: they couldn't be read, or they're another run's.",
        "Run the tests again, with nothing else changing the lab's policy."),
    "ssh-rules-differ": ("The server's answer isn't what the SSH rules say",
        "The SSH server let the login in, refused it or asked for a check, and the policy's ssh rules, as tailsuite reads them, say "
        "something else. So the lab may not hold what the policy says, and the answer isn't proven.",
        "Run the tests again. If the answer stays, the lab's engine takes one of those rules for more or less than it says, and only a change to tailsuite can prove this."),
}
# What an engine can't do, by its refusals.
REFUSALS = [
    ([{"engine": "tailscale", "capability": "ssh"}], "tailscale doesn't support SSH servers and logins",
     "This lab runs on tailscale. It doesn't support SSH servers and logins, which this needs.",
     "This needs an engine that takes SSH servers and logins. tailsuite capabilities lists what each one takes."),
    ([{"engine": "tailscale", "capability": "ssh-check"}], "tailscale doesn't support SSH check mode",
     "This lab runs on tailscale. It doesn't support SSH check mode, which this needs.",
     "This needs an engine that takes SSH check mode. tailsuite capabilities lists what each one takes."),
    # headscale takes ssh rules, and not this one.
    ([{"engine": "headscale", "capability": "ssh", "rule": "/ssh/1", "change": "leaves out"}], "headscale can't copy SSH rule 2",
     "This lab runs on headscale, which can't copy SSH rule 2 as it's written. That rule could change who may log in, so "
     "the lab's answer might not match your real tailnet.",
     "Write SSH rule 2 another way: the technical detail says what the engine's copy can't have."),
    ([{"capability": "unclear-name", "rule": "/ssh/0", "reason": "has Root in its users, and nobody can tell whose it is"}],
     "tailsuite can't tell who a name means", "SSH rule 1 has Root in its users, and nobody can tell whose it is.",
     "Do what it says about the name, then run the tests again."),
]


def row(page, name):
    """One row's sentence and verdict, as they're read."""
    r = page.locator('.row[data-test="%s"]' % name)
    check(r.count() == 1, "%s has %d rows" % (name, r.count()))
    return r.first.locator(".say").inner_text(), r.first.locator(".row-v").text_content()


def show(page, run):
    show.n += 1
    run = dict(run, version="headscale 0.29.6, shown %d" % show.n)
    with open("/out/results.json.tmp", "w") as f:
        json.dump(run, f)
    os.replace("/out/results.json.tmp", "/out/results.json")
    expect(page.locator(".state")).to_contain_text("shown %d," % show.n, timeout=10000)


show.n = 0


def never(page, when):
    """What no row of a login may say, whatever came of it."""
    for name in LOGINS:
        r = page.locator('.row[data-test="%s"]' % name)
        for i in range(r.count()):
            text = r.nth(i).text_content().replace(OWN_WORD, "")  # that one is about the port
            for wrong in ("TCP probe", "TCP 22", "connect to", "grant ", "listener"):
                check(wrong not in text, "%s: the row of %s says %r: %s" % (when, name, wrong, text))
    # A login that was asked for a check did neither what an allow says nor its opposite.
    check("opposite" not in page.locator("#app").text_content(), "%s: the page says that traffic did the opposite" % when)
    for text in page.locator(".A-why").all_text_contents():
        for wrong in ("TCP probe", "no TCP", "#59"):
            check(wrong not in text, "%s: a reason says %r: %s" % (when, wrong, text))


def screenshot(page, name):
    if not shots:
        return
    for scheme, width in (("light", 1280), ("dark", 1280), ("light", 390)):
        page.set_viewport_size({"width": width, "height": 800})
        page.emulate_media(color_scheme=scheme)
        page.wait_for_timeout(250)
        page.screenshot(path="%s/logins-%s-%d-%s.png" % (shots, name, width, scheme), full_page=True)
    page.set_viewport_size({"width": 1280, "height": 800})
    page.emulate_media(color_scheme="light")


def one(result, cause="halves", half=None, refusals=None, expect="deny"):
    """The base run, with another end for phone's login as root."""
    run = copy.deepcopy(BASE)
    test = next(t for t in run["tests"] if t["name"] == "phone can't log in as root")
    test["result"], test["expect"] = result, expect
    pair = test["pairs"][0]
    pair["result"], pair["cause"] = result, cause
    pair["halves"] = [dict({"protocol": "tcp", "probe": "ssh"}, **half)] if half else []
    if refusals:
        pair["refusals"] = refusals
    return run


def group(page, name):
    """Why a test isn't proven: its group's title, reason and what would prove it."""
    g = page.locator(".A-group", has=page.locator('.row[data-test="%s"]' % name))
    check(g.count() == 1, "%s is in %d groups" % (name, g.count()))
    title = g.first.locator("h3").evaluate("e => e.firstChild.textContent")
    fix = g.first.locator(".fix")
    return title, g.first.locator(".why > p").first.text_content(), fix.text_content().replace("To prove it ", "", 1) if fix.count() else ""


def before(page):
    never(page, "before a run")
    for name, (says, _) in ROWS.items():
        same("before a run, " + name, row(page, name)[0], says)
    chips = page.locator('.line[data-line="phone>server>not"] .chip, .line[data-line="phone>server>may"] .chip').evaluate_all(
        "els => els.map(e => e.dataset.port)")
    same("the map's labels from phone to server", sorted(set(chips)), ["22", "ssh deploy", "ssh root"])


def suite(page):
    show(page, BASE)
    never(page, "after a run")
    for name, want in ROWS.items():
        same(name, row(page, name), want)
    for name, title in (("policy sshTests[0]: bob@example.com → tag:prod as nobody named, in its accept", "The policy's test doesn't say enough to try it"),
                        ("policy sshTests[1]: bob@example.com → tag:prod as Root", "The lab can't try this login"),
                        ("policy sshTests[2]: bob@example.com → tag:kiosk as root", "No Tailscale SSH server there in this lab")):
        same("why " + name, group(page, name), (title,) + WHY[title])
    # A login says nothing of a network rule. phone has a test of the port, and
    # laptop only has logins.
    bare = [" ".join(t.lstrip("·").split()) for t in page.locator(".A-bare > li").all_text_contents()]
    check(any(t.startswith("laptop can connect to server on TCP 22") for t in bare), "laptop's logins passed for a test of the port: %s" % bare)
    check(not any(t.startswith("phone can connect to server on TCP 22") for t in bare), "phone's test of the port isn't one: %s" % bare)
    check("Each grant and ACL the policy writes" in page.locator(".A-sec-rules").text_content(), "the list of rules claims the ssh rules too")
    screenshot(page, "suite")

    # A device with only ssh: true has a column, and its cells say who answered.
    cols = page.locator(".mx-colname").evaluate_all("els => els.map(e => e.textContent)")
    same("the columns", cols, ["db:22", "db:5432", "desk:22", "server:22", "vault:22"])
    for cell, state, traffic in (
            ("phone>server:22/tcp", "open", "phone reached server on TCP 22. Its Tailscale SSH server answered. This doesn't say who may log in."),
            ("laptop>db:5432/tcp", "open", "laptop reached db on TCP 5432. db answered by its own name."),
            ("phone>db:22/tcp", "closed", "phone couldn't reach db on TCP 22. db's filter lets nothing from phone in on TCP 22, and db was up: it answered server in this run."),
            ("laptop>vault:22/tcp", "closed", "laptop couldn't reach vault on TCP 22. vault's filter lets nothing from laptop in on TCP 22. " + OWN_WORD)):
        b = page.locator('.mx-cell[data-cell="%s"]' % cell)
        same(cell, b.get_attribute("data-state"), state)
        b.click()
        same("the panel of " + cell, page.locator(".mx-traffic").text_content(), traffic)
        if shots and cell.startswith("laptop>vault"):
            page.locator(".mx-sec").screenshot(path=shots + "/logins-matrix.png")
        b.click()


def ends(page):
    """The other ends a login can have, on one that's otherwise refused."""
    name = "phone can't log in as root"
    reached = {"saw": "reached"}
    show(page, one("FAIL", half=reached))
    same("a deny that failed", row(page, name)[1], "The block failed. phone logged in to server as root. The page doesn't list the "
         "policy's ssh rules yet, so it can't say which one lets it in.")
    never(page, "a deny that failed")
    screenshot(page, "failed")
    refused = {"saw": "blocked", "stoppedAt": "ssh", "control": {"from": "phone", "alive": True}}
    show(page, one("FAIL", half=refused, expect="allow"))
    same("an allow that failed", row(page, name), ("phone should log in to server as root", "The allow failed. phone couldn't log in to "
         "server as root. It was refused at the SSH rule: server's SSH server answered phone, and turned this login down."))
    # A check is neither a login nor a refusal: it meets expect: check, and nothing else.
    asked = {"saw": "check", "control": {"from": "phone", "alive": True}}
    demand = "server's SSH server asked phone for a check before the login as root. The lab never completes one."
    for expects, result, half, want in (
            ("deny", "FAIL", asked, ("phone should not log in to server as root", "The block failed. " + demand)),
            ("allow", "FAIL", asked, ("phone should log in to server as root", "The allow failed. " + demand)),
            ("check", "PASS", asked, ("phone should need a check to log in to server as root", "The check held. " + demand)),
            ("check", "FAIL", reached, ("phone should need a check to log in to server as root",
                "The check failed. phone logged in to server as root. No check was asked for.")),
            ("check", "FAIL", refused, ("phone should need a check to log in to server as root",
                "The check failed. phone couldn't log in to server as root. It was refused at the SSH rule: server's SSH server "
                "answered phone, and turned this login down."))):
        show(page, one(result, half=half, expect=expects))
        same("%s, and it saw %s" % (expects, half["saw"]), row(page, name), want)
        never(page, "%s, and it saw %s" % (expects, half["saw"]))
        if expects == "check" and half is reached:
            screenshot(page, "no-check")
    for cause, want in CAUSES.items():
        show(page, one("UNKNOWN", half={"saw": "unknown", "cause": cause, "reason": "the runner's words"}))
        same(cause, group(page, name), want)
        never(page, cause)
        if cause == "ssh-may-accept":
            screenshot(page, "unknown")
    for refusals, title, text, prove in REFUSALS:
        cause = "engine" if "engine" in refusals[0] else "unclear-name"
        show(page, one("REFUSED", cause=cause, refusals=refusals))
        same("refused for %s" % refusals, group(page, name), (title, text, prove))
        never(page, "refused for %s" % refusals)


with sync_playwright() as p:
    browser = p.chromium.launch()
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    problems = []
    page.on("pageerror", lambda e: problems.append(str(e)))
    page.goto(sys.argv[1])
    page.wait_for_selector(".labmap")
    before(page)
    suite(page)
    ends(page)
    check(not problems, "errors on the page: %s" % problems)
    browser.close()

if failures:
    print("FAIL:", *failures, sep="\n  ")
    sys.exit(1)
print("ok: %d tests, %d causes" % (len(ROWS), len(CAUSES)))
