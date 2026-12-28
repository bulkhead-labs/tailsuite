"""What the page says of a rule, for every form of rule (0054).

TestRuleWordsOnThePage starts this. Each case is a policy, its view as Go
made it, and the rules that allow each path. Every place the page names a
rule must agree with that list, and say no more.
"""
import json
import pathlib
import sys

from playwright.sync_api import sync_playwright

failures = []
CANT = "tailsuite can't say whether these allow it:"


def check(ok, what):
    if not ok:
        failures.append(what)


def names(rules, joiner):
    return rules[0] if len(rules) == 1 else ", ".join(rules[:-1]) + joiner + rules[-1]


def lower_first(s):
    return s[0].lower() + s[1:]


def check_case(c, got):
    def same(what, have, want):
        check(have == want, "%s: %s = %r, want %r" % (c["name"], what, have, want))

    allows = c["allows"] or {}
    unknown = set(allows) - set(got["paths"])
    check(not unknown, "%s: paths never asked: %s" % (c["name"], unknown))
    ends = {}
    for path, g in got["paths"].items():
        want = allows.get(path, "")
        sure = want.split(", ") if want and not want.endswith(("?", " if")) else []
        cond = [want[:-3]] if want.endswith(" if") else []
        may = [want[:-1]] if want.endswith("?") else cond
        for state, yes, no in (
                ("open", "Rules that allow it:", "No rule on the page explains it."),
                ("closed", "These look as if they allow it, but the lab proved the path closed:",
                 "No rule on the page allows it."),
                ("untested", "On paper these allow it. No traffic has shown it:", None)):
            label = yes if sure else CANT if may and no else no
            same("%s %s" % (state, path), [g[state]["label"], g[state]["rules"]],
                 [label, sure or (may if no else [])])
        # The other rules never include one that does or might allow it, and
        # their label claims nothing of their ports.
        other = g["closed"]["other"]
        check(not other or (other[0] == "Other rules for laptop and %s:" % path.split(":")[0]
                            and not set(other[1]) & set(sure + may)),
              "%s: other rules for %s = %r" % (c["name"], path, other))
        ends[path] = ("%s%s it." % (names(sure, " and ").capitalize(), " allow" if len(sure) > 1 else " allows") if sure
                      else "tailsuite can't say whether %s allows it." % may[0] if may
                      else "No rule on the page explains it.")
        to, on = path.split(":")
        port, protocol = on.split("/")
        did = ("laptop pinged %s." % to if protocol == "icmp"
               else "laptop connected to %s on %s %s." % (to, protocol.upper(), port))
        why = (" Tailscale lets a ping through when any rule opens anything from laptop to %s." % to
               if protocol == "icmp" else "")
        same("failed deny of " + path, g["denied"], "%s %s%s" % (did, ends[path], why))
        if g["both"] is not None:
            same("failed deny of TCP and UDP, over " + path, g["both"],
                 "%s %s %s was blocked." % (did, ends[path], "UDP" if protocol == "tcp" else "TCP"))
        # A conditional grant beside a sure one is still named on a test.
        extra = [r for r in g["allowed"] if r not in sure + cond]
        check(all(r in g["allowed"] for r in sure + cond) and all(
            "condition is met" in c["says"][[x["id"] for x in c["view"]["rules"]].index(r)] for r in extra),
              "%s: a test of %s names %r, want %r" % (c["name"], path, g["allowed"], sure + cond))
    # When both protocols got through, a rule for one isn't named for the other.
    for path, g in got["paths"].items():
        if g["through"] is None:
            continue
        tcp, udp = ends[path], ends[path.replace("/tcp", "/udp")]
        to, port = path.split("/")[0].split(":")
        same("failed deny, both through, " + path, g["through"], "laptop connected to %s on port %s (TCP and UDP). %s" % (
            to, port, tcp if tcp == udp else "On TCP, %s On UDP, %s" % (lower_first(tcp), lower_first(udp))))
    only = c["only"] or []
    same("policy with no test", got["only"], only)
    # A ping covers what a rule for ICMP opens, and nothing else.
    same("policy with no test, after pings", got["onlyAfterPings"],
         [x.split(" · ")[0] for x in only if " ping " not in x])
    for line in got["lines"]:
        source, to = line.split()[0], line.split()[-1]
        mine = [o for o in only if o.startswith(source + " ")]
        verbs = [v for v, says in (("connect to", ("connect to %s " % to, "capability on %s " % to)),
                                   ("ping", ("ping %s " % to,))) if any(x in o for o in mine for x in says)]
        same("map line", line, "%s should %s %s" % (source, " and ".join(verbs), to))
    same("rule words", got["says"], c["says"])
    for rule, ref in zip(c["view"]["rules"], got["refs"]):
        check(("condition is met" in ref) == bool(rule.get("condition")),
              "%s: a commented rule hides its condition: %r" % (c["name"], ref))
        check(not rule.get("unread") or (rule["id"] in got["undrawn"] and rule["id"] not in got["mapRules"]),
              "%s: %s can't be read, and is drawn" % (c["name"], rule["id"]))


cases = json.loads(pathlib.Path("/out/cases.json").read_text())
script = pathlib.Path("/smoke/rules.js").read_text()
script = script[script.index("async (c)"):]
with sync_playwright() as p:
    browser = p.chromium.launch()
    page = browser.new_page()
    page.goto(sys.argv[1])
    page.wait_for_selector(".labmap")
    for case in cases:
        check_case(case, page.evaluate(script, case))
    browser.close()

if failures:
    print("FAIL:", *failures, sep="\n  ")
    sys.exit(1)
print("ok: %d policies" % len(cases))
