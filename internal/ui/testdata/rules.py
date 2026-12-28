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


def check_case(c, got):
    def same(what, have, want):
        check(have == want, "%s: %s = %r, want %r" % (c["name"], what, have, want))

    allows = c["allows"] or {}
    unknown = set(allows) - set(got["paths"])
    check(not unknown, "%s: paths never asked: %s" % (c["name"], unknown))
    for path, g in got["paths"].items():
        want = allows.get(path, "")
        sure = [want] if want and not want.endswith(("?", " if")) else []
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
        ends = (" %s allows it." % sure[0].capitalize() if sure
                else " tailsuite can't say whether %s allows it." % may[0] if may
                else " No rule on the page explains it.")
        for k in ("denied", "both"):
            if g[k] is not None:
                check(g[k].endswith("." + ends), "%s: failed deny (%s) of %s = %r, want it to end %r"
                      % (c["name"], k, path, g[k], ends))
        # A conditional grant beside a sure one is still named on a test.
        extra = [r for r in g["allowed"] if r not in sure + cond]
        check(all(r in g["allowed"] for r in sure + cond) and all(
            "condition is met" in c["says"][[x["id"] for x in c["view"]["rules"]].index(r)] for r in extra),
              "%s: a test of %s names %r, want %r" % (c["name"], path, g["allowed"], sure + cond))
    same("policy with no test", got["only"], c["only"] or [])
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
