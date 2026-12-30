package runner

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// The pack's sentences, written once here for the terminal, the JSON, JUnit
// and the page, as the headline's are (0050). A rule is "grant 1", and a port
// has a usual service: no sentence says one runs there.

// adminTitle says what came of the paths to an admin port. between narrows the
// paths it counts: see the function of that name.
func adminTitle(s PathSummary, between string) string {
	n := s.Open + s.Closed + s.Unknown + s.Refused
	if n == 0 {
		return "No path" + between + " to an admin port to check: that takes two devices in lab.yaml."
	}
	unproven := func() string {
		var out []string
		if s.Refused > 0 {
			out = append(out, fmt.Sprintf("%d can't be judged (REFUSED)", s.Refused))
		}
		if s.Unknown > 0 {
			out = append(out, fmt.Sprintf("%d couldn't be proven", s.Unknown))
		}
		return strings.Join(out, ", and ")
	}
	if s.Open > s.Expected {
		out := fmt.Sprintf("The policy lets devices through on %d of the %d paths%s to an admin port. Your tests expect ", s.Open, n, between)
		if s.Expected == 0 {
			out += "none of them."
		} else {
			out += fmt.Sprintf("%d of them.", s.Expected)
		}
		if s.Unknown+s.Refused > 0 {
			out += " Of the rest, " + unproven() + "."
		}
		return out
	}
	expected := ""
	if s.Expected > 0 {
		expected = fmt.Sprintf(" %d %s open, as your tests expect.", s.Expected, are(s.Expected))
	}
	switch {
	case s.Unknown+s.Refused == n:
		return fmt.Sprintf("Can't tell whether an admin port is open: of the %d paths%s to one, %s.", n, between, unproven())
	case s.Unknown+s.Refused > 0:
		return fmt.Sprintf("Can't tell whether every admin port is closed: of the %d paths%s to one, %s. %d %s closed.%s", n, between, unproven(), s.Closed, are(s.Closed), expected)
	case s.Expected > 0:
		return fmt.Sprintf("No path%s to an admin port is open but what your tests expect. Of the %d, %d %s closed, and %d %s open and expected.", between, n, s.Closed, are(s.Closed), s.Expected, are(s.Expected))
	}
	return fmt.Sprintf("All %d paths%s to an admin port are closed.", n, between)
}

// wildcardSource is what the file was searched for, and all a sentence may say
// of a rule's source: a condition can narrow it, and another source can be
// every device too.
const wildcardSource = "* or autogroup:danger-all as a source"

// wildcardTitle says what came of the rules listed, in sentences of their own:
// what the file says, what traffic showed, and what neither did.
func wildcardTitle(rules []BaselineRule) string {
	var found, leads, not, null, form, out []string
	for _, r := range rules {
		switch {
		case r.Result == Finding:
			var to []string
			for _, t := range r.reached {
				on := strconv.Itoa(t.Port)
				if t.Protocol == "udp" {
					on = "UDP " + on
				}
				to = append(to, t.To+" on "+on)
			}
			found, leads = append(found, ruleTitle(r.Rule)), append(leads, listed(to))
		case r.Cause == policy.CauseNull:
			null = append(null, ruleTitle(r.Rule))
		case r.Cause == policy.CauseForm:
			form = append(form, ruleTitle(r.Rule))
		default:
			not = append(not, ruleTitle(r.Rule))
		}
	}
	switch len(found) {
	case 0:
	case 1:
		out = append(out, capital(found[0])+" has "+wildcardSource+". In the lab, every other device got through to each of these: "+leads[0]+".")
	default:
		for i := range found {
			found[i] += " (" + leads[i] + ")"
		}
		out = append(out, fmt.Sprintf("%d rules have %s. In the lab, every other device got through to what's named beside each: %s.", len(found), wildcardSource, listed(found)))
	}
	switch len(not) {
	case 0:
	case 1:
		out = append(out, capital(not[0])+" has "+wildcardSource+". The lab didn't prove that it lets every other device in.")
	default:
		out = append(out, fmt.Sprintf("%d rules have %s, and the lab didn't prove that they let every other device in: %s.", len(not), wildcardSource, listed(not)))
	}
	switch len(null) {
	case 0:
	case 1:
		out = append(out, "Can't tell whether "+null[0]+" lets every device in: it has a null where a value belongs.")
	default:
		out = append(out, fmt.Sprintf("Can't tell whether %d rules let every device in, because each has a null where a value belongs: %s.", len(null), listed(null)))
	}
	switch len(form) {
	case 0:
	case 1:
		out = append(out, "Can't tell whether "+form[0]+" lets every device in: part of it, or of what it names, is missing or isn't in a form Tailscale's docs give there.")
	default:
		out = append(out, fmt.Sprintf("Can't tell whether %d rules let every device in, because part of each, or of what it names, is missing or isn't in a form Tailscale's docs give there: %s.", len(form), listed(form)))
	}
	return strings.Join(out, " ")
}

func capital(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

// ruleTitle names a rule, or the rule Tailscale assumes for a policy with
// none.
func ruleTitle(pointer string) string {
	if pointer == "" {
		return "the default rule, which a policy with no acls or grants section gets,"
	}
	return ruleName(pointer)
}

// funnelTitle says what the file allows, and what nobody has shown.
func funnelTitle(entries []string) string {
	var at []string
	for _, e := range entries {
		i, _ := strconv.Atoi(e[strings.LastIndexByte(e, '/')+1:])
		at = append(at, strconv.Itoa(i+1))
	}
	entry := "nodeAttrs entry "
	if len(at) > 1 {
		entry = "nodeAttrs entries "
	}
	return "The policy file allows Funnel, which lets a device publish a service to the internet (" + entry + listed(at) + "). " +
		"Read from the policy file: no traffic was sent, and tailsuite can't tell whether any device has it on."
}

// unreadable says why the policy file can't be vouched for.
func unreadable(cause string) string {
	switch cause {
	case policy.CauseUnknownKey:
		return "the policy file has a key tailsuite doesn't know."
	case policy.CauseDuplicateKey:
		return "the policy file has a key written twice."
	case policy.CauseNull:
		return "the policy file has a null where a value belongs."
	case policy.CauseForm:
		return "a nodeAttrs entry could, and its attribute or its target is missing or isn't in a form Tailscale's docs give there."
	}
	return "tailsuite couldn't read the policy file."
}

// label is the check's name in a line of its own: "admin ports".
func (c BaselineCheck) label() string {
	name := strings.TrimPrefix(c.Name, "baseline: ")
	if c.Proof == ProofConfig {
		name += " (read from the policy file, no traffic)"
	}
	return name
}

// writeBaseline writes the pack: a line for each check, and under it the
// paths behind the result. As in WriteText, a project's own words are each
// kept to one printable line.
func writeBaseline(b *strings.Builder, base *Baseline) {
	if len(base.Checks) == 0 {
		return
	}
	first := base.Checks[0].Skipped
	if first != "" && !slices.ContainsFunc(base.Checks, func(c BaselineCheck) bool { return c.Skipped != first }) {
		fmt.Fprintf(b, "\nBaseline checks weren't run (%s).\n", OneLine(first))
		return
	}
	how := "findings don't fail this run"
	if base.Fails {
		how = "a finding fails this run"
	}
	fmt.Fprintf(b, "\nBaseline checks (%s):\n", how)
	for _, c := range base.Checks {
		if c.Skipped != "" {
			fmt.Fprintf(b, "  %-7s  %s (%s)\n", "skipped", OneLine(c.label()), OneLine(c.Skipped))
			continue
		}
		fmt.Fprintf(b, "  %-7s  %s: %s\n", c.Result, OneLine(c.label()), OneLine(strings.ToLower(c.Title[:1])+c.Title[1:]))
		const indent = "             "
		if c.Cause == causeTofu {
			fmt.Fprintf(b, "%s%s\n", indent, OneLine(c.Reason))
			continue
		}
		writeOpenPaths(b, indent, c.Paths)
		for _, r := range c.Rules {
			if r.Result != Finding && r.Reason != "" {
				fmt.Fprintf(b, "%s%s %s: %s\n", indent, r.Result, OneLine(strings.TrimSuffix(ruleTitle(r.Rule), ",")), OneLine(r.Reason))
			}
		}
	}
}

// writeOpenPaths writes who reaches which admin port, ports with the same
// paths together, then what the project's tests expect, then what wasn't
// proven, by reason.
func writeOpenPaths(b *strings.Builder, indent string, paths []BaselinePath) {
	devices := map[string]bool{}
	byPort := map[int][]BaselinePath{}
	service := map[int]string{}
	var expected []string
	var unproven []CellResult
	for _, p := range paths {
		devices[p.From], devices[p.To] = true, true
		switch {
		case p.State == CellOpen && p.ExpectedBy != "":
			expected = append(expected, fmt.Sprintf("%s → %s (%s)", p.From, p.target(), p.ExpectedBy))
		case p.State == CellOpen:
			byPort[p.Port] = append(byPort[p.Port], p)
			service[p.Port] = p.Service
		case p.State != CellClosed:
			unproven = append(unproven, p.CellResult)
		}
	}
	var whos []string
	ports := map[string][]string{} // by who reaches them
	for _, port := range slices.Sorted(maps.Keys(byPort)) {
		who := reachers(byPort[port], len(devices))
		if ports[who] == nil {
			whos = append(whos, who)
		}
		ports[who] = append(ports[who], strings.TrimSpace(service[port]+" "+strconv.Itoa(port)))
	}
	for _, who := range whos {
		fmt.Fprintf(b, "%s%s: %s\n", indent, OneLine(strings.Join(ports[who], ", ")), OneLine(who))
	}
	if len(whos) > 0 {
		fmt.Fprintf(b, "%sThese are the ports' usual services. Where lab.yaml declares no listener, tailsuite listened itself.\n", indent)
	}
	if len(expected) > 0 {
		fmt.Fprintf(b, "%sExpected by your tests: %s\n", indent, listed(expected))
	}
	writeUnproven(b, indent, unproven)
}

// reachers says which devices reach which, over paths to one port.
func reachers(paths []BaselinePath, devices int) string {
	if len(paths) == devices*(devices-1) {
		return "every device to every other"
	}
	var out, targets []string
	from := map[string][]string{}
	for _, p := range paths {
		if from[p.To] == nil {
			targets = append(targets, p.To)
		}
		from[p.To] = append(from[p.To], p.From)
	}
	for _, to := range targets {
		who := listed(from[to])
		if len(from[to]) == devices-1 && devices > 2 {
			who = "every other device"
		}
		out = append(out, who+" to "+to)
	}
	if len(out) > maxNames {
		return fmt.Sprintf("%s; and to %d more", strings.Join(out[:maxNames], "; "), len(out)-maxNames)
	}
	return strings.Join(out, "; ")
}

// junitBaseline is the pack as a suite of its own. A finding is a failure
// only when it fails the run.
func junitBaseline(r *Run) junitSuite {
	s := junitSuite{Name: "tailsuite baseline"}
	for _, c := range r.Baseline.Checks {
		j := junitCase{Name: c.Name, Classname: "tailsuite." + suite.SourceBaseline}
		msg := &junitMessage{Message: string(c.Result) + ": " + c.Title, Text: c.Reason}
		switch {
		case c.Skipped != "":
			j.Skipped = &junitMessage{Message: "skipped: " + c.Skipped}
			s.Skipped++
		case c.Result == Clean:
		case c.Result == Finding && r.Baseline.Fails:
			j.Failure = msg
			s.Failures++
		case c.Result != Finding && r.unprovenFails():
			j.Error = msg
			s.Errors++
		default:
			j.Skipped = msg
			s.Skipped++
		}
		s.Cases = append(s.Cases, j)
		s.Tests++
	}
	return s
}
