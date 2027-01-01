package runner

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

// WriteJSON writes the run as JSON, the one shape the CLI, CI and the UI
// all read (0017).
func WriteJSON(w io.Writer, r *Run) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteText writes the run for a person: every test with its result, then
// the unproven ones listed apart, so they're never read as passes (0015),
// then what reaches what, with the unproven paths apart too (0048), then the
// baseline checks (0053), then the SSH logins (0074): a job page that's cut at its
// end then never loses a check to a long table. The headline goes first, or after
// the tests when one failed or no path was counted (0050). A project's own words are each
// kept to one printable line (OneLine), so none can pass for a line of
// tailsuite's.
func WriteText(w io.Writer, r *Run) error {
	var b strings.Builder
	fmt.Fprintf(&b, "tailsuite test: %s, profile %s", OneLine(r.Version), OneLine(r.Profile))
	if r.Strict {
		b.WriteString(", strict")
	}
	b.WriteString("\n\n")
	if r.Headline != nil && r.Headline.Leads {
		b.WriteString(r.Headline.lines() + "\n")
	}
	for _, t := range r.Tests {
		if t.Skipped != "" {
			fmt.Fprintf(&b, "  %-7s %s (%s)\n", "skipped", OneLine(t.Name), OneLine(t.Skipped))
			continue
		}
		where := t.refusedWhere()
		if where != "" {
			where = " (" + where + ")"
		}
		fmt.Fprintf(&b, "  %-7s %s%s\n", t.Result, OneLine(t.Name), where)
		if t.Result == Fail {
			fmt.Fprintf(&b, "          %s\n", OneLine(t.Reason))
		}
	}
	var unproven []TestResult
	for _, t := range r.Tests {
		if t.Result == Unknown || t.Result == Refused {
			unproven = append(unproven, t)
		}
	}
	if len(unproven) > 0 {
		b.WriteString("\nNot proven in this lab (never a pass, never a deny):\n")
		for _, t := range unproven {
			fmt.Fprintf(&b, "  %-7s %s\n          %s\n", t.Result, OneLine(t.Name), OneLine(t.Reason))
		}
	}
	s := r.Summary
	fmt.Fprintf(&b, "\n%d passed, %d failed, %d unknown, %d refused, %d skipped\n", s.Pass, s.Fail, s.Unknown, s.Refused, s.Skipped)
	if r.Headline != nil && !r.Headline.Leads {
		b.WriteString("\n" + r.Headline.lines())
	}
	if r.Matrix != nil {
		writeMatrix(&b, r.Matrix)
	}
	if r.Baseline != nil {
		writeBaseline(&b, r.Baseline)
	}
	if r.Logins != nil {
		writeLogins(&b, r.Logins)
	}
	if (r.Matrix != nil || r.Baseline != nil) && (len(r.Warnings) > 0 || r.Exit == 1 || r.Exit == 2) {
		b.WriteString("\n")
	}
	for _, warn := range r.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", OneLine(warn))
	}
	switch r.Exit {
	case 1:
		if s.Fail > 0 {
			b.WriteString("FAIL\n")
		} else {
			b.WriteString("FAIL: baseline findings, and this profile fails on them\n")
		}
	case 2:
		switch {
		case r.packOnly && r.Baseline.Summary.Findings+r.Baseline.Summary.Clean == 0:
			b.WriteString("no baseline check was proven\n")
		case !r.packOnly && s.Pass+s.Fail == 0 && r.Baseline != nil && r.Baseline.Summary.Findings+r.Baseline.Summary.Clean > 0:
			b.WriteString("no test was proven (the baseline checks aren't tests of yours, so they don't count)\n")
		case !r.packOnly && s.Pass+s.Fail == 0:
			b.WriteString("no test was proven\n")
		default:
			b.WriteString("unproven results under strict\n")
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// maxNames is how many devices or ports a line of the matrix names before
// it only counts the rest. The JSON has every cell.
const maxNames = 8

// listed joins names, up to maxNames of them, each on one line.
func listed(names []string) string {
	names = slices.Clone(names)
	for i := range names {
		names[i] = OneLine(names[i])
	}
	if len(names) <= maxNames {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:maxNames], ", "), len(names)-maxNames)
}

// target names a cell's destination and port, and its protocol when it
// isn't TCP.
func (c CellResult) target() string {
	t := fmt.Sprintf("%s:%d", c.To, c.Port)
	if c.Protocol != "tcp" {
		t += "/" + c.Protocol
	}
	return OneLine(t)
}

// writeMatrix writes a line for each declared port, with who reaches it,
// then the paths that weren't proven, by reason. With no path it writes
// nothing: the headline has said why.
func writeMatrix(b *strings.Builder, m *Matrix) {
	if len(m.Cells) == 0 || m.Summary == nil {
		return
	}
	what := "What reaches what"
	if m.beyond {
		what = "Which device reaches which"
	}
	fmt.Fprintf(b, "\n"+what+": %d open, %d closed, %d unknown, %d refused\n", m.Summary.Open, m.Summary.Closed, m.Summary.Unknown, m.Summary.Refused)

	var targets []string
	byTarget := map[string][]CellResult{}
	width := 0
	for _, c := range m.Cells {
		t := c.target()
		if _, ok := byTarget[t]; !ok {
			targets = append(targets, t)
			width = max(width, len(t))
		}
		byTarget[t] = append(byTarget[t], c)
	}
	for _, t := range targets {
		var parts []string
		for _, state := range []CellState{CellOpen, CellClosed, CellUnknown, CellRefused} {
			var from []string
			control := ""
			for _, c := range byTarget[t] {
				if c.State != state {
					continue
				}
				from = append(from, c.From)
				if state == CellClosed && c.Control != nil {
					control = controlWords(c.To, *c.Control)
				}
			}
			if len(from) > 0 {
				parts = append(parts, string(state)+" from "+listed(from)+control)
			}
		}
		fmt.Fprintf(b, "  %-*s  %s\n", width, t, strings.Join(parts, "; "))
	}

	var unproven []CellResult
	for _, c := range m.Cells {
		if c.State != CellOpen && c.State != CellClosed {
			unproven = append(unproven, c)
		}
	}
	if len(unproven) > 0 {
		b.WriteString("\nPaths not proven in this lab (never open, never closed):\n")
		writeUnproven(b, "  ", unproven)
	}
}

// controlWords names the positive control behind a refusal by a device.
func controlWords(to string, c Control) string {
	switch {
	case c.SSHServer != "": // it answered nobody
		return " (control: " + OneLine(to) + "'s own client says its SSH server is " + OneLine(c.SSHServer) + ")"
	case c.From == to:
		return " (control: " + OneLine(to) + " itself)"
	}
	return " (control: " + OneLine(c.From) + ")"
}

// writeUnproven writes paths that weren't proven, together when they share a
// reason.
func writeUnproven(b *strings.Builder, indent string, cells []CellResult) {
	var lines []unprovenLine
	for _, c := range cells {
		lines = append(lines, unprovenLine{string(c.State), c.Reason, c.From, c.target()})
	}
	writeUnprovenLines(b, indent, lines)
}

// unprovenLine is a path or a login that wasn't proven. Its target is on one line
// already.
type unprovenLine struct{ state, reason, from, target string }

func writeUnprovenLines(b *strings.Builder, indent string, lines []unprovenLine) {
	type why struct{ state, reason string }
	var whys []why
	paths := map[why]map[string][]string{} // by source, its targets
	for _, l := range lines {
		w := why{l.state, l.reason}
		if paths[w] == nil {
			whys = append(whys, w)
			paths[w] = map[string][]string{}
		}
		paths[w][l.from] = append(paths[w][l.from], l.target)
	}
	for _, w := range whys {
		sources := slices.Sorted(maps.Keys(paths[w]))
		for _, from := range sources[:min(len(sources), maxNames)] {
			fmt.Fprintf(b, "%s%-7s %s → %s\n", indent, w.state, OneLine(from), listed(paths[w][from]))
		}
		if more := len(sources) - maxNames; more > 0 {
			fmt.Fprintf(b, "%s        and from %d more\n", indent, more)
		}
		fmt.Fprintf(b, "%s        %s\n", indent, OneLine(w.reason))
	}
}

type junitSuites struct {
	XMLName xml.Name     `xml:"testsuites"`
	Suites  []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Errors   int         `xml:"errors,attr"`
	Skipped  int         `xml:"skipped,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name      string        `xml:"name,attr"`
	Classname string        `xml:"classname,attr"`
	Failure   *junitMessage `xml:"failure,omitempty"`
	Error     *junitMessage `xml:"error,omitempty"`
	Skipped   *junitMessage `xml:"skipped,omitempty"`
}

type junitMessage struct {
	Message string `xml:"message,attr"`
	Text    string `xml:",chardata"`
}

// WriteJUnit writes the run as JUnit XML (0015). FAIL is a <failure>.
// UNKNOWN and REFUSED are skipped, with the reason; under strict they're
// an <error>, so they stay distinct from a FAIL. A test the selection left
// out is skipped too. The baseline checks are a suite of their own (0053).
func WriteJUnit(w io.Writer, r *Run) error {
	s := junitSuite{Name: "tailsuite " + r.Profile + " on " + r.Engine}
	for _, t := range r.Tests {
		c := junitCase{Name: t.Name, Classname: "tailsuite." + t.Source}
		msg := &junitMessage{Message: string(t.Result) + ": " + t.Reason, Text: t.Where}
		switch {
		case t.Skipped != "":
			c.Skipped = &junitMessage{Message: "skipped: " + t.Skipped}
			s.Skipped++
		case t.Result == Fail:
			c.Failure = msg
			s.Failures++
		case (t.Result == Unknown || t.Result == Refused) && r.Strict:
			c.Error = msg
			s.Errors++
		case t.Result == Unknown || t.Result == Refused:
			c.Skipped = msg
			s.Skipped++
		}
		s.Cases = append(s.Cases, c)
		s.Tests++
	}
	suites := junitSuites{Suites: []junitSuite{s}}
	if r.Baseline != nil {
		suites.Suites = append(suites.Suites, junitBaseline(r))
	}
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(suites); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}
