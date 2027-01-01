package runner

import (
	"fmt"
	"html"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// OneLine makes a value from a project printable, on one line: a line break
// shows as \n, and any other character that can't be printed as \u{202e}.
// Such a value can't start a line of its own, move the cursor or turn the
// text around. A value with nothing of the kind comes back as it is.
func OneLine(s string) string {
	if utf8.ValidString(s) && !strings.ContainsFunc(s, unprintable) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case unprintable(r):
			fmt.Fprintf(&b, `\u{%x}`, r)
		default:
			b.WriteRune(r)
		}
		i += n
	}
	return b.String()
}

func unprintable(r rune) bool { return !unicode.IsPrint(r) }

const (
	// markdownLimit is the most bytes a page has. GitHub drops a job summary
	// over 1 MiB, so whoever pads one could hide it.
	markdownLimit = 256 << 10
	// markdownLine is the most characters a line of it shows, so that one
	// long name can't use the page up.
	markdownLine = 2000
)

// WriteMarkdown writes the run as Markdown, for a CI job's page (decision
// 0052). Only fixed words and numbers are Markdown. Everything that can hold
// a project's own text is WriteText's output, escaped, in one <pre>.
func WriteMarkdown(w io.Writer, r *Run) error {
	var text strings.Builder
	if err := WriteText(&text, r); err != nil {
		return err
	}
	s := r.Summary
	var head strings.Builder
	fmt.Fprintf(&head, "## tailsuite: %s\n\nTests: %d passed, %d failed, %d unknown, %d refused, %d skipped.\n", runTitle(r), s.Pass, s.Fail, s.Unknown, s.Refused, s.Skipped)
	if r.Matrix != nil && r.Matrix.Summary != nil {
		m := r.Matrix.Summary
		fmt.Fprintf(&head, "Paths%s: %d open, %d closed, %d unknown, %d refused.\n", between(r.Matrix.beyond), m.Open, m.Closed, m.Unknown, m.Refused)
	}
	if r.Logins != nil && r.Logins.Summary != nil {
		head.WriteString(r.Logins.Summary.markdownLine())
	}
	if r.Baseline != nil && len(r.Baseline.Checks) > 0 {
		b := r.Baseline.Summary
		fmt.Fprintf(&head, "Baseline checks: %d %s, %d clean, %d unknown, %d refused, %d skipped.\n", b.Findings, plural(b.Findings, "finding", "findings"), b.Clean, b.Unknown, b.Refused, b.Skipped)
	}
	return writePage(w, head.String(), text.String(), "")
}

// runTitle says what made the exit code, in fixed words and numbers. The
// tests and the baseline checks are never counted together: a finding isn't a
// failed test (0053), and a clean check isn't a test that passed.
func runTitle(r *Run) string {
	s, pack := r.Summary, BaselineSummary{}
	fails := false // whether the baseline checks can fail this run
	if r.Baseline != nil {
		pack, fails = r.Baseline.Summary, r.Baseline.Fails
	}
	failed := fmt.Sprintf("%d %s failed", s.Fail, plural(s.Fail, "test", "tests"))
	found := fmt.Sprintf("%d baseline %s", pack.Findings, plural(pack.Findings, "check has findings", "checks have findings"))
	unproven, packUnproven := s.Unknown+s.Refused, pack.Unknown+pack.Refused
	switch {
	case r.Exit == 1 && s.Fail > 0 && fails && pack.Findings > 0:
		return failed + ", and " + found
	case r.Exit == 1 && s.Fail > 0:
		return failed
	case r.Exit == 1 && fails && pack.Findings > 0:
		return found + ", which this profile fails on"
	case r.Exit == 1:
		return "the run failed"
	case r.Exit == 2 && r.packOnly && pack.Findings+pack.Clean == 0:
		return "no baseline check was proven"
	case r.Exit == 2 && !r.packOnly && s.Pass+s.Fail == 0:
		return "no test was proven"
	case r.Exit == 2 && unproven == 0 && packUnproven > 0:
		return "unproven baseline checks under strict"
	case r.Exit == 2:
		return "unproven results under strict"
	case r.Exit != 0:
		return "the run couldn't finish"
	case r.packOnly && pack.Findings > 0:
		return found
	case r.packOnly && packUnproven > 0:
		return fmt.Sprintf("no findings, and %d baseline %s proven", packUnproven, plural(packUnproven, "check wasn't", "checks weren't"))
	case r.packOnly:
		return fmt.Sprintf("%d baseline %s clean", pack.Clean, plural(pack.Clean, "check is", "checks are"))
	case unproven > 0:
		return fmt.Sprintf("no test failed, and %d %s proven", unproven, plural(unproven, "wasn't", "weren't"))
	}
	return "the tests passed"
}

var hexID = regexp.MustCompile(`^[0-9a-f]{40,64}$`)

// WriteDiffMarkdown writes the diff as Markdown, as WriteMarkdown does a run.
func WriteDiffMarkdown(w io.Writer, d *Diff) error {
	var text strings.Builder
	if err := WriteDiffText(&text, d); err != nil {
		return err
	}
	// The title claims something only when a path was proven to open.
	head := "## tailsuite: what this change opens or closes\n"
	if n := d.Summary.Opens; n > 0 {
		head = fmt.Sprintf("## tailsuite: this change opens %d %s\n", n, plural(n, "path", "paths"))
	}
	if hexID.MatchString(d.Base.Commit) {
		head += "\nCompared with commit " + d.Base.Commit[:12] + ".\n"
	}
	foot := "Only the devices and the `listen:` ports in `lab.yaml` are checked. A change that opens any other port isn't seen here."
	logins := slices.Contains(d.Warnings, loginsNotCompared)
	switch {
	case logins:
		foot = "Only the devices in `lab.yaml`, with their `listen:` ports and SSH servers, are checked. A change that opens any other port isn't seen here."
	case d.beyond():
		foot = "Only the devices in `lab.yaml`, and the `listen:` ports on them, are checked. A change that opens any other port isn't seen here."
	}
	// The page has no other place for a warning, and its reader decides whether
	// the change is let in.
	for _, w := range []string{lansNotCompared, exitsNotCompared, loginsNotCompared} {
		if slices.Contains(d.Warnings, w) {
			foot += " " + w
		}
	}
	return writePage(w, head, text.String(), foot+"\n")
}

// writePage puts text in a <pre> between two pieces of Markdown. A page that
// would be too long is cut at the end of a line, and says so.
func writePage(w io.Writer, head, text, foot string) error {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	var body strings.Builder
	left := markdownLimit - len(head) - len(foot) - 1024 // for what's around it
	cut := 0
	for i, line := range lines {
		line = OneLine(line)
		if utf8.RuneCountInString(line) > markdownLine {
			line = string([]rune(line)[:markdownLine]) + " (the rest of this line is cut)"
		}
		line = html.EscapeString(line) + "\n"
		if body.Len()+len(line) > left {
			cut = len(lines) - i
			break
		}
		body.WriteString(line)
	}
	page := head + "\n<pre>\n" + body.String() + "</pre>\n"
	if cut > 0 {
		page += fmt.Sprintf("\n**This page is cut: %d more %s in the job's log.**\n", cut, plural(cut, "line is", "lines are"))
	}
	if foot != "" {
		page += "\n" + foot
	}
	_, err := io.WriteString(w, page+"\n")
	return err
}
