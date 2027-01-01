package runner

import (
	"cmp"
	"fmt"
	"html"
	"io"
	"math"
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
	return writePage(w, head.String(), plainLines(text.String()), "")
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
	// The title claims something only when a path or a login was proven to open, or a
	// login to lose its check.
	var opens []string
	if n := d.Summary.Opens; n > 0 {
		opens = append(opens, fmt.Sprintf("%d %s", n, plural(n, "path", "paths")))
	}
	if d.Logins != nil && d.Logins.Summary != nil && d.Logins.Summary.Opens > 0 {
		n := d.Logins.Summary.Opens
		opens = append(opens, fmt.Sprintf("%d SSH %s", n, plural(n, "login", "logins")))
	}
	head := "## tailsuite: what this change opens or closes\n"
	var does []string
	if len(opens) > 0 {
		does = append(does, "opens "+strings.Join(opens, " and "))
	}
	if d.Logins != nil && d.Logins.Summary != nil && d.Logins.Summary.CheckDropped > 0 {
		n := d.Logins.Summary.CheckDropped
		does = append(does, fmt.Sprintf("drops the check on %d SSH %s", n, plural(n, "login", "logins")))
	}
	if len(does) > 0 {
		head = "## tailsuite: this change " + strings.Join(does, ", and ") + "\n"
	}
	if hexID.MatchString(d.Base.Commit) {
		head += "\nCompared with commit " + d.Base.Commit[:12] + ".\n"
	}
	foot := "Only the devices and the `listen:` ports in `lab.yaml` are checked. A change that opens any other port isn't seen here."
	switch {
	case d.Logins != nil && !d.Logins.NoServer:
		foot = "Only the devices in `lab.yaml`, with their `listen:` ports and SSH servers, are checked. A change that opens any other port, or a login on a device without `ssh: true`, isn't seen here."
	case d.beyond():
		foot = "Only the devices in `lab.yaml`, and the `listen:` ports on them, are checked. A change that opens any other port isn't seen here."
	}
	// The page has no other place for a warning, and its reader decides whether
	// the change is let in.
	for _, w := range []string{lansNotCompared, exitsNotCompared} {
		if slices.Contains(d.Warnings, w) {
			foot += " " + w
		}
	}
	return writePage(w, head, d.lines(), foot+"\n")
}

// pageLine is a line of text, with its place when a page can't show them all: the
// lowest rank stays first, and of one rank, the first lines.
type pageLine struct {
	text string
	rank int
}

// rankRest is a line that nothing says to keep.
const rankRest = math.MaxInt

// plainLines are a text's lines, none of them before another.
func plainLines(text string) []pageLine {
	var out []pageLine
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		out = append(out, pageLine{line, rankRest})
	}
	return out
}

// writePage puts lines in a <pre> between two pieces of Markdown. On a page that
// would be too long, it leaves out whole lines, the last ones of the highest rank
// first, and says so: at the end, and where lines that stay follow.
func writePage(w io.Writer, head string, lines []pageLine, foot string) error {
	shown, order := make([]string, len(lines)), make([]int, len(lines))
	for i, l := range lines {
		line := OneLine(l.text)
		if utf8.RuneCountInString(line) > markdownLine {
			line = string([]rune(line)[:markdownLine]) + " (the rest of this line is cut)"
		}
		shown[i], order[i] = html.EscapeString(line)+"\n", i
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(lines[a].rank, lines[b].rank) })
	left := markdownLimit - len(head) - len(foot) - 1024 // for what's around it
	keep, kept := make([]bool, len(lines)), 0
	for _, i := range order {
		if left -= len(shown[i]); left < 0 {
			break
		}
		keep[i] = true
		kept++
	}

	var body strings.Builder
	gap := 0
	for i, line := range shown {
		if !keep[i] {
			gap++
			continue
		}
		if gap > 0 {
			fmt.Fprintf(&body, "  (%d %s cut here)\n", gap, plural(gap, "line is", "lines are"))
			gap = 0
		}
		body.WriteString(line)
	}
	page := head + "\n<pre>\n" + body.String() + "</pre>\n"
	if cut := len(lines) - kept; cut > 0 {
		page += fmt.Sprintf("\n**This page is cut: %d more %s in the job's log.**\n", cut, plural(cut, "line is", "lines are"))
	}
	if foot != "" {
		page += "\n" + foot
	}
	_, err := io.WriteString(w, page+"\n")
	return err
}
