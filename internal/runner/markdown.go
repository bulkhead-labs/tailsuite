package runner

import (
	"fmt"
	"html"
	"io"
	"regexp"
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
	unproven := s.Unknown + s.Refused
	title := ""
	switch {
	case r.Exit == 1 && s.Fail > 0:
		title = fmt.Sprintf("%d %s failed", s.Fail, plural(s.Fail, "test", "tests"))
	case r.Exit == 1:
		title = "the run failed"
	case r.Exit == 2 && s.Pass+s.Fail == 0:
		title = "no test was proven"
	case r.Exit == 2:
		title = "unproven results under strict"
	case r.Exit != 0:
		title = "the run couldn't finish"
	case unproven > 0:
		title = fmt.Sprintf("no test failed, and %d %s proven", unproven, plural(unproven, "wasn't", "weren't"))
	default:
		title = "the tests passed"
	}
	var head strings.Builder
	fmt.Fprintf(&head, "## tailsuite: %s\n\nTests: %d passed, %d failed, %d unknown, %d refused, %d skipped.\n", title, s.Pass, s.Fail, s.Unknown, s.Refused, s.Skipped)
	if r.Matrix != nil && r.Matrix.Summary != nil {
		m := r.Matrix.Summary
		fmt.Fprintf(&head, "Paths: %d open, %d closed, %d unknown, %d refused.\n", m.Open, m.Closed, m.Unknown, m.Refused)
	}
	return writePage(w, head.String(), text.String(), "")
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
	return writePage(w, head, text.String(),
		"Only the devices and the `listen:` ports in `lab.yaml` are checked. A change that opens any other port isn't seen here.\n")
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
