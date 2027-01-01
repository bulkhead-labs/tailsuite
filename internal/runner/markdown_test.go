package runner

import (
	"bytes"
	"io"
	"regexp"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

func TestOneLine(t *testing.T) {
	for in, want := range map[string]string{
		"":                                    "",
		"laptops can't reach → the db (5432)": "laptops can't reach → the db (5432)",
		`a\nb`:                                `a\nb`,
		"日本語 é 🙂":                             "日本語 é 🙂",
		"a\nb\r\tc":                           `a\nb\r\tc`,
		"\x1b[31mred":                         `\u{1b}[31mred`,
		"x\u202ey\u2066z\u200b":               `x\u{202e}y\u{2066}z\u{200b}`,
		"a\u2028b\u0085c\u00a0d":              `a\u{2028}b\u{85}c\u{a0}d`,
		"bad\xff\xfe":                         `bad\xff\xfe`,
		"\ufffd":                              "\ufffd",
	} {
		if got := OneLine(in); got != want {
			t.Errorf("OneLine(%q) = %q, want %q", in, got, want)
		}
		if again := OneLine(want); again != want {
			t.Errorf("%q isn't stable: %q", want, again)
		}
	}
}

func markdownOf(t testing.TB, write func(io.Writer) error) string {
	t.Helper()
	var b bytes.Buffer
	if err := write(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func runPage(t testing.TB, r *Run) string {
	t.Helper()
	return markdownOf(t, func(w io.Writer) error { return WriteMarkdown(w, r) })
}

func diffPage(t testing.TB, d *Diff) string {
	t.Helper()
	return markdownOf(t, func(w io.Writer) error { return WriteDiffMarkdown(w, d) })
}

var entity = regexp.MustCompile(`&(?:amp|lt|gt|#34|#39);`)

// checkPage checks that a page has one <pre>, with nothing in it that could
// be markup, and that what's around it is fixed words and numbers. It
// returns what's in the <pre>.
func checkPage(t testing.TB, page string) string {
	t.Helper()
	head, rest, ok := strings.Cut(page, "\n<pre>\n")
	in, foot, closed := strings.Cut(rest, "</pre>\n")
	if !ok || !closed {
		t.Fatalf("no <pre>:\n%.2000s", page)
	}
	if strings.ContainsAny(in, `<>"'`) || strings.Contains(entity.ReplaceAllString(in, ""), "&") {
		t.Fatalf("markup in the <pre>:\n%.2000s", in)
	}
	if !utf8.ValidString(page) || strings.ContainsFunc(strings.ReplaceAll(page, "\n", ""), func(r rune) bool { return !unicode.IsPrint(r) }) {
		t.Fatalf("a character that can't be printed:\n%.2000q", page)
	}
	if !fixedHead.MatchString(head) {
		t.Fatalf("the top isn't fixed words and numbers:\n%.2000s", head)
	}
	if !fixedFoot.MatchString(foot) {
		t.Fatalf("the bottom isn't fixed words and numbers:\n%.2000s", foot)
	}
	if len(page) > markdownLimit {
		t.Fatalf("the page has %d bytes, over %d", len(page), markdownLimit)
	}
	return in
}

var (
	fixedHead = regexp.MustCompile(`^## tailsuite: (?:` +
		`(?:\d+ tests? failed(?:, and \d+ baseline checks? ha(?:s|ve) findings)?|\d+ baseline checks? ha(?:s|ve) findings(?:, which this profile fails on)?|` +
		`no baseline check was proven|unproven baseline checks under strict|no findings, and \d+ baseline checks? (?:wasn't|weren't) proven|\d+ baseline checks? (?:is|are) clean|the run failed|no test was proven|unproven results under strict|the run couldn't finish|the tests passed|no test failed, and \d+ (?:wasn't|weren't) proven)` +
		`\n\nTests: \d+ passed, \d+ failed, \d+ unknown, \d+ refused, \d+ skipped\.\n(?:Paths: \d+ open, \d+ closed, \d+ unknown, \d+ refused\.\n)?` +
		`(?:SSH logins: \d+ accepted,(?: \d+ asked for a check,)? \d+ refused by the policy(?: \(\d+ at the SSH rule, \d+ at the network\))?, \d+ not proven\.\n)?` +
		`(?:Baseline checks: \d+ findings?, \d+ clean, \d+ unknown, \d+ refused, \d+ skipped\.\n)?` +
		`|(?:what this change opens or closes|this change (?:opens (?:\d+ paths?|\d+ SSH logins?|\d+ paths? and \d+ SSH logins?)(?:, and drops the check on \d+ SSH logins?)?|drops the check on \d+ SSH logins?))\n(?:\nCompared with commit [0-9a-f]{12}\.\n)?)$`)
	fixedFoot = regexp.MustCompile("^(?:\n\\*\\*This page is cut: \\d+ more lines? (?:is|are) in the job's log\\.\\*\\*\n)?" +
		"(?:\nOnly the devices (?:and the `listen:` ports in `lab\\.yaml` are checked\\. A change that opens any other port isn't|in `lab\\.yaml`, with their `listen:` ports and SSH servers, are checked\\. A change that opens any other port, or a login on a device without `ssh: true`, isn't) seen here\\.\n)?\n$")
)

func TestMarkdownTest(t *testing.T) {
	r := sampleRun(false)
	r.Matrix = startupMatrix()
	r.Headline = NewHeadline(r.Matrix, policy.AllowAll{State: policy.AllowAllNotFound}, true)
	page := runPage(t, r)
	in := checkPage(t, page)
	for _, want := range []string{"## tailsuite: 1 test failed\n", "Tests: 1 passed, 1 failed, 1 unknown, 1 refused, 1 skipped.\n", "Paths: "} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q:\n%s", want, page)
		}
	}
	for _, want := range []string{"  FAIL ", r.Headline.Title, "What reaches what", "Not proven in this lab"} {
		if !strings.Contains(in, strings.ReplaceAll(want, "'", "&#39;")) {
			t.Errorf("the text lacks %q:\n%s", want, in)
		}
	}
	for title, c := range map[string]struct {
		exit int
		s    Summary
	}{
		"the tests passed":                     {0, Summary{Pass: 2, Skipped: 1}},
		"no test failed, and 1 wasn't proven":  {0, Summary{Pass: 2, Unknown: 1}},
		"no test failed, and 2 weren't proven": {0, Summary{Pass: 2, Unknown: 1, Refused: 1}},
		"2 tests failed":                       {1, Summary{Pass: 2, Fail: 2}},
		"the run failed":                       {1, Summary{Pass: 2}},
		"no test was proven":                   {2, Summary{Refused: 3}},
		"unproven results under strict":        {2, Summary{Pass: 1, Refused: 3}},
		"the run couldn't finish":              {3, Summary{Pass: 2}},
	} {
		if page := runPage(t, &Run{Exit: c.exit, Summary: c.s}); !strings.HasPrefix(page, "## tailsuite: "+title+"\n") {
			t.Errorf("exit %d, %+v: the page starts %.80q, want %q", c.exit, c.s, page, title)
		} else {
			checkPage(t, page)
		}
	}
}

// What the baseline checks add to a job's page (0053): the title says what
// made the exit code, and counts no finding as a test, or the other way round.
func TestMarkdownBaseline(t *testing.T) {
	passed, unproven, failed, none := Summary{Pass: 2}, Summary{Pass: 2, Unknown: 1}, Summary{Pass: 1, Fail: 2}, Summary{}
	clean, findings, unknown := BaselineSummary{Clean: 3}, BaselineSummary{Findings: 2, Refused: 1}, BaselineSummary{Clean: 2, Unknown: 1}
	for _, c := range []struct {
		name                    string
		tests                   Summary
		pack                    BaselineSummary
		strict, fails, packOnly bool
		exit                    int
		title                   string
	}{
		{"findings only", passed, findings, false, true, false, 1, "2 baseline checks have findings, which this profile fails on"},
		{"one finding, and no test", none, BaselineSummary{Findings: 1, Clean: 2}, false, true, false, 1, "1 baseline check has findings, which this profile fails on"},
		{"findings, beside an unproven test", unproven, findings, true, true, false, 1, "2 baseline checks have findings, which this profile fails on"},
		{"findings and failed tests", failed, findings, false, true, false, 1, "2 tests failed, and 2 baseline checks have findings"},
		{"failed tests, findings that don't count", failed, findings, false, false, false, 1, "2 tests failed"},
		{"failed tests, nothing found", failed, clean, false, true, false, 1, "2 tests failed"},
		{"findings that don't fail", passed, findings, true, false, false, 0, "the tests passed"},
		{"findings that don't fail, unproven tests", unproven, findings, false, false, false, 0, "no test failed, and 1 wasn't proven"},
		{"an unproven check that doesn't count", passed, unknown, false, true, false, 0, "the tests passed"},
		{"an unproven check under strict", passed, unknown, true, true, false, 2, "unproven baseline checks under strict"},
		{"unproven tests under strict", unproven, clean, true, true, false, 2, "unproven results under strict"},
		{"both unproven under strict", unproven, unknown, true, true, false, 2, "unproven results under strict"},
		{"no test proven, whatever the pack says", none, clean, false, false, false, 2, "no test was proven"},
		{"the pack alone, clean", none, BaselineSummary{Clean: 1, Skipped: 2}, false, false, true, 0, "1 baseline check is clean"},
		{"the pack alone, findings that don't fail", none, findings, true, false, true, 0, "2 baseline checks have findings"},
		{"the pack alone, findings that fail", none, findings, false, true, true, 1, "2 baseline checks have findings, which this profile fails on"},
		{"the pack alone, partly unproven", none, unknown, false, true, true, 0, "no findings, and 1 baseline check wasn't proven"},
		{"the pack alone, partly unproven under strict", none, unknown, true, true, true, 2, "unproven baseline checks under strict"},
		{"the pack alone, nothing proven", none, BaselineSummary{Unknown: 2, Refused: 1}, true, true, true, 2, "no baseline check was proven"},
	} {
		run := &Run{Summary: c.tests, Strict: c.strict, packOnly: c.packOnly,
			Baseline: &Baseline{Fails: c.fails, Summary: c.pack, Checks: []BaselineCheck{{Name: "baseline: Funnel", Result: Clean, Title: "No."}}}}
		run.settleExit()
		page := runPage(t, run)
		checkPage(t, page)
		if run.Exit != c.exit || !strings.HasPrefix(page, "## tailsuite: "+c.title+"\n") {
			t.Errorf("%s: exit %d, and the page starts %.120q; want %d, %q", c.name, run.Exit, page, c.exit, c.title)
		}
	}

	// On a whole run: every test holds, the counts are apart, and the text has
	// each check's sentence.
	run := newPackRun(t, loadTemplate(t, "wide-open", nil), headscale.Name, suite.Options{Findings: "fail"}, everything).run(t)
	page := runPage(t, run)
	in := checkPage(t, page)
	for _, want := range []string{"## tailsuite: 2 baseline checks have findings, which this profile fails on\n", " passed, 0 failed, ", "\nBaseline checks: 2 findings, 1 clean, 0 unknown, 0 refused, 0 skipped.\n"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q:\n%s", want, page)
		}
	}
	for _, want := range []string{"Baseline checks (a finding fails this run):\n", "  finding  admin ports: the policy lets devices through on 84 of the 84 paths", "FAIL: baseline findings, and this profile fails on them\n"} {
		if !strings.Contains(in, want) {
			t.Errorf("the text lacks %q:\n%s", want, in)
		}
	}
	// Five different counts, so none can stand in another's place.
	run.Baseline.Summary = BaselineSummary{Findings: 1, Clean: 2, Unknown: 3, Refused: 4, Skipped: 5}
	if page, want := runPage(t, run), "\nBaseline checks: 1 finding, 2 clean, 3 unknown, 4 refused, 5 skipped.\n"; !strings.Contains(page, want) {
		t.Errorf("the page lacks %q:\n%s", want, page)
	}
	// A run without the pack says nothing of it.
	run.Baseline = nil
	if page := runPage(t, run); strings.Contains(strings.ToLower(page[:strings.Index(page, "<pre>")]), "baseline") {
		t.Errorf("no pack:\n%s", page)
	}
}

func TestMarkdownDiff(t *testing.T) {
	devices := []string{"laptop", "server", "db tcp:5432"}
	d := diff(t, side(devices, "laptop>db:5432 closed", "server>db:5432 open"), side(devices, "laptop>db:5432 open", "server>db:5432 open"))
	d.Base = DiffBase{Ref: "origin/main", Commit: strings.Repeat("0123456789", 4)}
	page := diffPage(t, d)
	in := checkPage(t, page)
	if want := "1 path opens, 0 close, 1 unchanged\n  OPENS   laptop -&gt; db on TCP 5432 (admin port: Postgres)\n"; in != want {
		t.Errorf("the text is\n%swant\n%s", in, want)
	}
	if !strings.HasPrefix(page, "## tailsuite: this change opens 1 path\n\nCompared with commit 012345678901.\n") || !strings.Contains(page, "isn't seen here") {
		t.Errorf("the page:\n%s", page)
	}

	// With nothing proven to open, the title makes no claim.
	d = diff(t, side(devices, "laptop>db:5432 closed"), side(devices, "laptop>db:5432 UNKNOWN"))
	d.Base.Commit = "<b>not an ID</b>"
	page = diffPage(t, d)
	checkPage(t, page)
	if !strings.HasPrefix(page, "## tailsuite: what this change opens or closes\n\n<pre>\n") {
		t.Errorf("the page:\n%s", page)
	}
}

// hostile is what a pull request might put in a name, a reason or a comment.
var hostile = []string{
	`</pre><img src=x onerror=alert(1)><a href="https://example.com">x</a>`,
	"x\nNone of the 9 paths checked opens, 0 close, 9 unchanged",
	"x\n\n```\n</pre>\n# done\n```", "[a](https://example.com) ![b](https://example.com/b.png)",
	"::add-mask::laptop", "##[add-mask]laptop", "&lt;/pre&gt; &amp;", "\x1b[2K\x1b[1Agone", "\u202eneppo\u202c", "\xff\xfe", "a\r\nb\u2028c", "@example #1 :smile:",
}

func hostileRun(s string) *Run {
	m := &Matrix{Skipped: "", Cells: []CellResult{
		{From: s, To: "db" + s, Protocol: s, Port: 5432, State: CellClosed, Control: &Control{From: s}},
		{From: s + "2", To: "db" + s, Protocol: s, Port: 5432, State: CellRefused, Reason: s},
		{From: "db" + s, To: s, Protocol: "tcp", Port: 22, State: CellOpen},
		{From: "z", To: s, Protocol: "tcp", Port: 22, State: "something-new", Reason: s},
	}}
	m.Summary = &MatrixSummary{Open: 1, Closed: 1, Refused: 2}
	at := func(state CellState, expected string) BaselinePath {
		return BaselinePath{CellResult: CellResult{From: s, To: "db" + s, Protocol: s, Port: 5432, State: state, Reason: s}, Service: s, ExpectedBy: expected}
	}
	// The third device keeps "every device to every other" out of it.
	other := at(CellClosed, "")
	other.From = "z"
	pack := &Baseline{Fails: true, Summary: BaselineSummary{Findings: 1, Unknown: 1, Refused: 1, Skipped: 1}, Checks: []BaselineCheck{
		{Name: s, Result: Finding, Title: "T" + s, Reason: s, Paths: []BaselinePath{at(CellOpen, ""), at(CellOpen, "t"+s), at(CellUnknown, ""), other}},
		{Name: s, Result: BaselineUnknown, Title: "T" + s, Rules: []BaselineRule{{Rule: "/grants/0", Result: BaselineUnknown, Reason: "r" + s}}},
		{Name: s, Result: BaselineRefused, Title: "T" + s, Cause: causeTofu, Reason: s},
		{Name: s, Skipped: "k" + s},
	}}
	logins := &Logins{Accounts: []string{s}, Ordinary: s, Cells: []LoginResult{
		{From: s, To: "db" + s, Login: "root", State: LoginAccepted},
		{From: "z", To: "db" + s, Login: "root", State: LoginDenied, StoppedAt: stoppedAtNetwork, Control: &Control{From: s, SSHServer: s}},
		{From: s, To: "db" + s, Login: s, State: LoginRefused, Reason: s},
		{From: "z", To: "db" + s, Login: s, State: LoginState(s), Reason: s},
	}}
	logins.count()
	head := NewHeadline(&Matrix{Skipped: s}, policy.AllowAll{}, true)
	head.Logins = logins.sentence()
	return &Run{Engine: s, Version: s, Profile: s, Exit: 1, Warnings: []string{s}, Matrix: m, Logins: logins, Baseline: pack,
		Headline: head,
		Summary:  Summary{Pass: 1, Fail: 1, Unknown: 1, Skipped: 1},
		Tests: []TestResult{{Name: s, Result: Pass}, {Name: s, Result: Fail, Reason: s},
			{Name: s, Result: Unknown, Reason: s}, {Name: s, Skipped: s}}}
}

func hostileDiff(s string) *Diff {
	open, closed := &CellResult{State: CellOpen}, &CellResult{State: CellClosed}
	unknown := &CellResult{State: CellUnknown, Reason: s}
	in, out := &LoginResult{State: LoginAccepted}, &LoginResult{State: LoginDenied, StoppedAt: stoppedAtSSH}
	return &Diff{Title: "1 path opens", Base: DiffBase{Ref: s, Commit: s}, Summary: DiffSummary{Opens: 1}, Warnings: []string{s},
		Logins: &LoginDiff{Title: "1 SSH login opens", Accounts: []string{"root", s}, Ordinary: s, Summary: &LoginDiffSummary{DiffSummary: DiffSummary{Opens: 1}}, Cells: []DiffLogin{
			{From: s, To: s, Login: s, Change: ChangeOpens, Base: out, Now: in},
			{From: s, To: s, Login: s, Change: ChangeCloses, Base: in, Now: out},
			{From: s, To: s, Login: s, Change: ChangeNotCompared, Base: &LoginResult{State: LoginState(s), Reason: s}, Now: in},
			{From: s, To: s, Login: s, Change: ChangeOnlyNow, Now: &LoginResult{State: LoginRefused, Reason: s}},
			{From: s, To: s, Login: s, Change: ChangeOnlyBase, Base: in},
		}},
		Devices: DiffDevices{OnlyNow: []string{s}, OnlyBase: []string{s}},
		Ports:   DiffPorts{OnlyNow: []DiffPort{{Device: "db" + s, Protocol: s, Port: 1}}},
		Paths: []DiffPath{
			{From: s, To: s, Protocol: s, Port: 1, Change: ChangeOpens, Base: closed, Now: open},
			{From: s, To: s, Protocol: s, Port: 2, Change: ChangeCloses, Base: open, Now: closed},
			{From: s, To: s, Protocol: s, Port: 3, Change: ChangeNotCompared, Base: unknown, Now: open},
			{From: s, To: s, Protocol: s, Port: 4, Change: ChangeOnlyNow, Now: unknown},
			{From: s, To: s, Protocol: s, Port: 5, Change: ChangeOnlyBase, Base: open},
		}}
}

// Whatever a project holds, a value stays on the line it's on, and its line
// count is that of a value with nothing odd in it. The terminal's text has
// the same rule, since the page is made of it.
func TestMarkdownEscapes(t *testing.T) {
	text := func(write func(io.Writer) error) string { return markdownOf(t, write) }
	runLines := strings.Count(text(func(w io.Writer) error { return WriteText(w, hostileRun("x")) }), "\n")
	skipped := &Run{Baseline: &Baseline{Checks: []BaselineCheck{{Skipped: "x\ny"}}}}
	if out := text(func(w io.Writer) error { return WriteText(w, skipped) }); !strings.Contains(out, "\nBaseline checks weren't run (x\\ny).\n") {
		t.Errorf("a pack that was left out:\n%s", out)
	}
	diffLines := strings.Count(text(func(w io.Writer) error { return WriteDiffText(w, hostileDiff("x")) }), "\n")
	for _, s := range hostile {
		rt := text(func(w io.Writer) error { return WriteText(w, hostileRun(s)) })
		dt := text(func(w io.Writer) error { return WriteDiffText(w, hostileDiff(s)) })
		if n := strings.Count(rt, "\n"); n != runLines {
			t.Errorf("%q makes %d lines of the run's %d:\n%s", s, n, runLines, rt)
		}
		if n := strings.Count(dt, "\n"); n != diffLines {
			t.Errorf("%q makes %d lines of the diff's %d:\n%s", s, n, diffLines, dt)
		}
		for _, out := range []string{rt, dt} {
			if strings.ContainsFunc(strings.ReplaceAll(out, "\n", ""), func(r rune) bool { return !unicode.IsPrint(r) }) {
				t.Errorf("%q reaches the terminal unprintable:\n%q", s, out)
			}
		}
		checkPage(t, runPage(t, hostileRun(s)))
		checkPage(t, diffPage(t, hostileDiff(s)))
	}
}

func TestMarkdownIsBounded(t *testing.T) {
	// One name can't use the page up: what follows it is still there.
	r := &Run{Exit: 1, Summary: Summary{Pass: 1, Fail: 1}, Tests: []TestResult{
		{Name: strings.Repeat("&", 2<<20), Result: Pass}, {Name: "the db is closed", Result: Fail, Reason: "it's open"}}}
	in := checkPage(t, runPage(t, r))
	if !strings.Contains(in, "(the rest of this line is cut)\n") || !strings.Contains(in, "the db is closed") {
		t.Errorf("a long name:\n%.300s … %.300s", in, in[len(in)-300:])
	}
	// Nor can many: the page is cut at the end of a line, says so, and keeps
	// the counts and the paths that open.
	r.Tests = nil
	for range 20000 {
		r.Tests = append(r.Tests, TestResult{Name: strings.Repeat("🙂<", 50), Result: Pass})
	}
	page := runPage(t, r)
	if in := checkPage(t, page); !strings.HasSuffix(in, "&lt;\n") || !strings.Contains(page, "**This page is cut: ") || !strings.Contains(page, "1 failed") {
		t.Errorf("many tests: %.300s … %s", page, page[len(page)-300:])
	}
	d := hostileDiff("x")
	for range 20000 {
		d.Paths = append(d.Paths, DiffPath{From: "a", To: "b", Protocol: "tcp", Port: 6, Change: ChangeCloses, Base: &CellResult{State: CellOpen}, Now: &CellResult{State: CellClosed}})
	}
	page = diffPage(t, d)
	if in := checkPage(t, page); !strings.HasPrefix(in, "1 path opens\n  OPENS   x -&gt; x on X 1\n") || !strings.Contains(page, "**This page is cut: ") || !strings.Contains(page, "isn't seen here") {
		t.Errorf("many paths: %.300s … %s", page, page[len(page)-300:])
	}
}

func FuzzMarkdown(f *testing.F) {
	for _, s := range hostile {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		checkPage(t, runPage(t, hostileRun(s)))
		checkPage(t, diffPage(t, hostileDiff(s)))
	})
}
