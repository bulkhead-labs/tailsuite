package runner

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

func TestRead(t *testing.T) {
	for name, c := range map[string]struct {
		res   agent.ProbeResult
		want  string
		cause string
	}{
		"reached":              {agent.ProbeResult{Outcome: agent.Success, Connected: true, Peer: "db"}, sawReached, ""},
		"the wrong node":       {agent.ProbeResult{Outcome: agent.Success, Connected: true, Peer: "server"}, sawUnknown, "other-peer"},
		"something else":       {agent.ProbeResult{Outcome: agent.Success, Connected: true}, sawUnknown, "other-peer"},
		"dropped":              {agent.ProbeResult{Outcome: agent.Timeout}, sawBlocked, ""},
		"connected then quiet": {agent.ProbeResult{Outcome: agent.Timeout, Connected: true}, sawUnknown, "silent"},
		"no route":             {agent.ProbeResult{Outcome: agent.Error, Detail: "dial tcp 100.64.0.2:5432: connect: network is unreachable"}, sawBlocked, ""},
		"refused":              {agent.ProbeResult{Outcome: agent.Refused}, sawUnknown, "target-refused"},
		"other error":          {agent.ProbeResult{Outcome: agent.Error, Detail: "no buffer space"}, sawUnknown, "probe-error"},
	} {
		if got, _, cause := read(c.res, "db"); got != c.want || cause != c.cause {
			t.Errorf("%s: saw %s cause %q, want %s %q", name, got, cause, c.want, c.cause)
		}
	}
}

func TestJudge(t *testing.T) {
	h := func(saws ...string) []HalfResult {
		var out []HalfResult
		for i, s := range saws {
			out = append(out, HalfResult{Protocol: []string{"tcp", "udp"}[i], Saw: s})
		}
		return out
	}
	for name, c := range map[string]struct {
		expect    string
		halves    []HalfResult
		want      Result
		wantCause string
	}{
		"allow, reached":                 {suite.Allow, h(sawReached), Pass, "halves"},
		"allow, blocked":                 {suite.Allow, h(sawBlocked), Fail, "halves"},
		"allow, unknown":                 {suite.Allow, h(sawUnknown), Unknown, "halves"},
		"deny, blocked":                  {suite.Deny, h(sawBlocked), Pass, "halves"},
		"deny, reached":                  {suite.Deny, h(sawReached), Fail, "halves"},
		"deny, unknown":                  {suite.Deny, h(sawUnknown), Unknown, "halves"},
		"accept, tcp reached, udp ?":     {suite.Allow, h(sawReached, sawUnknown), Pass, "halves"},
		"accept, tcp blocked, udp ?":     {suite.Allow, h(sawBlocked, sawUnknown), Unknown, "halves"},
		"deny, tcp blocked, udp ?":       {suite.Deny, h(sawBlocked, sawUnknown), Unknown, "halves"},
		"deny, tcp reached, udp ?":       {suite.Deny, h(sawReached, sawUnknown), Fail, "halves"},
		"accept, both blocked":           {suite.Allow, h(sawBlocked, sawBlocked), Fail, "halves"},
		"deny, both blocked":             {suite.Deny, h(sawBlocked, sawBlocked), Pass, "halves"},
		"check without an SSH probe yet": {suite.Check, h(sawUnknown), Refused, "needs-ssh"},
	} {
		if got, _, cause := judge(c.expect, c.halves); got != c.want || cause != c.wantCause {
			t.Errorf("%s: %s cause %q, want %s %q", name, got, cause, c.want, c.wantCause)
		}
	}
}

func TestPairAndHalfCauses(t *testing.T) {
	r := &runner{}
	// A pair the engine refuses is the engine's cause.
	pt := suite.Planned{Test: suite.Test{Name: "x", Port: 5432, Expect: suite.Deny, Protocols: []string{"tcp"}}}
	pp := suite.PlannedPair{Pair: suite.Pair{From: "a", To: "b"}, Probe: "tcp"}
	pp.Needs = suite.Needs{Refused: []string{"refused"}, Refusals: []suite.Refusal{{Engine: "headscale", Capability: engine.IPSets}}}
	if pr := r.pair(t.Context(), pt, pp); pr.Cause != "engine" || pr.Result != Refused {
		t.Errorf("engine pair: %+v", pr)
	}
	// An SSH check the judge refuses is needs-ssh, and its half waits on #59.
	pt.Expect = suite.Check
	pp.Needs = suite.Needs{}
	pp.Probe = "ssh"
	pr := r.pair(t.Context(), pt, pp)
	if pr.Cause != "needs-ssh" || pr.Result != Refused || len(pr.Halves) != 1 || pr.Halves[0].Cause != "no-probe" || pr.Halves[0].Issue != 59 {
		t.Errorf("ssh pair: %+v", pr)
	}
	// A protocol with no probe yet is no-probe with its issue.
	pp.Probe = "tcp"
	h := r.half(t.Context(), pp, 53, "udp")
	if h.Saw != sawUnknown || h.Cause != "no-probe" || h.Issue != 56 {
		t.Errorf("udp half: %+v", h)
	}
}

func TestCombineAndExit(t *testing.T) {
	p := func(rs ...Result) []PairResult {
		var out []PairResult
		for _, r := range rs {
			out = append(out, PairResult{From: "a", To: "b", Result: r})
		}
		return out
	}
	for want, pairs := range map[Result][]PairResult{
		Fail:    p(Pass, Refused, Fail, Unknown),
		Refused: p(Pass, Unknown, Refused),
		Unknown: p(Pass, Unknown),
		Pass:    p(Pass, Pass),
	} {
		if got, _ := combine(pairs); got != want {
			t.Errorf("combine: %s, want %s", got, want)
		}
	}
	for _, c := range []struct {
		s      Summary
		strict bool
		want   int
	}{
		{Summary{Pass: 3}, false, 0},
		{Summary{Pass: 3, Unknown: 1}, false, 0},
		{Summary{Pass: 3, Unknown: 1}, true, 2},
		{Summary{Pass: 3, Fail: 1}, true, 1},
		{Summary{Unknown: 2, Refused: 1}, false, 2}, // nothing proven
		{Summary{Skipped: 4}, false, 2},
	} {
		if got := exitCode(c.s, c.strict); got != c.want {
			t.Errorf("%+v strict %v: %d, want %d", c.s, c.strict, got, c.want)
		}
	}
}

func sampleRun(strict bool) *Run {
	return &Run{
		Engine: "headscale", Version: "headscale 0.29.5", Profile: "pr", Strict: strict,
		Tests: []TestResult{
			{Name: "engineers reach the web tier", Source: "tests", Result: Pass},
			{Name: "laptops can't reach the database", Source: "tests", Result: Fail, Reason: "expected deny, and the traffic got through"},
			{Name: "policy tests[0]: alice@example.com → tag:db:5432", Source: "policy", Result: Unknown, Reason: "udp: there's no udp probe yet (#56)"},
			{Name: "bob reaches the office", Source: "tests", Result: Refused, Reason: "headscale refuses ip-sets"},
			{Name: "slow one", Source: "tests", Skipped: "skip slow", SkippedBy: &suite.Skip{Flag: "skip", Value: "slow"}},
		},
		Summary: Summary{Pass: 1, Fail: 1, Unknown: 1, Refused: 1, Skipped: 1},
		Exit:    1,
	}
}

func TestWriteJUnit(t *testing.T) {
	for _, strict := range []bool{false, true} {
		var b bytes.Buffer
		if err := WriteJUnit(&b, sampleRun(strict)); err != nil {
			t.Fatal(err)
		}
		var doc junitSuites
		if err := xml.Unmarshal(b.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		s := doc.Suites[0]
		if s.Tests != 5 || s.Failures != 1 {
			t.Errorf("strict %v: %+v", strict, s)
		}
		// UNKNOWN and REFUSED are skipped, or errors under strict; never a
		// failure, and never a pass.
		wantErrors, wantSkipped := 0, 3
		if strict {
			wantErrors, wantSkipped = 2, 1
		}
		if s.Errors != wantErrors || s.Skipped != wantSkipped {
			t.Errorf("strict %v: errors %d skipped %d", strict, s.Errors, s.Skipped)
		}
		// A cell is not a test: the matrix adds nothing.
		run := sampleRun(strict)
		run.Matrix = startupMatrix()
		var with bytes.Buffer
		if err := WriteJUnit(&with, run); err != nil {
			t.Fatal(err)
		}
		if with.String() != b.String() {
			t.Errorf("strict %v: a matrix changed the JUnit:\n%s", strict, with.String())
		}
	}
}

func TestWriteText(t *testing.T) {
	var b bytes.Buffer
	if err := WriteText(&b, sampleRun(false)); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"Not proven in this lab", "UNKNOWN", "REFUSED", "1 passed, 1 failed, 1 unknown, 1 refused, 1 skipped", "FAIL\n", "skipped slow one (skip slow)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	// An unproven test is listed apart, and never among the passes.
	head := out[:strings.Index(out, "Not proven")]
	if strings.Contains(head, "PASS    policy") {
		t.Errorf("%s", out)
	}
}

func TestFilterAdmits(t *testing.T) {
	db := netip.MustParseAddr("100.64.0.3")
	nodes := map[string]netip.Addr{"laptop": netip.MustParseAddr("100.64.0.1"), "server": netip.MustParseAddr("100.64.0.2"), "db": db}
	f := engine.Filter{Rules: []engine.FilterRule{
		// tag:prod → tag:db on 5432, compiled for db.
		{SrcIPs: []string{"100.64.0.2"}, DstPorts: []engine.DstPort{{IP: db.String(), Ports: engine.PortRange{First: 5432, Last: 5432}}}},
		// A rule to another address on the same port admits no one to db.
		{SrcIPs: []string{"100.64.0.1"}, DstPorts: []engine.DstPort{{IP: "192.0.2.9", Ports: engine.PortRange{First: 5432, Last: 5432}}}},
		// The marker admits no node.
		{SrcIPs: []string{"192.0.2.77"}, DstPorts: []engine.DstPort{{IP: "*", Ports: engine.PortRange{First: 41000, Last: 41000}}}, IPProto: []int{6}},
	}}
	if got := filterAdmits(f, 5432, nodes, db); !slices.Equal(got, []string{"server"}) {
		t.Errorf("5432: %v", got)
	}
	if got := filterAdmits(f, 80, nodes, db); len(got) != 0 {
		t.Errorf("80: %v", got)
	}
	// An unreadable source gets no benefit of the doubt here.
	f.Rules = append(f.Rules, engine.FilterRule{SrcIPs: []string{"something-new"}, DstPorts: []engine.DstPort{{IP: "*", Ports: engine.PortRange{First: 0, Last: 65535}}}})
	if got := filterAdmits(f, 80, nodes, db); len(got) != 0 {
		t.Errorf("unreadable: %v", got)
	}
}

func TestLabsFault(t *testing.T) {
	laptop, db := netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.3")
	rule := func(src, dstIP string, proto ...int) engine.Filter {
		return engine.Filter{Rules: []engine.FilterRule{{SrcIPs: []string{src}, DstPorts: []engine.DstPort{{IP: dstIP, Ports: engine.PortRange{First: 5000, Last: 6000}}}, IPProto: proto}}}
	}
	for name, c := range map[string]struct {
		f     engine.Filter
		err   error
		fault string
	}{
		"no rule for the source":     {rule("100.64.0.2", db.String()), nil, ""},
		"the source is admitted":     {rule(laptop.String(), db.String()), nil, "filter-may-admit"},
		"a range admits it":          {rule("100.64.0.0-100.64.0.9", "*"), nil, "filter-may-admit"},
		"an unreadable source":       {rule("something-new", "*"), nil, "filter-may-admit"},
		"an unreadable destination":  {rule(laptop.String(), "something-new"), nil, "filter-may-admit"},
		"another destination":        {rule(laptop.String(), "192.0.2.9"), nil, ""},
		"UDP only":                   {rule(laptop.String(), "*", 17), nil, ""},
		"a CIDR destination with db": {rule(laptop.String(), "100.64.0.0/24"), nil, "filter-may-admit"},
		"an unreadable filter":       {engine.Filter{}, errors.New("exec failed"), "filter-unreadable"},
		"an empty filter":            {engine.Filter{}, nil, ""},
		"another port only":          {engine.Filter{Rules: []engine.FilterRule{{SrcIPs: []string{"*"}, DstPorts: []engine.DstPort{{IP: "*", Ports: engine.PortRange{First: 80, Last: 80}}}}}}, nil, ""},
	} {
		if cause, why := labsFault(c.f, c.err, 5432, laptop, db); cause != c.fault || (cause != "") != (why != "") {
			t.Errorf("%s: cause %q why %q, want %q", name, cause, why, c.fault)
		}
	}
}

func TestProgressIsMonotonicAndReachesTheTotal(t *testing.T) {
	var mu sync.Mutex
	var seen [][2]int
	p := newProgress(func(done, total int) {
		mu.Lock()
		seen = append(seen, [2]int{done, total})
		mu.Unlock()
	})
	p.start(12)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() { p.one() })
	}
	wg.Wait()
	if len(seen) != 13 {
		t.Fatalf("got %d progress calls, want 13: %v", len(seen), seen)
	}
	if seen[0] != [2]int{0, 12} {
		t.Errorf("first progress %v, want [0 12]", seen[0])
	}
	for i := 1; i < len(seen); i++ {
		if seen[i][1] != 12 || seen[i][0] != seen[i-1][0]+1 {
			t.Errorf("progress went from %v to %v", seen[i-1], seen[i])
		}
	}
	if seen[len(seen)-1] != [2]int{12, 12} {
		t.Errorf("last progress %v, want [12 12]", seen[len(seen)-1])
	}
	// A run with no pairs still starts and ends at zero, and a nil reporter
	// is a no-op.
	p.start(0)
	if last := seen[len(seen)-1]; last != [2]int{0, 0} {
		t.Errorf("zero-pair progress %v", last)
	}
	newProgress(nil).start(1)
	newProgress(nil).one()
}

func TestUnprove(t *testing.T) {
	run := &Run{Tests: []TestResult{
		{Name: "a", Result: Pass, Pairs: []PairResult{{Result: Pass}}},
		{Name: "b", Result: Fail, Pairs: []PairResult{{Result: Fail}, {Result: Pass}}},
		{Name: "c", Result: Refused, Reason: "posture"},
		{Name: "d", Skipped: "skip slow"},
	}, Summary: Summary{Pass: 1, Fail: 1, Refused: 1, Skipped: 1}, Exit: 1}
	run.Unprove("the policy changed")
	if want := (Summary{Unknown: 2, Refused: 1, Skipped: 1}); run.Summary != want {
		t.Errorf("summary = %+v, want %+v", run.Summary, want)
	}
	if run.Exit != 2 {
		t.Errorf("exit = %d, want 2: nothing proven", run.Exit)
	}
	for _, tr := range run.Tests[:2] {
		if tr.Result != Unknown || tr.Reason != "the policy changed" || tr.Cause != "unproved" {
			t.Errorf("%s: %s %q cause %q", tr.Name, tr.Result, tr.Reason, tr.Cause)
		}
		for _, p := range tr.Pairs {
			if p.Result != Unknown || p.Cause != "unproved" {
				t.Errorf("%s: a pair still %s cause %q", tr.Name, p.Result, p.Cause)
			}
		}
	}
	if run.Tests[2].Reason != "posture" {
		t.Error("a REFUSED result lost its reason")
	}

	// The matrix is taken back too: open and closed cells, and no others.
	// It changes nothing else.
	summary, exit := run.Summary, run.Exit
	run.Matrix = startupMatrix()
	dead := newCell(path("laptop>db:9"))
	dead.notProven("control-dead", "no control")
	past := newCell(path("bobs-laptop>server:81", ruleLeftOut))
	past.settle(HalfResult{Saw: sawReached}, "")
	run.Matrix.Cells = append(run.Matrix.Cells, dead, past)
	run.Unprove("the policy changed")
	if want := (MatrixSummary{Unknown: 8, Refused: 3}); *run.Matrix.Summary != want {
		t.Errorf("matrix %+v, want %+v", *run.Matrix.Summary, want)
	}
	for _, c := range run.Matrix.Cells {
		switch {
		case c.State == CellRefused:
			if c.Cause != "engine" || len(c.Refusals) == 0 {
				t.Errorf("%+v", c)
			}
		case c.Port == 9:
			if c.Cause != "control-dead" || c.Reason != "no control" {
				t.Errorf("an UNKNOWN cell lost its cause: %+v", c)
			}
		case c.State != CellUnknown || c.Cause != "unproved" || c.Reason != "the policy changed" || c.Control != nil:
			t.Errorf("%+v", c)
		}
	}
	if run.Summary != summary || run.Exit != exit {
		t.Errorf("the matrix changed the summary or the exit: %+v %d", run.Summary, run.Exit)
	}
	run.Matrix = skippedMatrix()
	if run.Unprove("again"); run.Matrix.Summary != nil {
		t.Errorf("a skipped matrix got a summary: %+v", run.Matrix.Summary)
	}
}

func TestRefuseAll(t *testing.T) {
	planned := []suite.Planned{
		{Test: suite.Test{Name: "a", From: "laptop", To: "db", Comment: "why", Port: 53, Protocols: []string{"udp"}}},
		{Test: suite.Test{Name: "b"}, Skipped: "skip slow", SkippedBy: &suite.Skip{Flag: "skip", Value: "slow"}},
		{Test: suite.Test{Name: "c", From: "laptop", To: "tag:db"}, Cause: "unresolved", Identity: "no-device", Side: "to"},
	}
	run := RefuseAll("headscale", "headscale 0.29.5", suite.Options{Profile: "default"}, planned, nil, nil, "tofu/ applies more")
	if want := (Summary{Refused: 2, Skipped: 1}); run.Summary != want || run.Exit != 2 {
		t.Errorf("summary %+v exit %d", run.Summary, run.Exit)
	}
	if run.Tests[0].Result != Refused || run.Tests[0].Reason != "tofu/ applies more" || run.Tests[1].Result != "" {
		t.Errorf("tests = %+v", run.Tests)
	}
	if run.Tests[0].Cause != "tofu" || run.Tests[0].From != "laptop" || run.Tests[0].To != "db" || run.Tests[0].Comment != "why" {
		t.Errorf("first result = %+v", run.Tests[0])
	}
	if run.Tests[1].SkippedBy == nil || run.Tests[1].SkippedBy.Flag != "skip" {
		t.Errorf("skippedBy = %+v", run.Tests[1].SkippedBy)
	}
	// A result-only test keeps the unresolved side, so the page names the
	// right selector.
	if run.Tests[2].Side != "to" || run.Tests[2].Identity != "no-device" {
		t.Errorf("unresolved side = %+v", run.Tests[2])
	}
	// Execute copies the same fields as RefuseAll.
	if tr := resultFor(planned[2]); tr.Side != "to" || tr.Cause != "unresolved" || tr.Identity != "no-device" {
		t.Errorf("resultFor = %+v", tr)
	}
	// The UI labels a line by what the test asserts, even with no traffic.
	if p := run.Tests[0].Protocols; len(p) != 1 || p[0] != "udp" {
		t.Errorf("protocols = %v", p)
	}
	// Every cell is REFUSED for the same reason, whatever the engine could
	// have done; it counts in the matrix's own summary only.
	if run.Matrix != nil {
		t.Errorf("a run with no planned matrix has %+v", run.Matrix)
	}
	m := &suite.Matrix{Cells: []suite.Cell{path("laptop>db:5432"), path("laptop>server:80", ruleLeftOut)}}
	run = RefuseAll("headscale", "headscale 0.29.5", suite.Options{Profile: "default"}, planned, m, nil, "tofu/ applies more")
	if want := (MatrixSummary{Refused: 2}); *run.Matrix.Summary != want {
		t.Errorf("matrix %+v", *run.Matrix.Summary)
	}
	for _, c := range run.Matrix.Cells {
		if c.State != CellRefused || c.Cause != "tofu" || c.Reason != "tofu/ applies more" || c.Outcome != nil {
			t.Errorf("%+v", c)
		}
	}
	if want := (Summary{Refused: 2, Skipped: 1}); run.Summary != want || run.Exit != 2 {
		t.Errorf("with a matrix: summary %+v exit %d", run.Summary, run.Exit)
	}
	m = &suite.Matrix{Skipped: "--run web", SkippedBy: &suite.Skip{Flag: "run", Value: "web"}}
	if run := RefuseAll("headscale", "headscale 0.29.5", suite.Options{}, planned, m, nil, "tofu/ applies more"); run.Matrix.Skipped != "--run web" || run.Matrix.Summary != nil {
		t.Errorf("a skipped matrix: %+v", run.Matrix)
	}
	// Side is additive OMIT-empty JSON.
	b, err := json.Marshal(TestResult{Name: "x"})
	if err != nil || strings.Contains(string(b), `"side"`) {
		t.Errorf("empty side in JSON: %s %v", b, err)
	}
	if b, _ := json.Marshal(run.Tests[2]); !strings.Contains(string(b), `"side":"to"`) {
		t.Errorf("side missing from JSON: %s", b)
	}
}

func TestJSONCompatibility(t *testing.T) {
	// A run written before causes, from/to and comments still reads.
	old := `{"engine":"headscale","version":"headscale 0.29.5","profile":"default","tests":[{"name":"a","source":"tests","where":"t","labels":[],"expect":"allow","port":80,"result":"PASS","pairs":[{"from":"laptop","to":"server","probe":"http","result":"PASS"}]}],"summary":{"pass":1},"exit":0}`
	var run Run
	if err := json.Unmarshal([]byte(old), &run); err != nil {
		t.Fatal(err)
	}
	if len(run.Tests) != 1 || run.Tests[0].Result != Pass || run.Tests[0].Cause != "" || run.Tests[0].Pairs[0].Cause != "" {
		t.Errorf("old JSON: %+v", run)
	}
	// Nor does it have a matrix, which isn't the same as an empty one.
	if run.Matrix != nil {
		t.Errorf("old JSON has the matrix %+v", run.Matrix)
	}
	b, err := json.Marshal(sampleRun(false))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"skippedBy"`) || !strings.Contains(string(b), `"result":"PASS"`) {
		t.Errorf("new JSON: %s", b)
	}
	if strings.Contains(string(b), `"matrix"`) {
		t.Errorf("a run with no matrix writes one: %s", b)
	}
	// A matrix is one more key, and reads back as it was.
	full := sampleRun(false)
	full.Matrix = startupMatrix()
	with, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	var back Run
	if err := json.Unmarshal(with, &back); err != nil || Compare(full, &back) != nil || back.Matrix.Summary.Open != 3 {
		t.Errorf("a matrix read back: %v %+v", err, back.Matrix)
	}
	back.Matrix = nil
	if without, _ := json.Marshal(back); string(without) != string(b) {
		t.Errorf("a matrix changes the rest of the JSON:\n%s\n%s", without, b)
	}
}
