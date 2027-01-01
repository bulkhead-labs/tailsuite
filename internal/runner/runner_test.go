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
	noRoute := agent.ProbeResult{Outcome: agent.Error, NoRoute: true, Detail: "network is unreachable through tailscale0: the node has no route to 100.64.0.2; nothing was sent"}
	const silence = "no reply to 3 datagrams in 3s: a timeout, not a refusal"
	for name, c := range map[string]struct {
		probe string
		res   agent.ProbeResult
		want  string
		cause string
	}{
		"reached":              {"tcp", agent.ProbeResult{Outcome: agent.Success, Connected: true, Peer: "db"}, sawReached, ""},
		"the wrong node":       {"tcp", agent.ProbeResult{Outcome: agent.Success, Connected: true, Peer: "server"}, sawUnknown, "other-peer"},
		"something else":       {"tcp", agent.ProbeResult{Outcome: agent.Success, Connected: true}, sawUnknown, "other-peer"},
		"dropped":              {"tcp", agent.ProbeResult{Outcome: agent.Timeout}, sawBlocked, ""},
		"connected then quiet": {"http", agent.ProbeResult{Outcome: agent.Timeout, Connected: true}, sawUnknown, "silent"},
		"no route":             {"tcp", noRoute, sawBlocked, ""},
		// The words alone aren't enough: only the agent's lookup, before it
		// sends anything, says there's no route through the tailnet.
		"unreachable, by the words only": {"tcp", agent.ProbeResult{Outcome: agent.Error, Detail: "sending: network is unreachable"}, sawUnknown, "probe-error"},
		"refused":                        {"tcp", agent.ProbeResult{Outcome: agent.Refused}, sawUnknown, "target-refused"},
		"other error":                    {"tcp", agent.ProbeResult{Outcome: agent.Error, Detail: "no buffer space"}, sawUnknown, "probe-error"},

		"udp, answered":                {"udp", agent.ProbeResult{Outcome: agent.Success, Peer: "db", Sent: 1}, sawReached, ""},
		"udp, the wrong node":          {"udp", agent.ProbeResult{Outcome: agent.Success, Peer: "server", Sent: 1}, sawUnknown, "other-peer"},
		"udp, not to this probe":       {"udp", agent.ProbeResult{Outcome: agent.Success, Sent: 3}, sawUnknown, "other-peer"},
		"udp, silence":                 {"udp", agent.ProbeResult{Outcome: agent.Timeout, Sent: 3, Detail: silence}, sawBlocked, ""},
		"udp, no route":                {"udp", noRoute, sawBlocked, ""},
		"udp, port unreachable":        {"udp", agent.ProbeResult{Outcome: agent.Refused, Sent: 1}, sawUnknown, "target-refused"},
		"udp, no source port left":     {"udp", agent.ProbeResult{Outcome: agent.Error, Detail: "no unused UDP source port is left"}, sawUnknown, "probe-error"},
		"a ping, answered":             {"icmp", agent.ProbeResult{Outcome: agent.Success, Sent: 1}, sawReached, ""},
		"a ping, silence":              {"icmp", agent.ProbeResult{Outcome: agent.Timeout, Sent: 3, Detail: "no reply to 3 pings in 3s"}, sawBlocked, ""},
		"a ping, no route":             {"icmp", noRoute, sawBlocked, ""},
		"a ping, someone else's":       {"icmp", agent.ProbeResult{Outcome: agent.Error, Sent: 3, Detail: "no reply to 3 pings in 3s from 100.64.0.2, but a reply came without this probe's value"}, sawUnknown, "probe-error"},
		"a ping, turned away":          {"icmp", agent.ProbeResult{Outcome: agent.Error, Sent: 1, Detail: "read: connection refused"}, sawUnknown, "probe-error"},
		"a ping, no socket to send it": {"icmp", agent.ProbeResult{Outcome: agent.Error, Detail: "the node may not open a ping socket"}, sawUnknown, "probe-error"},
	} {
		got, reason, cause := read(c.probe, c.res, "db")
		if got != c.want || cause != c.cause {
			t.Errorf("%s: saw %s cause %q, want %s %q", name, got, cause, c.want, c.cause)
		}
		if (reason == "") != (got == sawReached) {
			t.Errorf("%s: saw %s, with the reason %q", name, got, reason)
		}
		// Silence says how much was sent, and that it isn't a refusal.
		if c.probe != "tcp" && c.res.Outcome == agent.Timeout && !c.res.Connected && reason != c.res.Detail {
			t.Errorf("%s: the reason is %q, want the agent's own", name, reason)
		}
	}
}

// Every pair of halves a policy test that names no protocol can have, and
// every half a test of one protocol can.
func TestJudge(t *testing.T) {
	half := func(proto, saw string) HalfResult {
		h := HalfResult{Protocol: proto, Saw: saw}
		if saw != sawReached {
			h.Reason = proto + " " + saw
		}
		return h
	}
	const R, B, U = sawReached, sawBlocked, sawUnknown
	for _, c := range []struct {
		tcp, udp    string
		allow, deny Result
		through     string
	}{
		{R, R, Pass, Fail, "TCP and UDP"},
		{R, B, Pass, Fail, "TCP"},
		{R, U, Pass, Fail, "TCP"},
		{B, R, Pass, Fail, "UDP"},
		{U, R, Pass, Fail, "UDP"},
		{B, B, Fail, Pass, ""},
		{B, U, Unknown, Unknown, ""},
		{U, B, Unknown, Unknown, ""},
		{U, U, Unknown, Unknown, ""},
	} {
		halves := []HalfResult{half("tcp", c.tcp), half("udp", c.udp)}
		if got, _, cause := judge(suite.Allow, halves); got != c.allow || cause != "halves" {
			t.Errorf("accept, tcp %s, udp %s: %s (%s), want %s", c.tcp, c.udp, got, cause, c.allow)
		}
		got, reason, cause := judge(suite.Deny, halves)
		if got != c.deny || cause != "halves" {
			t.Errorf("deny, tcp %s, udp %s: %s (%s), want %s", c.tcp, c.udp, got, cause, c.deny)
		}
		if want := "expected deny, and the traffic got through over " + c.through; got == Fail && reason != want {
			t.Errorf("deny, tcp %s, udp %s says %q, want %q", c.tcp, c.udp, reason, want)
		}
		if got == Unknown && (!strings.Contains(reason, "tcp: ") || !strings.Contains(reason, "udp: ")) {
			t.Errorf("deny, tcp %s, udp %s says %q, want both halves", c.tcp, c.udp, reason)
		}
	}
	for _, proto := range []string{"tcp", "udp", "icmp"} {
		for saw, want := range map[string][2]Result{R: {Pass, Fail}, B: {Fail, Pass}, U: {Unknown, Unknown}} {
			halves := []HalfResult{half(proto, saw)}
			if got, _, _ := judge(suite.Allow, halves); got != want[0] {
				t.Errorf("allow, %s %s: %s, want %s", proto, saw, got, want[0])
			}
			if got, _, _ := judge(suite.Deny, halves); got != want[1] {
				t.Errorf("deny, %s %s: %s, want %s", proto, saw, got, want[1])
			}
		}
	}
	if _, reason, _ := judge(suite.Deny, []HalfResult{half("icmp", R)}); reason != "expected deny, and the ping got through" {
		t.Errorf("a ping that got through: %q", reason)
	}
	if got, _, cause := judge(suite.Check, []HalfResult{half("tcp", U)}); got != Unknown || cause != "halves" {
		t.Errorf("an expected check of something that isn't a login: %s %q", got, cause)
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
	// One refused only for a name nobody can tell isn't (0056).
	unclear := pp
	unclear.Needs = suite.Needs{Refused: []string{"refused"}, Refusals: []suite.Refusal{{Capability: suite.UnclearName}}}
	if pr := r.pair(t.Context(), pt, unclear); pr.Cause != "unclear-name" || pr.Result != Refused {
		t.Errorf("a pair with an unclear name: %+v", pr)
	}
	// A test that expects an SSH check is refused only for what the engine can't do.
	pt.Expect, pt.SSH = suite.Check, "root"
	pp.Needs = suite.Needs{Refused: []string{"refused"}, Refusals: []suite.Refusal{{Engine: "tailscale", Capability: engine.SSHCheck}}}
	pp.Probe = "ssh"
	if pr := r.pair(t.Context(), pt, pp); pr.Cause != "engine" || pr.Result != Refused || len(pr.Halves) != 0 {
		t.Errorf("a check on an engine without them: %+v", pr)
	}
	pp.Needs = suite.Needs{}
	// A protocol tailsuite has no probe for is no-probe, and waits on no
	// issue.
	pp.Probe = ""
	for proto, want := range map[string]string{"sctp": "has no probe for sctp", "gre": "has no probe for gre", "16": "has no probe for protocol 16"} {
		h := r.half(t.Context(), pt.Test, pp, proto)
		if h.Saw != sawUnknown || h.Cause != "no-probe" || h.Issue != 0 || h.Probe != "" || !strings.HasSuffix(h.Reason, want) {
			t.Errorf("%s half: %+v", proto, h)
		}
		// So the test is UNKNOWN whatever it expects.
		for _, expect := range []string{suite.Allow, suite.Deny} {
			if result, _, _ := judge(expect, []HalfResult{h}); result != Unknown {
				t.Errorf("%s, expecting %s: %s, want UNKNOWN", proto, expect, result)
			}
		}
	}
	// A half nothing listens for says how to have it probed, and how to say
	// that it doesn't matter.
	policys := suite.Test{Port: 5432, Protocols: []string{"tcp", "udp"}, Source: suite.SourcePolicy}
	own, one := policys, policys
	own.Source, one.Protocols = suite.SourceTests, []string{"tcp"}
	for _, c := range []struct {
		pt                   suite.Test
		probe, missing, want string
	}{
		{own, "udp", "tcp", "nothing listens on b TCP 5432 in the lab; add `{ tcp: 5432 }` to devices.b.listen, or give the test `probe: udp` if only UDP matters"},
		{one, "", "tcp", "nothing listens on b TCP 5432 in the lab; add `{ tcp: 5432 }` to devices.b.listen"},
		{policys, "tcp", "udp", "nothing listens on b UDP 5432 in the lab; add `{ udp: 5432 }` to devices.b.listen, or give the policy's test `\"proto\": \"tcp\"` if only TCP matters"},
		{policys, "udp", "tcp", "nothing listens on b TCP 5432 in the lab; add `{ tcp: 5432 }` to devices.b.listen, or give the policy's test `\"proto\": \"udp\"` if only UDP matters"},
	} {
		pp.Probe, pp.NoListener = c.probe, []string{c.missing}
		h := r.half(t.Context(), c.pt, pp, c.missing)
		if h.Saw != sawUnknown || h.Cause != "no-listener" || h.Issue != 0 || h.Probe != "" || h.Outcome != nil || h.Reason != c.want {
			t.Errorf("no %s listener: %+v, want %q", c.missing, h, c.want)
		}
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
			{Name: "laptops can't reach the database", Source: "tests", Result: Fail, Reason: "expected deny, and the traffic got through over TCP"},
			{Name: "policy tests[0]: alice@example.com → tag:db:5432", Source: "policy", Result: Unknown, Reason: "udp: nothing listens on db UDP 5432 in the lab"},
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
	nodes := map[string]netip.Addr{"laptop": netip.MustParseAddr("100.64.0.1"), "server": netip.MustParseAddr("100.64.0.2"), "phone": netip.MustParseAddr("100.64.0.4"), "tablet": netip.MustParseAddr("100.64.0.5"), "db": db}
	on := func(src, dst string, port uint16, protos ...int) engine.FilterRule {
		return engine.FilterRule{SrcIPs: []string{src}, DstPorts: []engine.DstPort{{IP: dst, Ports: engine.PortRange{First: port, Last: port}}}, IPProto: protos}
	}
	f := engine.Filter{Rules: []engine.FilterRule{
		// tag:prod → tag:db on 5432, compiled for db. No protocols means TCP,
		// UDP and ICMP.
		on("100.64.0.2", db.String(), 5432),
		// The same port, over one protocol.
		on("100.64.0.4", db.String(), 5432, 17),
		on("100.64.0.5", db.String(), 80, 6),
		// A rule to another address on the same port admits no one to db.
		on("100.64.0.1", "192.0.2.9", 5432),
		// The marker admits no node.
		on("192.0.2.77", "*", 41000, 6),
	}}
	for _, c := range []struct {
		proto string
		port  uint16
		want  []string
	}{
		{"tcp", 5432, []string{"server"}},
		{"udp", 5432, []string{"phone", "server"}},
		{"tcp", 80, []string{"tablet"}},
		{"udp", 80, nil},
		// A ping gets in wherever anything does, over any protocol.
		{"icmp", 0, []string{"phone", "server", "tablet"}},
	} {
		if got := filterAdmits(f, c.proto, c.port, nodes, db); !slices.Equal(got, c.want) {
			t.Errorf("%s %d: %v, want %v", c.proto, c.port, got, c.want)
		}
	}
	// An unreadable source gets no benefit of the doubt here.
	f = engine.Filter{Rules: []engine.FilterRule{{SrcIPs: []string{"something-new"}, DstPorts: []engine.DstPort{{IP: "*", Ports: engine.PortRange{First: 0, Last: 65535}}}}}}
	for _, proto := range []string{"tcp", "udp", "icmp"} {
		if got := filterAdmits(f, proto, 80, nodes, db); len(got) != 0 {
			t.Errorf("unreadable, %s: %v", proto, got)
		}
	}
}

func TestLabsFault(t *testing.T) {
	laptop, db := netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.3")
	rule := func(src, dstIP string, proto ...int) engine.Filter {
		return engine.Filter{Rules: []engine.FilterRule{{SrcIPs: []string{src}, DstPorts: []engine.DstPort{{IP: dstIP, Ports: engine.PortRange{First: 5000, Last: 6000}}}, IPProto: proto}}}
	}
	const may = "filter-may-admit"
	for name, c := range map[string]struct {
		f              engine.Filter
		err            error
		tcp, udp, icmp string
	}{
		"no rule for the source":     {rule("100.64.0.2", db.String()), nil, "", "", ""},
		"the source is admitted":     {rule(laptop.String(), db.String()), nil, may, may, may},
		"a range admits it":          {rule("100.64.0.0-100.64.0.9", "*"), nil, may, may, may},
		"an unreadable source":       {rule("something-new", "*"), nil, may, may, may},
		"an unreadable destination":  {rule(laptop.String(), "something-new"), nil, may, may, may},
		"another destination":        {rule(laptop.String(), "192.0.2.9"), nil, "", "", ""},
		"a CIDR destination with db": {rule(laptop.String(), "100.64.0.0/24"), nil, may, may, may},
		// Whatever a rule opens, it lets pings through.
		"TCP only":          {rule(laptop.String(), "*", 6), nil, may, "", may},
		"UDP only":          {rule(laptop.String(), "*", 17), nil, "", may, may},
		"ICMP only":         {rule(laptop.String(), "*", 1), nil, "", "", may},
		"SCTP only":         {rule(laptop.String(), "*", 132), nil, "", "", may},
		"another port only": {engine.Filter{Rules: []engine.FilterRule{{SrcIPs: []string{"*"}, DstPorts: []engine.DstPort{{IP: "*", Ports: engine.PortRange{First: 80, Last: 80}}}}}}, nil, "", "", may},
		// A source admitted by capability is let ping whatever the rule's
		// destination.
		"an unreadable source to another destination": {rule("cap:example.com/x", "192.0.2.9"), nil, "", "", may},
		"an unreadable filter":                        {engine.Filter{}, errors.New("exec failed"), "filter-unreadable", "filter-unreadable", "filter-unreadable"},
		"an empty filter":                             {engine.Filter{}, nil, "", "", ""},
	} {
		for proto, want := range map[string]string{"tcp": c.tcp, "udp": c.udp, "icmp": c.icmp} {
			port := uint16(5432)
			if proto == "icmp" {
				port = 0
			}
			if cause, why := labsFault(c.f, c.err, proto, port, laptop, db); cause != want || (cause != "") != (why != "") {
				t.Errorf("%s, %s: cause %q why %q, want %q", name, proto, cause, why, want)
			}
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
	run := RefuseAll("headscale", "headscale 0.29.5", suite.Options{Profile: "default"}, planned, nil, nil, nil, "tofu/ applies more")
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
	run = RefuseAll("headscale", "headscale 0.29.5", suite.Options{Profile: "default"}, planned, m, nil, nil, "tofu/ applies more")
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
	if run := RefuseAll("headscale", "headscale 0.29.5", suite.Options{}, planned, m, nil, nil, "tofu/ applies more"); run.Matrix.Skipped != "--run web" || run.Matrix.Summary != nil {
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
	// So does a refusal that the engine no longer gives: it stays what it was
	// until the next run (0072).
	var refused Run
	if err := json.Unmarshal([]byte(`{"engine":"headscale","tests":[{"name":"a","source":"tests","expect":"allow","port":80,"result":"REFUSED","cause":"engine","pairs":[{"from":"laptop","to":"desk","probe":"http","result":"REFUSED","cause":"engine","refusals":[{"engine":"headscale","capability":"autogroup-member","rule":"/grants/0"}]}]}],"summary":{"refused":1},"exit":0}`), &refused); err != nil {
		t.Fatal(err)
	}
	if p := refused.Tests[0].Pairs[0]; p.Result != Refused || len(p.Refusals) != 1 || p.Refusals[0].Capability != engine.AutogroupMember || p.Refusals[0].Rule != "/grants/0" {
		t.Errorf("a saved refusal reads back as %+v", p)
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
	// Nor does a run with no login have any key of one, and one with logins
	// reads back as it was (#221).
	for _, key := range []string{`"ssh"`, `"stoppedAt"`, `"sshServer"`} {
		if strings.Contains(string(with), key) {
			t.Errorf("a run with no login has %s", key)
		}
	}
	s := sshScript()
	s.open = nil
	ssh := execute(t, s.config(), loginTest("phone>server root", suite.Deny))
	with, err = json.Marshal(ssh)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"port":22,"ssh":"root"`, `"stoppedAt":"network"`, `"control":{"from":"server","alive":true,"sshServer":"on"}`} {
		if !strings.Contains(string(with), want) {
			t.Errorf("no %s in %s", want, with)
		}
	}
	back = Run{}
	if err := json.Unmarshal(with, &back); err != nil || Compare(ssh, &back) != nil || back.Tests[0].Pairs[0].stoppedAt() != "network" {
		t.Errorf("a login read back: %v %+v", err, back.Tests)
	}
}
