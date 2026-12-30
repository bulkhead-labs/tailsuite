package runner

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// These run on the scripted lab: they check what the runner makes of each
// protocol's answers. The integration tests are the evidence.

// policyTest is a test with one pair, from a path such as
// "laptop>db:5432", asserting the protocols. Its probe is the first of them
// that isn't in noListener.
func policyTest(p, expect string, protocols []string, noListener ...string) suite.Planned {
	c := path(p)
	c.Probe, c.NoListener = "", noListener
	for _, proto := range protocols {
		if c.Probe == "" && !slices.Contains(noListener, proto) {
			c.Probe = proto
		}
	}
	if slices.Equal(protocols, []string{"icmp"}) {
		c.Port = 0
	}
	return suite.Planned{Test: suite.Test{Name: p + " " + strings.Join(protocols, "+") + " " + expect, Port: c.Port, Expect: expect, Protocols: protocols}, Pairs: []suite.PlannedPair{c.PlannedPair}}
}

func onlyPair(t *testing.T, run *Run) PairResult {
	t.Helper()
	if len(run.Tests) != 1 || len(run.Tests[0].Pairs) != 1 {
		t.Fatalf("want one pair in %+v", run.Tests)
	}
	return run.Tests[0].Pairs[0]
}

var both = []string{"tcp", "udp"}

// Each half of a policy test has a control of its own protocol. A live TCP
// service never vouches for UDP, nor the other way round, nor does either
// for a ping.
func TestControlsAreByProtocol(t *testing.T) {
	// dns reaches db over both, and laptop over neither.
	lab := func() *scripted {
		return &scripted{nodes: []string{"laptop", "dns", "db"}, open: []string{"dns>db:5432", "dns>db:5432/udp"}}
	}
	s := lab()
	pr := onlyPair(t, execute(t, s.config(), policyTest("laptop>db:5432", suite.Deny, both)))
	if pr.Result != Pass || len(pr.Halves) != 2 || pr.Probe != "tcp" {
		t.Fatalf("both blocked: %+v", pr)
	}
	for i, proto := range both {
		h := pr.Halves[i]
		if h.Protocol != proto || h.Probe != proto || h.Saw != sawBlocked || h.Control == nil || !h.Control.Alive || h.Control.From != "dns" {
			t.Errorf("the %s half: %+v control %+v", proto, h, h.Control)
		}
	}
	var controls []string
	for _, p := range s.probes() {
		if p.from == "dns" {
			controls = append(controls, p.spec.Proto)
		}
	}
	if slices.Sort(controls); !slices.Equal(controls, both) {
		t.Errorf("controls over %v, want one over each", controls)
	}

	// One protocol's service is dead: it answers nobody, itself included.
	for _, dead := range []string{"tcp", "udp", "icmp"} {
		s := lab()
		s.reply = func(_, to string, spec agent.ProbeSpec) *agent.ProbeResult {
			if to == "db" && spec.Proto == dead {
				return &agent.ProbeResult{Outcome: agent.Timeout, Detail: "silence"}
			}
			return nil
		}
		run := execute(t, s.config(), policyTest("laptop>db:5432", suite.Deny, both), policyTest("laptop>db:0", suite.Deny, []string{"icmp"}))
		halves := append(slices.Clone(run.Tests[0].Pairs[0].Halves), run.Tests[1].Pairs[0].Halves...)
		for _, h := range halves {
			if h.Protocol != dead {
				if h.Saw != sawBlocked || !h.Control.Alive {
					t.Errorf("%s dead: the %s half is %+v", dead, h.Protocol, h)
				}
				continue
			}
			if h.Saw != sawUnknown || h.Cause != "control-dead" || h.Control == nil || h.Control.Alive || !strings.Contains(h.Reason, "positive control") {
				t.Errorf("%s dead: its half is %+v control %+v", dead, h, h.Control)
			}
		}
		if got, want := run.Tests[0].Result, map[bool]Result{true: Pass, false: Unknown}[dead == "icmp"]; got != want {
			t.Errorf("%s dead: the policy test is %s, want %s", dead, got, want)
		}
		if got, want := run.Tests[1].Result, map[bool]Result{true: Unknown, false: Pass}[dead == "icmp"]; got != want {
			t.Errorf("%s dead: the ping test is %s, want %s", dead, got, want)
		}
	}
}

// A half with nothing to send is UNKNOWN, whatever is expected and whatever
// the other half saw, and nothing is sent for it.
func TestAHalfWithNothingToSend(t *testing.T) {
	s := func() *scripted {
		return &scripted{nodes: []string{"laptop", "dns", "db"}, open: []string{"dns>db:5432", "dns>db:5432/udp"}}
	}
	for _, c := range []struct {
		protocols []string
		missing   []string
		cause     string
	}{
		{both, []string{"udp"}, "no-listener"},
		{both, []string{"tcp"}, "no-listener"},
		{[]string{"sctp"}, nil, "no-probe"},
		{[]string{"ipv6-icmp"}, nil, "no-probe"},
	} {
		for _, expect := range []string{suite.Allow, suite.Deny} {
			s := s()
			pt := policyTest("laptop>db:5432", expect, c.protocols, c.missing...)
			if c.cause == "no-probe" {
				pt.Pairs[0].Probe = ""
			}
			pr := onlyPair(t, execute(t, s.config(), pt))
			if pr.Result != Unknown {
				t.Errorf("%v without %v, %s: %s, want UNKNOWN", c.protocols, c.missing, expect, pr.Result)
			}
			for _, h := range pr.Halves {
				if h.Cause == "" {
					if h.Saw != sawBlocked || slices.Contains(c.missing, h.Protocol) {
						t.Errorf("%v without %v, %s: the %s half is %+v", c.protocols, c.missing, expect, h.Protocol, h)
					}
					continue
				}
				if h.Saw != sawUnknown || h.Cause != c.cause || h.Issue != 0 || h.Outcome != nil || h.Probe != "" {
					t.Errorf("%v without %v, %s: the %s half is %+v, want unknown for %s", c.protocols, c.missing, expect, h.Protocol, h, c.cause)
				}
			}
			for _, p := range s.probes() {
				if slices.Contains(c.missing, p.spec.Proto) || c.cause == "no-probe" {
					t.Errorf("%v without %v: sent %+v", c.protocols, c.missing, p)
				}
			}
		}
	}
}

// A ping's answer names no one, so it's the target's only if the target's
// own agent says it holds the address. It's asked once, however many pings
// there are.
func TestAPingIsAnsweredByWhoHoldsTheAddress(t *testing.T) {
	icmp := []string{"icmp"}
	lab := func() *scripted {
		return &scripted{nodes: []string{"laptop", "phone", "dns"}, open: []string{"laptop>dns:53/udp", "phone>dns:53/udp"}}
	}
	s := lab()
	run := execute(t, s.config(), policyTest("laptop>dns:0", suite.Allow, icmp), policyTest("phone>dns:0", suite.Allow, icmp), policyTest("laptop>dns:53", suite.Allow, []string{"udp"}))
	for _, r := range run.Tests {
		if r.Result != Pass {
			t.Errorf("%s: %s (%s)", r.Name, r.Result, r.Reason)
		}
	}
	// Once as its session opens, and once for the pings.
	if n := s.count("hello dns"); n != 2 {
		t.Errorf("dns was asked %d times, want 2:\n%s", n, strings.Join(s.log, "\n"))
	}
	// Another node holds the address: neither an allow nor a deny.
	for _, expect := range []string{suite.Allow, suite.Deny} {
		s := lab()
		s.holds = map[string]string{"dns": "100.64.0.99"}
		h := onlyPair(t, execute(t, s.config(), policyTest("laptop>dns:0", expect, icmp))).Halves[0]
		if h.Saw != sawUnknown || h.Cause != "other-peer" {
			t.Errorf("%s, and dns holds another address: %+v", expect, h)
		}
	}
	// Nor does such an answer make a control: dns can't ping laptop, and what
	// answers for laptop isn't laptop.
	s = lab()
	s.holds = map[string]string{"laptop": "100.64.0.99"}
	h := onlyPair(t, execute(t, s.config(), policyTest("dns>laptop:0", suite.Deny, icmp))).Halves[0]
	if h.Saw != sawUnknown || h.Cause != "control-dead" || h.Control.Alive || !strings.HasSuffix(h.Reason, "so a target that answers none can't be ruled out") {
		t.Errorf("a control answered by another node: %+v control %+v", h, h.Control)
	}
}

// A ping gets through wherever any rule opens anything. A deny of one that
// does says why, since the policy never says "ping".
func TestAFailedPingDenySaysWhy(t *testing.T) {
	s := &scripted{nodes: []string{"laptop", "dns"}, open: []string{"laptop>dns:53/udp"}}
	pr := onlyPair(t, execute(t, s.config(), policyTest("laptop>dns:0", suite.Deny, []string{"icmp"})))
	if want := "expected deny, and the ping got through. Tailscale lets a ping through when any rule opens anything from laptop to dns"; pr.Result != Fail || pr.Reason != want {
		t.Errorf("%s: %q, want FAIL: %q", pr.Result, pr.Reason, want)
	}
	// One that went unanswered there isn't a deny either: the filter lets
	// pings in, so it's the lab.
	s.answer = func(string, string, int) *agent.ProbeResult {
		return &agent.ProbeResult{Outcome: agent.Timeout, Sent: 3, Detail: "no reply to 3 pings in 3s"}
	}
	for _, expect := range []string{suite.Allow, suite.Deny} {
		if h := onlyPair(t, execute(t, s.config(), policyTest("laptop>dns:0", expect, []string{"icmp"}))).Halves[0]; h.Saw != sawUnknown || h.Cause != "filter-may-admit" {
			t.Errorf("%s, unanswered: %+v", expect, h)
		}
	}
}

// Every probe the runner sends goes through the tailnet or isn't sent: the
// tests' and the matrix's, their controls from another device and from the
// target itself, over every protocol. execute checks each of them; this
// checks that they're all there to be checked.
func TestEveryProbeIsHeldToTheTailnet(t *testing.T) {
	s := &scripted{nodes: []string{"laptop", "dns", "db"}, open: []string{"dns>db:80", "dns>db:5432", "dns>db:5432/udp"}}
	web := policyTest("laptop>db:80", suite.Deny, []string{"tcp"})
	web.Pairs[0].Probe = "http"
	tests := []suite.Planned{web, policyTest("laptop>db:5432", suite.Deny, both), policyTest("laptop>db:0", suite.Deny, []string{"icmp"}),
		// Nobody may reach laptop, so it's its own control.
		policyTest("db>laptop:22", suite.Deny, both), policyTest("db>laptop:0", suite.Deny, []string{"icmp"})}
	httpCell := path("laptop>db:80")
	httpCell.Probe = "http"
	cfg := s.config(httpCell, path("laptop>db:5432"), path("laptop>db:5432/udp"), path("db>laptop:22"), path("db>laptop:22/udp"))
	split := 0
	cfg.afterTests = func() { split = len(s.probes()) }
	run := execute(t, cfg, tests...)
	if run.Summary.Pass != len(tests) || run.Matrix.Summary.Closed != len(cfg.Matrix.Cells) {
		t.Fatalf("tests %+v, matrix %+v; want every one blocked, with its control", run.Summary, *run.Matrix.Summary)
	}
	shown := func(ps []sentProbe) map[string]bool {
		out := map[string]bool{}
		for _, p := range ps {
			out[fmt.Sprintf("%s %s>%s", p.spec.Proto, p.from, p.to)] = true
			// All of them say where, and only that: a ping has no port.
			if (p.spec.Port == 0) != (p.spec.Proto == "icmp") || p.spec.Via != engine.TailnetInterface {
				t.Errorf("sent %+v", p)
			}
		}
		return out
	}
	inTests, inMatrix := shown(s.probes()[:split]), shown(s.probes()[split:])
	for _, want := range []string{
		"http laptop>db", "tcp laptop>db", "udp laptop>db", "icmp laptop>db",
		"http dns>db", "tcp dns>db", "udp dns>db", "icmp dns>db",
		"tcp laptop>laptop", "udp laptop>laptop", "icmp laptop>laptop",
	} {
		if !inTests[want] {
			t.Errorf("no probe %q in the tests: %v", want, inTests)
		}
	}
	for _, want := range []string{"http laptop>db", "tcp laptop>db", "udp laptop>db", "tcp db>laptop", "udp db>laptop"} {
		if !inMatrix[want] {
			t.Errorf("no probe %q in the matrix: %v", want, inMatrix)
		}
	}
}

// A UDP port has a cell of its own, whose control answers over UDP.
func TestUDPCells(t *testing.T) {
	s := &scripted{nodes: []string{"laptop", "dns", "db"}, open: []string{"laptop>dns:53/udp", "db>dns:53"}}
	run := execute(t, s.config(path("laptop>dns:53"), path("laptop>dns:53/udp"), path("db>dns:53"), path("db>dns:53/udp")))
	for p, want := range map[string]struct {
		state   CellState
		control string
	}{
		"laptop>dns:53":     {CellClosed, "db"},
		"laptop>dns:53/udp": {CellOpen, ""},
		"db>dns:53":         {CellOpen, ""},
		"db>dns:53/udp":     {CellClosed, "laptop"},
	} {
		c := cellAt(t, run, p)
		if c.State != want.state || (c.Control != nil) != (want.control != "") || (c.Control != nil && c.Control.From != want.control) || c.Probe != c.Protocol {
			t.Errorf("%s: %+v control %+v, want %s with the control %q", p, c, c.Control, want.state, want.control)
		}
	}
	// A refusal is no deny over UDP either.
	s.reply = func(_, _ string, spec agent.ProbeSpec) *agent.ProbeResult {
		if spec.Proto == "udp" {
			return &agent.ProbeResult{Outcome: agent.Refused, Sent: 1}
		}
		return nil
	}
	if c := cellAt(t, execute(t, s.config(path("db>dns:53/udp"))), "db>dns:53/udp"); c.State != CellUnknown || c.Cause != "target-refused" {
		t.Errorf("a refused datagram: %+v", c)
	}
}

// What lab.yaml declares is what the runner has each node open, over UDP
// too.
func TestUDPListenersAreDeclared(t *testing.T) {
	s := &scripted{nodes: []string{"laptop", "dns"}}
	cfg := s.config()
	cfg.Project.Lab.Devices["dns"] = project.LabDevice{Listen: []project.Listen{{Proto: "tcp", Port: 53}, {Proto: "udp", Port: 53}}}
	execute(t, cfg)
	if want := []agent.Listener{{Proto: "tcp", Port: 53}, {Proto: "udp", Port: 53}}; !slices.Equal(s.wanted["dns"], want) || len(s.wanted["laptop"]) != 0 {
		t.Errorf("declared %+v, want dns with %+v", s.wanted, want)
	}
}

// A half's JSON says what was sent, how often, and what stands behind a
// block. docs/architecture.md shows this one.
func TestHalfJSON(t *testing.T) {
	ms := func(n int) agent.Duration { return agent.Duration(time.Duration(n) * time.Millisecond) }
	s := &scripted{nodes: []string{"laptop", "dns", "db"}, open: []string{"dns>db:5432", "dns>db:5432/udp"}}
	s.reply = func(from, to string, spec agent.ProbeSpec) *agent.ProbeResult {
		switch {
		case spec.Proto == "udp" && from == "laptop":
			return &agent.ProbeResult{Outcome: agent.Timeout, Detail: "no reply to 3 datagrams in 3s: a timeout, not a refusal", Sent: 3, Total: ms(3000)}
		case spec.Proto == "udp":
			return &agent.ProbeResult{Outcome: agent.Success, Peer: to, Sent: 1, Total: ms(2)}
		}
		return nil
	}
	pr := onlyPair(t, execute(t, s.config(), policyTest("laptop>db:5432", suite.Deny, both)))
	got, err := json.Marshal(pr.Halves[1])
	if err != nil {
		t.Fatal(err)
	}
	want := `{"protocol":"udp","probe":"udp","saw":"blocked","reason":"no reply to 3 datagrams in 3s: a timeout, not a refusal",` +
		`"outcome":{"outcome":"timeout","detail":"no reply to 3 datagrams in 3s: a timeout, not a refusal","connected":false,"sent":3,"total":"3s"},` +
		`"control":{"from":"dns","alive":true,"outcome":{"outcome":"success","connected":false,"peer":"db","sent":1,"total":"2ms"}}}`
	if string(got) != want {
		t.Errorf("shown:\n%s\nwant:\n%s", got, want)
	}
	// Nothing sent: no probe, and no outcome.
	pr = onlyPair(t, execute(t, s.config(), policyTest("laptop>db:5432", suite.Deny, both, "udp")))
	if got, _ := json.Marshal(pr.Halves[1]); !strings.HasPrefix(string(got), `{"protocol":"udp","saw":"unknown","reason":"nothing listens on db UDP 5432`) || !strings.HasSuffix(string(got), `"cause":"no-listener"}`) {
		t.Errorf("a half with nothing sent: %s", got)
	}
}
