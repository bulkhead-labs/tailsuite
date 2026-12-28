//go:build integration

package runner

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// UDP and pings on a real headscale lab (0049), with protocolsProject. The
// policy's own tests in it:
const (
	policyDNS     = "policy tests[0]: alice@example.com → tag:dns:53"
	policyDB      = "policy tests[0]: alice@example.com → tag:db:5432"
	policyDB9000  = "policy tests[0]: alice@example.com → tag:db:9000"
	policyDNSToDB = "policy tests[1]: tag:dns → tag:db:5432"
	policyPingDNS = "policy tests[2]: alice@example.com → tag:dns:0"
	policyPingDB  = "policy tests[2]: alice@example.com → tag:db:0"
)

// startProtocols brings up the project's lab, and the tunnel between each two
// peers, one end at a time.
//
// When both ends of a tunnel that's down send at the same moment, each starts
// a WireGuard handshake, neither finishes, and they try again 5 s later. A
// probe gives up after 3 s, so the path it tried is UNKNOWN (#155). The matrix
// probes in an order that avoids it (0051), and a test's own probes don't.
// These tests are about what a probe proves, and try both directions at once.
func startProtocols(t *testing.T, extra ...suite.Test) *fixture {
	t.Helper()
	f := startProject(t, protocolsProject, extra...)
	f.bringUp(t, [2]string{"laptop", "dns"}, [2]string{"dns", "db"})
	return f
}

// bringUp pings from the first of each two peers to the second, in turn.
func (f *fixture) bringUp(t *testing.T, peers ...[2]string) {
	t.Helper()
	for _, p := range peers {
		from, to := p[0], p[1]
		s, err := control.Start(context.Background(), f.sb, node(t, f, from).Sandbox)
		if err != nil {
			t.Fatal(err)
		}
		res, err := s.Probe(context.Background(), agent.ProbeSpec{
			Proto: "icmp", Host: node(t, f, to).IPv4.String(), Via: engine.TailnetInterface, Timeout: agent.Duration(10 * time.Second),
		})
		_ = s.Close()
		if err != nil || res.Outcome != agent.Success {
			t.Fatalf("%s pings %s, before the run: %+v %v", from, to, res, err)
		}
	}
}

// says checks a run's headline (0050).
func says(t *testing.T, run *Run, title, detail, policy string) {
	t.Helper()
	if h := run.Headline; h.Title != title || h.Detail != detail || h.Policy != policy {
		t.Errorf("the headline is\n%swant\n%s\n%s\n%s", h.lines(), title, detail, policy)
	}
}

// sh runs a script in a lab node.
func (f *fixture) sh(t *testing.T, name, script string) {
	t.Helper()
	var out strings.Builder
	code, err := f.sb.Exec(context.Background(), node(t, f, name).Sandbox, sandbox.ExecSpec{Cmd: []string{"sh", "-c", script}, Stdout: &out, Stderr: &out})
	if err != nil || code != 0 {
		t.Fatalf("%s in %s: %d %v %s", script, name, code, err, out.String())
	}
}

func (f *fixture) run(t *testing.T, cfg Config, planned []suite.Planned) *Run {
	t.Helper()
	run, err := Execute(context.Background(), cfg, planned)
	if err != nil {
		t.Fatal(err)
	}
	return run
}

// halfOf is a one-pair test's half for a protocol.
func halfOf(t *testing.T, tr TestResult, proto string) HalfResult {
	t.Helper()
	if len(tr.Pairs) != 1 {
		t.Fatalf("%s has %d pairs, want 1: %+v", tr.Name, len(tr.Pairs), tr)
	}
	for _, h := range tr.Pairs[0].Halves {
		if h.Protocol == proto {
			return h
		}
	}
	t.Fatalf("%s has no %s half: %+v", tr.Name, proto, tr.Pairs[0])
	return HalfResult{}
}

// How a probe on a real lab ended.
const (
	answered = "answered"
	dropped  = "dropped"
	noRoute  = "no route"
)

func ended(o *agent.ProbeResult) string {
	switch {
	case o == nil:
		return "nothing sent"
	case o.Outcome == agent.Success:
		return answered
	case o.Outcome == agent.Timeout && !o.Connected:
		return dropped
	case o.Outcome == agent.Error && o.NoRoute:
		return noRoute
	}
	return string(o.Outcome) + ": " + o.Detail
}

func ping(name, from, to, expect string) suite.Test {
	return suite.Test{Name: name, From: from, To: to, Probe: "icmp", Expect: expect, Source: suite.SourceTests, Where: "test", Protocols: []string{"icmp"}}
}

// Every test of the project, with what each protocol saw, and who its
// control was.
func TestTheProtocolsSuite(t *testing.T) {
	const wrongBoth, wrongPing = "no protocol, wrongly denied", "a ping, wrongly denied"
	f := startProtocols(t,
		suite.Test{Name: wrongBoth, From: "laptop", To: "dns", Port: 53, Expect: suite.Deny, Source: suite.SourcePolicy, Where: "test", Protocols: []string{"tcp", "udp"}},
		ping(wrongPing, "laptop", "dns", suite.Deny))
	run := f.run(t, f.config(), f.planned())
	type half struct{ proto, saw, ended, control string }
	want := map[string]struct {
		result Result
		halves []half
	}{
		"laptops can ask the DNS server":              {Pass, []half{{"udp", sawReached, answered, ""}}},
		"laptops can't reach the DNS server over TCP": {Pass, []half{{"tcp", sawBlocked, dropped, "dns"}}}, // nobody may, so dns itself
		"laptops can't ask the database over UDP":     {Pass, []half{{"udp", sawBlocked, noRoute, "dns"}}},
		"laptops can ping the DNS server":             {Pass, []half{{"icmp", sawReached, answered, ""}}},
		"laptops can't ping the database":             {Pass, []half{{"icmp", sawBlocked, noRoute, "dns"}}},
		"the database can't ping the DNS server":      {Pass, []half{{"icmp", sawBlocked, dropped, "laptop"}}},
		// A policy test that names no protocol: an accept passes on UDP
		// alone, and a deny takes both, each with a control of its own.
		policyDNS:     {Pass, []half{{"tcp", sawBlocked, dropped, "dns"}, {"udp", sawReached, answered, ""}}},
		policyDB:      {Pass, []half{{"tcp", sawBlocked, noRoute, "dns"}, {"udp", sawBlocked, noRoute, "dns"}}},
		policyDB9000:  {Unknown, []half{{"tcp", sawBlocked, noRoute, "db"}, {"udp", sawUnknown, "nothing sent", ""}}},
		policyDNSToDB: {Pass, []half{{"udp", sawReached, answered, ""}}},
		policyPingDNS: {Pass, []half{{"icmp", sawReached, answered, ""}}},
		policyPingDB:  {Pass, []half{{"icmp", sawBlocked, noRoute, "dns"}}},
		wrongBoth:     {Fail, []half{{"tcp", sawBlocked, dropped, "dns"}, {"udp", sawReached, answered, ""}}},
		wrongPing:     {Fail, []half{{"icmp", sawReached, answered, ""}}},
	}
	if len(run.Tests) != len(want) {
		t.Errorf("%d tests, want %d", len(run.Tests), len(want))
	}
	for name, w := range want {
		tr := test(t, run, name)
		if tr.Result != w.result {
			t.Errorf("%s is %s (%s), want %s", name, tr.Result, tr.Reason, w.result)
		}
		for _, wh := range w.halves {
			h := halfOf(t, tr, wh.proto)
			if h.Saw != wh.saw || ended(h.Outcome) != wh.ended {
				t.Errorf("%s, %s: %s, %s (%+v), want %s, %s", name, wh.proto, h.Saw, ended(h.Outcome), h, wh.saw, wh.ended)
			}
			// The listener names its node, and a ping names no one.
			if wh.ended == answered && wh.proto != "icmp" && h.Outcome.Peer != tr.Pairs[0].To {
				t.Errorf("%s, %s: answered by %q, want %s", name, wh.proto, h.Outcome.Peer, tr.Pairs[0].To)
			}
			switch {
			case wh.control == "":
				if h.Control != nil {
					t.Errorf("%s, %s: the control %+v, want none", name, wh.proto, h.Control)
				}
			case h.Control == nil || !h.Control.Alive || h.Control.From != wh.control || ended(h.Control.Outcome) != answered:
				t.Errorf("%s, %s: the control %+v, want %s, answered", name, wh.proto, h.Control, wh.control)
			case wh.proto != "icmp" && h.Control.Outcome.Peer != tr.Pairs[0].To, wh.proto != "tcp" && h.Control.Outcome.Connected:
				t.Errorf("%s, %s: the control saw %+v", name, wh.proto, h.Control.Outcome)
			}
			if wh.ended == dropped && wh.proto != "tcp" && (h.Outcome.Sent != 3 || !strings.Contains(h.Reason, "no reply to 3 ")) {
				t.Errorf("%s, %s: silence reads %q after %d sent", name, wh.proto, h.Reason, h.Outcome.Sent)
			}
			if wh.ended == noRoute && h.Outcome.Sent != 0 {
				t.Errorf("%s, %s: sent %d with no route", name, wh.proto, h.Outcome.Sent)
			}
		}
	}
	if h := halfOf(t, test(t, run, policyDB9000), "udp"); h.Cause != "no-listener" || !strings.Contains(h.Reason, "add `{ udp: 9000 }` to devices.db.listen") {
		t.Errorf("the half with no listener: %+v", h)
	}
	if r := test(t, run, wrongBoth); !strings.HasSuffix(r.Reason, "expected deny, and the traffic got through over UDP") {
		t.Errorf("a deny that failed on UDP says %q", r.Reason)
	}
	if r := test(t, run, wrongPing); !strings.HasSuffix(r.Reason, "Tailscale lets a ping through when any rule opens anything from laptop to dns") {
		t.Errorf("a ping's failed deny says %q", r.Reason)
	}
	if want := (Summary{Pass: 11, Fail: 2, Unknown: 1}); run.Summary != want {
		t.Errorf("summary %+v, want %+v", run.Summary, want)
	}
}

// A closed UDP port answers "port unreachable". The datagram got somewhere,
// so that's no deny, and the service didn't answer, so it's no allow.
func TestAClosedUDPPortIsNeverADeny(t *testing.T) {
	udp := func(name, from, to string, port int, expect string) suite.Test {
		return suite.Test{Name: name, From: from, To: to, Port: port, Probe: "udp", Expect: expect, Source: suite.SourceTests, Where: "test", Protocols: []string{"udp"}}
	}
	f := startProtocols(t, udp("denied", "laptop", "dns", 53, suite.Deny))
	planned := f.planned()
	cfg := f.config()
	cfg.Matrix = f.matrix()
	// lab.yaml declares the listeners, as far as the plan knows, but nothing
	// opens them.
	for name, d := range f.project.Lab.Devices {
		var tcp []project.Listen
		for _, l := range d.Listen {
			if l.Transport() == "tcp" {
				tcp = append(tcp, l)
			}
		}
		d.Listen = tcp
		f.project.Lab.Devices[name] = d
	}
	run := f.run(t, cfg, planned)
	for _, name := range []string{"denied", "laptops can ask the DNS server", policyDNSToDB} {
		r := test(t, run, name)
		if h := halfOf(t, r, "udp"); r.Result != Unknown || h.Cause != "target-refused" || h.Outcome.Outcome != agent.Refused {
			t.Errorf("%s: %s, %+v", name, r.Result, h)
		}
	}
	// Where the policy blocks it, no control can answer either.
	for _, name := range []string{"laptops can't ask the database over UDP", policyDB} {
		r := test(t, run, name)
		if h := halfOf(t, r, "udp"); r.Result != Unknown || h.Cause != "control-dead" || h.Control == nil || h.Control.Alive {
			t.Errorf("%s: %s, %+v control %+v", name, r.Result, h, h.Control)
		}
	}
	for _, c := range run.Matrix.Cells {
		if c.Protocol == "udp" && c.State != CellUnknown {
			t.Errorf("%s to %s:%d over UDP is %s", c.From, c.To, c.Port, c.State)
		}
	}
	// So they're counted as neither, and TCP 5432 has all its paths proven.
	says(t, run, "1 of 10 paths is open, 5 are closed, and 4 couldn't be proven.",
		"3 devices. The one path proven open reaches an admin port (Postgres, 5432).", noAllowAll)
}

// db's TCP service is alive, and its UDP one answers nobody. The TCP half of
// a deny is proven, and says nothing about the UDP one.
func TestALiveTCPServiceNeverVouchesForUDP(t *testing.T) {
	f := startProtocols(t)
	f.sh(t, "db", "iptables -I INPUT -p udp --dport 5432 -j DROP")
	cfg := f.config()
	cfg.Matrix = f.matrix()
	run := f.run(t, cfg, f.planned())
	r := test(t, run, policyDB)
	if h := halfOf(t, r, "tcp"); h.Saw != sawBlocked || h.Control == nil || !h.Control.Alive {
		t.Errorf("the TCP half: %+v control %+v", h, h.Control)
	}
	if h := halfOf(t, r, "udp"); h.Saw != sawUnknown || h.Cause != "control-dead" || h.Control == nil || h.Control.Alive {
		t.Errorf("the UDP half: %+v control %+v", h, h.Control)
	}
	if r.Result != Unknown {
		t.Errorf("%s is %s, want UNKNOWN", r.Name, r.Result)
	}
	// An allow to it is UNKNOWN too: the policy let it in, and it was lost.
	if r := test(t, run, policyDNSToDB); r.Result != Unknown || halfOf(t, r, "udp").Cause != "filter-may-admit" {
		t.Errorf("%s: %+v", r.Name, r)
	}
	if c := cellAt(t, run, "laptop>db:5432"); c.State != CellClosed {
		t.Errorf("the TCP cell: %+v", c)
	}
	if c := cellAt(t, run, "laptop>db:5432/udp"); c.State != CellUnknown || c.Cause != "control-dead" {
		t.Errorf("the UDP cell: %+v", c)
	}
}

// db's kernel drops pings, and nothing else in the node answers for it. So
// a ping it never answers is neither an allow nor a deny.
func TestAPingNobodyAnswersIsNeverADeny(t *testing.T) {
	const allowed, denied = "dns pings db", "dns can't ping db"
	f := startProtocols(t, ping(allowed, "dns", "db", suite.Allow), ping(denied, "dns", "db", suite.Deny))
	f.sh(t, "db", "iptables -I INPUT -p icmp --icmp-type echo-request -j DROP")
	run := f.run(t, f.config(), f.planned())
	for _, name := range []string{allowed, denied} {
		r := test(t, run, name)
		if h := halfOf(t, r, "icmp"); r.Result != Unknown || h.Cause != "filter-may-admit" || ended(h.Outcome) != dropped {
			t.Errorf("%s: %s, %+v", name, r.Result, h)
		}
	}
	for _, name := range []string{"laptops can't ping the database", policyPingDB} {
		r := test(t, run, name)
		if h := halfOf(t, r, "icmp"); r.Result != Unknown || h.Cause != "control-dead" || h.Control == nil || h.Control.Alive {
			t.Errorf("%s: %s, %+v control %+v", name, r.Result, h, h.Control)
		}
	}
	// db is up, and its services say so.
	if r := test(t, run, policyDB); r.Result != Pass {
		t.Errorf("%s: %+v", r.Name, r)
	}
}

// One port can be open over UDP and closed over TCP: they're two cells. No
// test runs, and nothing else brings the tunnels up first, so it also shows
// that the matrix's two waves (0051) are enough over UDP.
func TestTheProtocolsMatrix(t *testing.T) {
	f := startProject(t, protocolsProject)
	cfg := f.config()
	cfg.Matrix = f.matrix()
	run := f.run(t, cfg, nil)
	want := map[string]struct {
		state          CellState
		ended, control string
	}{
		"laptop>dns:53/udp":  {CellOpen, answered, ""},
		"laptop>dns:53":      {CellClosed, dropped, "dns"},
		"db>dns:53/udp":      {CellClosed, dropped, "laptop"},
		"db>dns:53":          {CellClosed, dropped, "dns"},
		"dns>db:5432":        {CellOpen, answered, ""},
		"dns>db:5432/udp":    {CellOpen, answered, ""},
		"laptop>db:5432":     {CellClosed, noRoute, "dns"},
		"laptop>db:5432/udp": {CellClosed, noRoute, "dns"},
		"dns>db:9000":        {CellClosed, dropped, "db"},
		"laptop>db:9000":     {CellClosed, noRoute, "db"},
	}
	if len(run.Matrix.Cells) != len(want) {
		t.Errorf("%d cells, want %d", len(run.Matrix.Cells), len(want))
	}
	for p, w := range want {
		c := cellAt(t, run, p)
		control := ""
		if c.Control != nil && c.Control.Alive {
			control = c.Control.From
		}
		if c.State != w.state || ended(c.Outcome) != w.ended || control != w.control {
			t.Errorf("%s is %s, %s, control %q (%s %s), want %s, %s, control %q", p, c.State, ended(c.Outcome), control, c.Cause, c.Reason, w.state, w.ended, w.control)
		}
	}
	// UDP 5432 is one of the three, and Postgres is TCP's alone.
	says(t, run, "3 of the 10 paths checked are open.", "3 devices. 1 of the open paths reaches an admin port (Postgres, 5432).", noAllowAll)
}

// An allow-all rule opens every declared path over UDP too, so the claim and
// the count agree. Every two devices may send to each other here, and nothing
// but the matrix brings the tunnels up.
func TestAllowAllOpensUDP(t *testing.T) {
	f := startProject(t, protocolsUnder(t, `"*"`))
	cfg := f.config()
	cfg.Matrix = f.matrix()
	run := f.run(t, cfg, nil)
	for _, c := range run.Matrix.Cells {
		if c.State != CellOpen || c.Outcome.Peer != c.To {
			t.Errorf("%s to %s:%d over %s is %s (%s)", c.From, c.To, c.Port, c.Protocol, c.State, c.Reason)
		}
	}
	says(t, run, "All 10 paths checked are open.", "3 devices. 2 of the open paths reach an admin port (Postgres, 5432).",
		"This policy is allow-all: grant 1 lets every device reach every other on every port.")
}

// A * rule that opens only UDP is shown by UDP traffic, and an admin port on
// the same number is TCP's: closed, on a stand-in with a live control of its
// own, though every device gets through over UDP. With db's UDP service dead,
// nothing is said of the rule, whatever its TCP listener answers.
func TestBaselineOverUDP(t *testing.T) {
	dir := protocolsUnder(t, `"udp:6379"`)
	policy := filepath.Join(dir, project.PolicyFile)
	b, err := os.ReadFile(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policy, []byte(strings.Replace(string(b), `"dst": ["*"]`, `"dst": ["tag:db"]`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	alsoListens(p, "db", project.Listen{Proto: "udp", Port: 6379})
	f := startLabFor(t, p)
	run := func() (admin, wild BaselineCheck) {
		t.Helper()
		cfg := f.config()
		cfg.Baseline = f.pack(t, f.planned())
		r := f.run(t, cfg, nil)
		want := []agent.Listener{{Proto: "tcp", Port: 5432}, {Proto: "udp", Port: 5432}, {Proto: "udp", Port: 6379}, {Proto: "tcp", Port: 9000}}
		if got := listeners(t, f, "db"); !slices.Equal(got, want) {
			t.Errorf("db listens on %+v after the run", got)
		}
		return checkOf(t, r, "admin-ports"), checkOf(t, r, "wildcard-sources")
	}

	admin, wild := run()
	if wild.Result != Finding || wild.AllowAll || !strings.HasSuffix(wild.Title, " In the lab, every other device got through to each of these: db on UDP 6379.") {
		t.Errorf("%s: %s %s", wild.Result, wild.Title, wild.Reason)
	}
	for _, path := range wild.Rules[0].Paths {
		if path.Protocol != "udp" || path.StandIn || path.State != CellOpen || path.Outcome.Peer != "db" {
			t.Errorf("%s to %s: %+v", path.From, path.target(), path)
		}
	}
	closed := func(what string, c BaselineCheck) {
		t.Helper()
		if c.Result != Clean || *c.Summary != (PathSummary{Closed: 3 * 2 * 7}) {
			t.Errorf("%s: %s %+v: %s", what, c.Result, *c.Summary, c.Reason)
		}
		for _, from := range []string{"laptop", "dns"} {
			if path := pathOf(t, c, from+">db:6379"); !path.StandIn || path.Control == nil || !path.Control.Alive || path.Control.Outcome.Sent != 0 {
				t.Errorf("%s: %s to %s: %+v control %+v", what, path.From, path.target(), path, path.Control)
			}
		}
	}
	closed("UDP open", admin)

	f.sh(t, "db", "iptables -I INPUT -p udp --dport 6379 -j DROP")
	admin, wild = run()
	if wild.Result != BaselineUnknown || wild.Cause != "filter-may-admit" {
		t.Errorf("a dead UDP service: %s %q %s", wild.Result, wild.Cause, wild.Reason)
	}
	closed("a dead UDP service", admin)
}

// What a user is told for rules of each kind (0055), on a real lab. The only
// rule from laptop to dns is GRE's, and it closes TCP and UDP and lets a ping
// through. A protocol tailsuite can't send is UNKNOWN whatever the policy
// says, and whatever the test expects.
func TestPortFormsSuite(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(protocolsProject)); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, "tests")); err != nil {
		t.Fatal(err)
	}
	const policy = `{
		"tagOwners": {"tag:dns": ["autogroup:admin"], "tag:db": ["autogroup:admin"]},
		"grants": [{"src": ["alice@example.com"], "dst": ["tag:dns"], "ip": ["gre:*"]}],
		"acls": [
			{"action": "accept", "proto": "sctp", "src": ["tag:dns"], "dst": ["tag:db:9000"]},
			{"action": "accept", "proto": "17", "src": ["tag:dns"], "dst": ["tag:db:22,5000-6000"]},
		],
		"tests": [
			{"src": "alice@example.com", "proto": "tcp", "accept": ["tag:dns:53"]},
			{"src": "alice@example.com", "proto": "tcp", "deny": ["tag:dns:53"]},
			{"src": "alice@example.com", "proto": "udp", "deny": ["tag:dns:53"]},
			{"src": "alice@example.com", "proto": "icmp", "accept": ["tag:dns:0"]},
			{"src": "alice@example.com", "proto": "icmp", "deny": ["tag:dns:0"]},
			{"src": "alice@example.com", "proto": "gre", "accept": ["tag:dns:0"]},
			{"src": "alice@example.com", "proto": "16", "deny": ["tag:dns:0"]},
			{"src": "tag:dns", "proto": "sctp", "accept": ["tag:db:9000"]},
			{"src": "tag:dns", "proto": "sctp", "deny": ["tag:db:5432"]},
			{"src": "tag:dns", "proto": "tcp", "deny": ["tag:db:9000"]},
			{"src": "tag:dns", "proto": "udp", "accept": ["tag:db:5432"]},
			{"src": "tag:dns", "proto": "udp", "deny": ["tag:db:5432"]},
			{"src": "tag:dns", "proto": "tcp", "deny": ["tag:db:5432"]},
		],
	}`
	if err := os.WriteFile(filepath.Join(dir, project.PolicyFile), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	f := startProject(t, dir)
	f.bringUp(t, [2]string{"laptop", "dns"}, [2]string{"dns", "db"})
	run := f.run(t, f.config(), f.planned())
	want := []struct {
		result     Result
		proto, saw string
	}{
		{Fail, "tcp", sawBlocked}, {Pass, "tcp", sawBlocked}, {Pass, "udp", sawBlocked},
		{Pass, "icmp", sawReached}, {Fail, "icmp", sawReached},
		{Unknown, "gre", sawUnknown}, {Unknown, "16", sawUnknown}, {Unknown, "sctp", sawUnknown}, {Unknown, "sctp", sawUnknown},
		{Pass, "tcp", sawBlocked}, {Pass, "udp", sawReached}, {Fail, "udp", sawReached}, {Pass, "tcp", sawBlocked},
	}
	if len(run.Tests) != len(want) {
		t.Fatalf("%d tests, want %d", len(run.Tests), len(want))
	}
	for i, w := range want {
		tr := run.Tests[i]
		h := halfOf(t, tr, w.proto)
		if tr.Result != w.result || h.Saw != w.saw {
			t.Errorf("%s over %s is %s, %s (%s), want %s, %s", tr.Name, w.proto, tr.Result, h.Saw, tr.Reason, w.result, w.saw)
		}
		switch w.saw {
		case sawUnknown:
			if h.Cause != "no-probe" || h.Outcome != nil || !strings.Contains(h.Reason, "has no probe for ") {
				t.Errorf("%s over %s: %+v", tr.Name, w.proto, h)
			}
		case sawBlocked:
			if h.Control == nil || !h.Control.Alive {
				t.Errorf("%s over %s is blocked, with the control %+v", tr.Name, w.proto, h.Control)
			}
		}
	}
}
