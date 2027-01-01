package runner

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// exitLab has the stand-in for the internet behind exit-1. laptop reaches it on 443,
// and guest doesn't.
func exitLab() *scripted {
	in := engine.LANNode{Name: model.Internet, IPv4: netip.MustParseAddr("203.0.113.2"), Range: netip.MustParsePrefix("203.0.113.0/28"),
		Router: "exit-1", RouterIP: netip.MustParseAddr("203.0.113.3")}
	in.Sandbox.Name = in.Name
	return &scripted{nodes: []string{"laptop", "guest", "exit-1"}, machines: []engine.LANNode{in},
		open: []string{"laptop>internet:443", "laptop>internet:443/udp"}}
}

// out is a test of a path to the internet, by exit-1.
func out(from, expect string, protocols ...string) suite.Planned {
	pt := policyTest(from+">internet:443", expect, protocols)
	pt.Pairs[0].Through = &suite.Through{Router: "exit-1", Internet: true, Route: "0.0.0.0/0"}
	return pt
}

// filterOf makes this all that exit-1's filter has.
func filterOf(rules ...engine.FilterRule) func(*scripted) {
	return func(s *scripted) {
		s.filter = func(string) (*engine.Filter, error) { return &engine.Filter{Rules: rules}, nil }
	}
}

const (
	markerSource = "192.0.2.77"
	standIn      = "203.0.113.2/32"
)

var laptopGetsOut = allows("100.64.0.1", "0.0.0.0/0", 443)

// The questions after a blocked probe, in their order. Each of them is answered with
// no here, alone, on a path that is otherwise a proven deny.
var exitQuestions = []struct {
	name         string
	broken       func(*scripted)
	cause, words string
}{
	{"the filter can't be read", func(s *scripted) {
		s.filter = func(string) (*engine.Filter, error) { return nil, errors.New("no such container") }
	}, "filter-unreadable", "exit-1's packet filter couldn't be read"},
	{"no marker", filterOf(laptopGetsOut), "route-down", "exit-1's filter doesn't show that it serves the internet"},
	{"no exit route", func(s *scripted) {
		s.exitRoute = func() error { return errors.New("its network map has no 0.0.0.0/0") }
	}, "route-down", "the check that exit-1 is on as an exit node failed (its network map has no 0.0.0.0/0)"},
	{"another exit node, or none", func(s *scripted) {
		s.usesExit = func(from string) error { return errors.New(from + " has no exit node set") }
	}, "route-down", "the check that guest uses the exit node exit-1 failed (guest has no exit node set)"},
	{"no guard", func(s *scripted) {
		s.forwards = func(string) error { return errors.New("a rule is missing") }
	}, "route-down", "the check that exit-1 forwards to the lab's stand-in for the internet, its LANs and nowhere else failed (a rule is missing)"},
	{"no answer to anybody", func(s *scripted) {
		s.reply = func(from, _ string, _ agent.ProbeSpec) *agent.ProbeResult {
			if from == "laptop" { // exit-1 would get one, from its own side
				return &agent.ProbeResult{Outcome: agent.Timeout, Sent: 3}
			}
			return nil
		}
	}, "control-dead", "the positive control couldn't show the lab's stand-in for the internet"},
	{"a rule that may let the source out", filterOf(allows(markerSource, standIn, scriptedMarker), laptopGetsOut, allows("100.64.0.2", "203.0.113.0/24", 443)),
		"filter-may-admit", "exit-1's compiled filter may admit the source"},
}

// Each "no" is an UNKNOWN of its own, for a deny and an allow, over each protocol. None
// is a PASS, and none a FAIL that says the policy closed the path.
func TestInternetBlocked(t *testing.T) {
	for _, proto := range []string{"tcp", "udp", "icmp"} {
		for expect, proven := range map[string]Result{suite.Deny: Pass, suite.Allow: Fail} {
			s := exitLab()
			p := onlyPair(t, execute(t, s.config(), out("guest", expect, proto)))
			if c := p.Halves[0].Control; p.Result != proven || c == nil || !c.Alive || c.From != "laptop" || c.OnLAN {
				t.Errorf("with nothing broken, a %s over %s: %+v", expect, proto, p)
			}
			for _, q := range exitQuestions {
				s := exitLab()
				q.broken(s)
				p := onlyPair(t, execute(t, s.config(), out("guest", expect, proto)))
				if h := p.Halves[0]; p.Result != Unknown || h.Saw != sawUnknown || h.Cause != q.cause || !strings.Contains(h.Reason, q.words) {
					t.Errorf("%s, a %s over %s: %s, %s (%s), want UNKNOWN, %s, %q", q.name, expect, proto, p.Result, h.Cause, h.Reason, q.cause, q.words)
				}
			}
		}
	}
	// With all of them broken from one on, that one decides.
	for i, q := range exitQuestions {
		s := exitLab()
		for _, later := range slices.Backward(exitQuestions[i:]) { // the earliest filter wins
			later.broken(s)
		}
		if h := onlyPair(t, execute(t, s.config(), out("guest", suite.Deny, "tcp"))).Halves[0]; h.Cause != q.cause || !strings.Contains(h.Reason, q.words) {
			t.Errorf("%s, and all after it: %s (%s)", q.name, h.Cause, h.Reason)
		}
	}
}

// Signs that aren't for the stand-in's own address under this policy are none.
func TestInternetMarkers(t *testing.T) {
	for name, marker := range map[string]engine.FilterRule{
		"the whole internet":  allows(markerSource, "0.0.0.0/0", scriptedMarker),
		"its network":         allows(markerSource, "203.0.113.0/28", scriptedMarker),
		"another address":     allows(markerSource, "203.0.113.4/32", scriptedMarker),
		"another run's":       allows(markerSource, standIn, scriptedMarker+1),
		"a rule of the users": allows("100.64.0.1", standIn, scriptedMarker),
	} {
		s := exitLab()
		filterOf(marker, laptopGetsOut)(s)
		if p := onlyPair(t, execute(t, s.config(), out("guest", suite.Deny, "tcp"))); p.Result != Unknown || p.Halves[0].Cause != "route-down" {
			t.Errorf("a marker for %s: %+v", name, p)
		}
	}
}

// The runner sends to the stand-in's own address, and to nothing when that isn't one
// reserved for documentation, or the way there isn't the one the test is about.
func TestInternetSendsNothingElsewhere(t *testing.T) {
	at := func(ip, network, router string) func(*scripted) {
		return func(s *scripted) {
			m := &s.machines[0]
			m.IPv4, m.Range, m.RouterIP = netip.MustParseAddr(ip), netip.MustParsePrefix(network), netip.MustParseAddr(router)
		}
	}
	for name, c := range map[string]struct {
		broken func(*scripted)
		words  string
	}{
		"a real address":              {at("8.8.8.8", "8.8.8.0/28", "8.8.8.3"), "isn't in a range reserved for documentation"},
		"the markers' range":          {at("192.0.2.2", "192.0.2.0/28", "192.0.2.3"), "isn't in a range reserved for documentation"},
		"just past a range":           {at("203.0.114.2", "203.0.114.0/28", "203.0.114.3"), "isn't in a range reserved for documentation"},
		"a network wider than that":   {at("203.0.113.2", "203.0.112.0/23", "203.0.113.3"), "isn't in a range reserved for documentation"},
		"a mapped address":            {at("::ffff:203.0.113.2", "203.0.113.0/28", "203.0.113.3"), "isn't in a range reserved for documentation"},
		"no address":                  {func(s *scripted) { s.machines[0].IPv4 = netip.Addr{} }, "isn't in a range reserved for documentation"},
		"no network":                  {func(s *scripted) { s.machines[0].Range = netip.Prefix{} }, "isn't in a range reserved for documentation"},
		"an address off its network":  {at("203.0.113.40", "203.0.113.0/28", "203.0.113.3"), "aren't two addresses on"},
		"the exit node's address":     {at("203.0.113.3", "203.0.113.0/28", "203.0.113.3"), "aren't two addresses on"},
		"an address it doesn't have":  {func(s *scripted) { s.holds = map[string]string{"internet": "203.0.113.9"} }, "doesn't have the address 203.0.113.2"},
		"an address it can't tell of": {func(s *scripted) { s.holds = map[string]string{"internet": ""} }, "for its address"},
		"no stand-in":                 {func(s *scripted) { s.machines = nil }, "the lab has no stand-in for it"},
		"another exit node":           {func(s *scripted) { s.nodes[2], s.machines[0].Router = "exit-2", "exit-2" }, "goes to the internet by exit-1, and the lab's exit node is exit-2"},
		"no exit node":                {func(s *scripted) { s.nodes = s.nodes[:2] }, "the lab has no node exit-1"},
		"a device of that name":       {func(s *scripted) { s.nodes = append(s.nodes, "internet") }, "something else called internet"},
	} {
		s := exitLab()
		c.broken(s)
		run, err := Execute(t.Context(), s.config(), []suite.Planned{out("laptop", suite.Allow, "tcp"), policyTest("laptop>guest:22", suite.Deny, []string{"tcp"})})
		if err == nil || run != nil || !strings.Contains(err.Error(), c.words) || len(s.probes()) != 0 {
			t.Errorf("%s: %v, want %q; it sent %+v", name, err, c.words, s.probes())
		}
	}
	// From the exit node, the probe wouldn't meet the policy.
	s := exitLab()
	if _, err := Execute(t.Context(), s.config(), []suite.Planned{out("exit-1", suite.Allow, "tcp")}); err == nil || len(s.probes()) != 0 {
		t.Errorf("from the exit node: %v, sent %+v", err, s.probes())
	}
	// Otherwise every probe about the internet is to that address.
	s = exitLab()
	execute(t, s.config(), out("laptop", suite.Allow, "tcp", "udp"), out("guest", suite.Deny, "icmp"))
	for _, p := range s.probes() {
		if p.spec.Host != "203.0.113.2" {
			t.Errorf("sent %+v", p)
		}
	}
	// A path that isn't probed needs no stand-in, as on every engine today.
	refused, off := out("laptop", suite.Allow, "tcp"), out("laptop", suite.Deny, "tcp")
	refused.Name, refused.Pairs[0].Needs = "refused", suite.Needs{Refused: []string{"#249"}}
	off.Name, off.Pairs[0].NoRoute = "off", "exit-1's route is off"
	s = exitLab()
	s.machines = nil
	run := execute(t, s.config(), refused, off)
	if a, b := run.Tests[0].Result, run.Tests[1].Result; a != Refused || b != Unknown || run.Tests[1].Pairs[0].Cause != suite.CauseRouteNotEnabled || len(s.probes()) != 0 {
		t.Errorf("refused: %s, off: %+v, sent %+v", a, run.Tests[1], s.probes())
	}
}

// The control is another device that may use the exit node. When there's none it's the
// exit node, from its own side, and the result says so.
func TestInternetControls(t *testing.T) {
	for _, proto := range []string{"tcp", "udp", "icmp"} {
		s := exitLab()
		s.open = nil
		p := onlyPair(t, execute(t, s.config(), out("guest", suite.Deny, proto)))
		if c := p.Halves[0].Control; p.Result != Pass || c == nil || c.From != "exit-1" || !c.Alive || !c.OnLAN {
			t.Errorf("nobody else may, over %s: %+v", proto, p)
		}
	}
	// An exit node that's off can't use the other one, though a rule lets it.
	s := exitLab()
	s.nodes, s.open = append(s.nodes, "exit-2"), []string{"exit-2>internet:443"}
	cfg := s.config()
	d := cfg.Project.Lab.Devices["exit-2"]
	d.ExitNode = true
	cfg.Project.Lab.Devices["exit-2"] = d
	if c := onlyPair(t, execute(t, cfg, out("guest", suite.Deny, "tcp"))).Halves[0].Control; c == nil || c.From != "exit-1" || s.count("probe exit-2") != 0 {
		t.Errorf("with another exit node let in: %+v", c)
	}
	// "No route" is a deny only with everything else.
	noRoute := func(from, _ string, _ agent.ProbeSpec) *agent.ProbeResult {
		if from == "guest" {
			return &agent.ProbeResult{Outcome: agent.Error, NoRoute: true}
		}
		return nil
	}
	s = exitLab()
	s.reply = noRoute
	if p := onlyPair(t, execute(t, s.config(), out("guest", suite.Deny, "tcp"))); p.Result != Pass || p.Halves[0].Reason != "no route: guest holds no route through the exit node exit-1" {
		t.Errorf("no route: %+v", p)
	}
	for _, q := range exitQuestions {
		s = exitLab()
		q.broken(s)
		if q.cause == "control-dead" {
			continue // it scripts the answers itself
		}
		s.reply = noRoute
		if p := onlyPair(t, execute(t, s.config(), out("guest", suite.Deny, "tcp"))); p.Result != Unknown {
			t.Errorf("no route, and %s: %+v", q.name, p)
		}
	}
}

// An open path needs the stand-in's own answer.
func TestInternetAllow(t *testing.T) {
	for _, proto := range []string{"tcp", "udp", "icmp"} {
		s := exitLab()
		if p := onlyPair(t, execute(t, s.config(), out("laptop", suite.Allow, proto))); p.Result != Pass || p.Halves[0].Control != nil {
			t.Errorf("%s: %+v", proto, p)
		}
		s = exitLab()
		if p := onlyPair(t, execute(t, s.config(), out("laptop", suite.Deny, proto))); p.Result != Fail {
			t.Errorf("%s, denied: %+v", proto, p)
		}
	}
	s := exitLab()
	s.reply = func(string, string, agent.ProbeSpec) *agent.ProbeResult {
		return &agent.ProbeResult{Outcome: agent.Success, Peer: "guest"}
	}
	for _, expect := range []string{suite.Allow, suite.Deny} {
		if p := onlyPair(t, execute(t, s.config(), out("laptop", expect, "tcp"))); p.Result != Unknown || p.Halves[0].Cause != "other-peer" {
			t.Errorf("answered by another, a %s: %+v", expect, p)
		}
	}
}

// The stand-in listens on what the tests that are run ask for, and on nothing else. A
// port that one test wants over HTTP is asked over HTTP by all.
func TestInternetListeners(t *testing.T) {
	web, plain, skipped := out("laptop", suite.Allow, "tcp"), out("guest", suite.Deny, "tcp"), out("laptop", suite.Allow, "tcp")
	web.Name, web.Pairs[0].Probe = "web", "http"
	skipped.Name, skipped.Port, skipped.Skipped = "skipped", 8443, "not selected"
	for _, tests := range [][]suite.Planned{{web, plain}, {plain, web}} {
		s := exitLab()
		run := execute(t, s.config(), append(tests, out("laptop", suite.Allow, "udp"), out("laptop", suite.Allow, "icmp"), skipped)...)
		want := map[agent.Listener]bool{{Proto: "http", Port: 443}: true, {Proto: "udp", Port: 443}: true}
		got := s.sets["internet"]
		if len(got) != 1 || len(got[0]) != len(want) || slices.ContainsFunc(got[0], func(l agent.Listener) bool { return !want[l] }) {
			t.Errorf("it was to listen on %+v", got)
		}
		for _, tr := range run.Tests[:4] {
			if tr.Result != Pass {
				t.Errorf("%s: %s, %s", tr.Name, tr.Result, tr.Reason)
			}
		}
		for _, p := range s.probes() {
			if p.spec.Proto == "tcp" {
				t.Errorf("a bare TCP probe of a port that serves HTTP: %+v", p)
			}
		}
	}
	// Another run that changes them leaves nothing proven there.
	s := exitLab()
	cfg := s.config()
	cfg.afterDeclare = func() { s.moveListeners("internet") }
	if p := onlyPair(t, execute(t, cfg, out("guest", suite.Deny, "tcp"))); p.Result != Unknown || p.Cause != "moved" {
		t.Errorf("with other listeners: %+v", p)
	}
}

// The route and the guard are asked for again after the tests. What was read before
// either went away is taken back, open or closed, and nothing else is.
func TestInternetAtTheEnd(t *testing.T) {
	lan := policyTest("guest>laptop:22", suite.Allow, []string{"tcp"})
	denied, allowed := out("guest", suite.Deny, "tcp"), out("laptop", suite.Allow, "tcp")
	closed := out("guest", suite.Allow, "tcp")
	for name, breaks := range map[string]func(s *scripted, gone func() bool){
		"the route": func(s *scripted, gone func() bool) {
			s.exitRoute = func() error {
				if gone() {
					return errors.New("no 0.0.0.0/0")
				}
				return nil
			}
		},
		"the guard": func(s *scripted, gone func() bool) {
			s.forwards = func(string) error {
				if gone() {
					return errors.New("no rule")
				}
				return nil
			}
		},
		"the marker": func(s *scripted, gone func() bool) {
			s.filter = func(node string) (*engine.Filter, error) {
				if node == "exit-1" && gone() {
					return &engine.Filter{}, nil
				}
				return nil, nil
			}
		},
		"the filter": func(s *scripted, gone func() bool) {
			s.filter = func(node string) (*engine.Filter, error) {
				if node == "exit-1" && gone() {
					return nil, errors.New("no such container")
				}
				return nil, nil
			}
		},
	} {
		for _, test := range []suite.Planned{denied, allowed, closed} {
			// It goes once the test's own questions are over: a blocked probe asks
			// for each of these once, and an answered one for none.
			before := 1
			if test.Name == allowed.Name {
				before = 0
			}
			s, asked := exitLab(), 0
			s.open = append(s.open, "guest>laptop:22")
			breaks(s, func() bool { asked++; return asked > before })
			run := execute(t, s.config(), test, lan)
			p := run.Tests[0].Pairs[0]
			if h := p.Halves[0]; p.Result != Unknown || h.Saw != sawUnknown || h.Cause != "route-down" || !strings.Contains(h.Reason, "but after the tests") {
				t.Errorf("%s is gone after %s: %+v", name, test.Name, p)
			}
			if run.Tests[0].Result != Unknown || run.Summary.Unknown != 1 || run.Tests[1].Result != Pass {
				t.Errorf("%s is gone after %s: %+v", name, test.Name, run.Summary)
			}
		}
	}
	// A run that proved nothing there doesn't ask.
	s := exitLab()
	s.open = append(s.open, "guest>laptop:22")
	execute(t, s.config(), lan)
	if n := s.count("exit route") + s.count("forwards"); n != 0 {
		t.Errorf("asked %d times for no test", n)
	}
}

// offersInternet is a lab that says it has a stand-in, for a project with no exit node.
type offersInternet struct{ *scripted }

func (offersInternet) Internet() (engine.LANNode, bool) { return exitLab().Internet() }

// With no exit node in the project, a machine on a LAN and a device may be called
// internet. Every result there is the one that any other name gets, word for word, and
// nobody is asked about an exit node.
func TestInternetIsOnlyANameWithoutAnExitNode(t *testing.T) {
	lab := func(name string) *scripted {
		s := officeLab()
		s.machines[0].Name, s.machines[0].Sandbox.Name = name, name
		s.open = []string{"laptop>" + name + ":9100", "laptop>" + name + ":9100/udp"}
		return s
	}
	device := func(name string) *scripted {
		return &scripted{nodes: []string{"laptop", "guest", name}, open: []string{"laptop>" + name + ":9100", "laptop>" + name + ":9100/udp"}}
	}
	timesOut := func(who string) func(string, string, agent.ProbeSpec) *agent.ProbeResult {
		return func(from, _ string, _ agent.ProbeSpec) *agent.ProbeResult {
			if from == who {
				return &agent.ProbeResult{Outcome: agent.Timeout}
			}
			return nil
		}
	}
	for what, c := range map[string]struct {
		lab    func(name string) *scripted
		broken func(*scripted)
		want   Result // of a deny
	}{
		"a machine":               {lab, func(*scripted) {}, Pass},
		"with nobody let in":      {lab, func(s *scripted) { s.open = nil }, Pass},
		"no marker":               {lab, func(s *scripted) { s.filter = func(string) (*engine.Filter, error) { return &engine.Filter{}, nil } }, Unknown},
		"an unreadable filter":    {lab, func(s *scripted) { s.filter = func(string) (*engine.Filter, error) { return nil, errors.New("gone") } }, Unknown},
		"no guard":                {lab, func(s *scripted) { s.forwards = func(string) error { return errors.New("a rule is missing") } }, Unknown},
		"no answer":               {lab, func(s *scripted) { s.reply = timesOut("laptop") }, Unknown},
		"no interface on it":      {lab, func(s *scripted) { s.open, s.machines[0].RouterIP = nil, netip.MustParseAddr("10.20.0.253") }, Unknown},
		"in the internet's range": {lab, func(s *scripted) { s.machines[0].IPv4 = netip.MustParseAddr("203.0.113.2") }, Pass},
		"nothing listening": {lab, func(s *scripted) {
			s.reply = func(string, string, agent.ProbeSpec) *agent.ProbeResult {
				return &agent.ProbeResult{Outcome: agent.Refused}
			}
		}, Unknown},
		"no route": {lab, func(s *scripted) {
			s.reply = func(from, _ string, _ agent.ProbeSpec) *agent.ProbeResult {
				if from == "guest" {
					return &agent.ProbeResult{Outcome: agent.Error, NoRoute: true}
				}
				return nil
			}
		}, Pass},
		"a device":                 {device, func(*scripted) {}, Pass},
		"a device with no control": {device, func(s *scripted) { s.reply = timesOut("laptop"); s.open = s.open[:0] }, Pass},
	} {
		results := func(name string, offers bool) string {
			s := c.lab(name)
			c.broken(s)
			asked := func(string) error { t.Errorf("%s called %s: asked about an exit node", what, name); return nil }
			s.exitRoute, s.usesExit = func() error { return asked("") }, asked
			cfg := s.config()
			if offers {
				cfg.Lab = offersInternet{s}
			}
			var tests []suite.Planned
			for _, proto := range []string{"tcp", "udp", "icmp"} {
				for _, expect := range []string{suite.Deny, suite.Allow} {
					tests = append(tests, policyTest("guest>"+name+":9100", expect, []string{proto}))
				}
			}
			run := execute(t, cfg, tests...)
			if got := run.Tests[0].Result; got != c.want {
				t.Errorf("%s called %s: a deny is %s (%s), want %s", what, name, got, run.Tests[0].Reason, c.want)
			}
			b, err := json.Marshal(run)
			if err != nil {
				t.Fatal(err)
			}
			return strings.ReplaceAll(string(b), name, "NAME")
		}
		want := results("zebra", false)
		for _, offers := range []bool{false, true} {
			if got := results(model.Internet, offers); got != want {
				t.Errorf("%s (the lab offers a stand-in: %v)\ngot  %s\nwant %s", what, offers, got, want)
			}
		}
	}
}

// The same from the project's own files: testdata/office, with its printer called
// internet, as headscale's capabilities plan it.
func TestInternetIsAHostInTheOffice(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("../suite/testdata/office")); err != nil {
		t.Fatal(err)
	}
	// Its own tests name printer, and this one brings its own.
	if err := os.RemoveAll(filepath.Join(dir, "tests")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "lab.yaml")
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(strings.Replace(string(b), "printer:", "internet:", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	e := headscale.New(headscale.Config{})
	low, err := e.Lower(p.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	test := func(from, expect string) suite.Test {
		return suite.Test{Name: from, From: from, To: "internet", Port: 9100, Expect: expect, Source: suite.SourceTests}
	}
	planned, err := suite.Build(p, []suite.Test{test("guest", suite.Deny), test("laptop", suite.Allow)}, e.Capabilities(), low)
	if err != nil {
		t.Fatal(err)
	}
	s := officeLab()
	s.machines[0].Name, s.machines[0].Sandbox.Name, s.open = "internet", "internet", []string{"laptop>internet:9100"}
	cfg := s.config()
	cfg.Project = p
	run := execute(t, cfg, planned...)
	for _, tr := range run.Tests {
		if tr.Result != Pass || tr.Pairs[0].Through == nil || tr.Pairs[0].Through.LAN != "office" {
			t.Errorf("%s: %+v", tr.Name, tr)
		}
	}
	if got := s.sets["internet"]; len(got) != 1 || !slices.Contains(got[0], agent.Listener{Proto: "tcp", Port: 9100}) || !slices.Contains(got[0], agent.Listener{Proto: "tcp", Port: 22}) {
		t.Errorf("it listens on %+v, want what lab.yaml says", got)
	}
}

// What isn't there on UDP isn't lab.yaml's to declare.
func TestInternetRefused(t *testing.T) {
	s := exitLab()
	s.reply = func(string, string, agent.ProbeSpec) *agent.ProbeResult {
		return &agent.ProbeResult{Outcome: agent.Refused}
	}
	if h := onlyPair(t, execute(t, s.config(), out("laptop", suite.Allow, "udp"))).Halves[0]; h.Cause != "target-refused" || strings.Contains(h.Reason, "lab.yaml") {
		t.Errorf("%+v", h)
	}
}

// A router without an interface on the network that it's asked to send on sends nothing,
// and the error says which network that is. The stand-in's has no LAN's name.
func TestSendNamesTheNetworkItLacks(t *testing.T) {
	s := exitLab()
	s.machines = append(s.machines, officeLab().machines[0])
	r := &runner{cfg: s.config(), exits: s, busy: map[string]chan struct{}{}, machines: map[string]engine.LANNode{},
		sessions: map[string]*control.Session{"exit-1": {}, "office-router": {}},
		addrs:    map[string]map[string][]netip.Addr{"exit-1": {"eth0": {netip.MustParseAddr("172.18.0.4")}}, "office-router": {"eth0": {netip.MustParseAddr("172.18.0.5")}}}}
	for _, m := range s.machines {
		r.machines[m.Name] = m
	}
	for to, want := range map[string]string{
		"internet": "exit-1 has no interface on 203.0.113.0/28, the network of the lab's stand-in for the internet",
		"printer":  "office-router has no interface on the LAN office",
	} {
		if _, err := r.send(t.Context(), r.machines[to].Router, to, agent.ProbeSpec{Proto: "tcp", Port: 443}); err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %q", to, err, want)
		}
	}
}

// A result reads back as it was, with the way it went.
func TestInternetJSON(t *testing.T) {
	s := exitLab()
	run := execute(t, s.config(), out("guest", suite.Allow, "tcp"))
	b, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	var back Run
	if err := json.Unmarshal(b, &back); err != nil || Compare(run, &back) != nil {
		t.Errorf("read back: %v %q", err, Compare(run, &back))
	}
	if !strings.Contains(string(b), `"through":{"router":"exit-1","internet":true,"route":"0.0.0.0/0"}`) || !strings.HasPrefix(run.Tests[0].Reason, "guest → internet (behind exit-1): ") {
		t.Errorf("%s: %s", run.Tests[0].Reason, b)
	}
}
