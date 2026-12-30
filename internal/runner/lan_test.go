package runner

import (
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// officeLab has printer and nas behind office-router. laptop reaches printer, and
// guest nobody.
func officeLab() *scripted {
	machine := func(name, ip string) engine.LANNode {
		return engine.LANNode{Name: name, IPv4: netip.MustParseAddr(ip), LAN: "office", Range: netip.MustParsePrefix("10.20.0.0/24"),
			Router: "office-router", RouterIP: netip.MustParseAddr("10.20.0.254")}
	}
	s := &scripted{nodes: []string{"laptop", "guest", "office-router"}, machines: []engine.LANNode{machine("printer", "10.20.0.15"), machine("nas", "10.20.0.40")},
		open: []string{"laptop>printer:9100", "laptop>printer:9100/udp"}}
	for i := range s.machines {
		s.machines[i].Sandbox.Name = s.machines[i].Name
	}
	return s
}

// allows is a rule of a filter, over any protocol the lab probes.
func allows(src, dst string, port uint16) engine.FilterRule {
	return engine.FilterRule{SrcIPs: []string{src}, IPProto: []int{6, 17}, DstPorts: []engine.DstPort{{IP: dst, Ports: engine.PortRange{First: port, Last: port}}}}
}

// A path to a machine is closed only when the filter of the router that carries it
// could be read, has the machine's own marker, and surely has nothing for the
// source, the router forwards, and the machine answers somebody else over the
// same protocol. Each of them is broken here alone, on a path that is otherwise a
// proven deny.
func TestLANDeny(t *testing.T) {
	const (
		marker, printer, router = "192.0.2.77", "10.20.0.15/32", "100.64.0.3/32"
		notServing              = "office-router isn't serving 10.20.0.0/24 in the lab"
	)
	laptopPrints := allows("100.64.0.1", printer, 9100)
	// holds makes this all that office-router's filter has.
	holds := func(rules ...engine.FilterRule) func(*scripted) {
		return func(s *scripted) {
			s.filter = func(node string) (*engine.Filter, error) {
				if node != "office-router" {
					t.Errorf("read the filter of %s, which decides nothing here", node)
				}
				return &engine.Filter{Rules: append([]engine.FilterRule{allows(marker, "*", 41000)}, rules...)}, nil
			}
		}
	}
	whole := []engine.FilterRule{allows(marker, printer, scriptedMarker), laptopPrints}
	for name, c := range map[string]struct {
		broken       func(*scripted)
		cause, words string
	}{
		"nothing":              {func(*scripted) {}, "", ""},
		"nothing, by the rule": {holds(whole...), "", ""},
		"the filter can't be read": {func(s *scripted) {
			s.filter = func(string) (*engine.Filter, error) { return nil, errors.New("no such container") }
		}, "filter-unreadable", "office-router's packet filter couldn't be read: the router may be down"},
		"the route is off":                    {holds(laptopPrints), "route-down", notServing},
		"a rule for the router alone":         {holds(allows(marker, router, scriptedMarker), allows("100.64.0.1", router, 9100)), "route-down", notServing},
		"another machine's marker":            {holds(allows(marker, "10.20.0.40/32", scriptedMarker), laptopPrints), "route-down", notServing},
		"another run's marker":                {holds(allows(marker, printer, scriptedMarker+1), laptopPrints), "route-down", notServing},
		"a marker for the LAN":                {holds(allows(marker, "10.20.0.0/24", scriptedMarker), laptopPrints), "route-down", notServing},
		"a rule of another's on the port":     {holds(allows("100.64.0.1", printer, scriptedMarker), laptopPrints), "route-down", notServing},
		"the filter of a node that isn't one": {holds(), "route-down", notServing}, // guest's, or laptop's
		"the router doesn't forward": {func(s *scripted) {
			s.forwards = func(router string) error {
				return errors.New("node " + router + ": RTNETLINK answers: No route to host")
			}
		}, "route-down", "the check that office-router forwards to its LANs and nowhere else failed (node office-router: RTNETLINK answers: No route to host)"},
		"the machine answers nobody": {func(s *scripted) {
			s.reply = func(from, to string, spec agent.ProbeSpec) *agent.ProbeResult {
				if to == "printer" && from == "laptop" { // it would answer the router, on the LAN
					return &agent.ProbeResult{Outcome: agent.Timeout, Sent: 3}
				}
				return nil
			}
		}, "control-dead", "the positive control couldn't show printer"},
		"something else answers for it": {func(s *scripted) {
			s.holds = map[string]string{"printer": "10.20.0.99"} // for a ping
			s.reply = func(from, to string, spec agent.ProbeSpec) *agent.ProbeResult {
				if to == "printer" && from == "laptop" && spec.Proto != "icmp" {
					return &agent.ProbeResult{Outcome: agent.Success, Peer: "nas"}
				}
				return nil
			}
		}, "control-dead", "the positive control couldn't show printer"},
		"a rule may let the source in":    {holds(append(whole, allows("100.64.0.2", "10.20.0.0/24", 9100))...), "filter-may-admit", "office-router's compiled filter may admit the source"},
		"a rule nobody can read":          {holds(append(whole, allows("something-new", printer, 9100))...), "filter-may-admit", "office-router's compiled filter may admit the source"},
		"a destination nobody can read":   {holds(append(whole, allows("100.64.0.2", "something-new", 9100))...), "filter-may-admit", "office-router's compiled filter may admit the source"},
		"a rule for the source elsewhere": {holds(append(whole, allows("100.64.0.2", "10.20.0.40/32", 9100), allows("100.64.0.2", router, 9100))...), "", ""},
	} {
		for _, proto := range []string{"tcp", "udp", "icmp"} {
			for _, expect := range []string{suite.Deny, suite.Allow} {
				s := officeLab()
				c.broken(s)
				p := onlyPair(t, execute(t, s.config(), policyTest("guest>printer:9100", expect, []string{proto})))
				h := p.Halves[0]
				want := map[string]Result{suite.Deny: Pass, suite.Allow: Fail}[expect]
				if c.cause != "" {
					want = Unknown
				}
				if p.Result != want || h.Cause != c.cause || !strings.Contains(h.Reason, c.words) {
					t.Errorf("%s, a %s over %s: %s, %s (%s), want %s, %s, %q", name, expect, proto, p.Result, h.Cause, h.Reason, want, c.cause, c.words)
				}
				if c.cause == "" && (h.Control == nil || !h.Control.Alive || h.Control.From != "laptop" || h.Control.OnLAN) {
					t.Errorf("%s, over %s: the control is %+v", name, proto, h.Control)
				}
				if n := s.count("probe office-router>printer"); n != 0 {
					t.Errorf("%s, over %s: the router was the control %d times, though laptop is let in", name, proto, n)
				}
			}
		}
	}
}

// The control is a device that the router's filter lets in, through the router.
// Only where the policy lets nobody in is it the router, from its own side of the
// LAN, and the result says so.
func TestLANControls(t *testing.T) {
	controlOf := func(t *testing.T, s *scripted, tests ...suite.Planned) []*Control {
		t.Helper()
		var out []*Control
		for _, tr := range execute(t, s.config(), tests...).Tests {
			out = append(out, tr.Pairs[0].Halves[0].Control)
		}
		return out
	}
	is := func(c *Control, from string, alive, onLAN bool) bool {
		return c != nil && c.From == from && c.Alive == alive && c.OnLAN == onLAN
	}
	guest := policyTest("guest>printer:9100", suite.Deny, []string{"tcp"})

	// The filter lets in the router's own address alone. That's no way through it.
	s := officeLab()
	s.open = []string{"office-router>printer:9100"}
	if c := controlOf(t, s, guest); !is(c[0], "office-router", true, true) {
		t.Errorf("with only the router let in: %+v", c[0])
	}

	// Nobody may, over any protocol: execute checks which way the router asks.
	for _, proto := range []string{"tcp", "udp", "icmp"} {
		s = officeLab()
		run := execute(t, s.config(), policyTest("laptop>nas:445", suite.Deny, []string{proto}))
		if h := onlyPair(t, run).Halves[0]; run.Tests[0].Result != Pass || !is(h.Control, "office-router", true, true) {
			t.Errorf("nobody may, over %s: %s (%s), %+v", proto, run.Tests[0].Result, h.Reason, h.Control)
		}
	}

	// The router can't ask from the LAN when it has no interface there.
	s = officeLab()
	s.machines[0].RouterIP = netip.MustParseAddr("10.20.0.253") // the last one is what the script gives eth1
	if h := onlyPair(t, execute(t, s.config(), policyTest("guest>printer:22", suite.Deny, []string{"tcp"}))).Halves[0]; h.Cause != "control-dead" {
		t.Errorf("with no interface on the LAN: %+v", h)
	}

	// laptop is the only one let in, and gets no answer. For its own path only the
	// router is left to ask. That says nothing for guest's, whose control is laptop.
	s = officeLab()
	s.reply = func(from, to string, _ agent.ProbeSpec) *agent.ProbeResult {
		if from == "laptop" && to == "printer" {
			return &agent.ProbeResult{Outcome: agent.Timeout}
		}
		return nil
	}
	r := driving(t, s)
	defer r.end()
	f, err := s.CompiledFilter(t.Context(), engine.Node{Name: "office-router"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		from, by string
		alive    bool
	}{{"laptop", "office-router", true}, {"guest", "laptop", false}, {"laptop", "office-router", true}} {
		pair := suite.PlannedPair{Pair: suite.Pair{From: c.from, To: "printer"}}
		if got := r.controlOnLAN(t.Context(), pair, s.machines[0], f, 9100, "tcp", "tcp"); !is(got, c.by, c.alive, c.alive) {
			t.Errorf("with only laptop let in, the control for %s is %+v", c.from, got)
		}
	}

	// One control stands for everyone who's kept out of the same port.
	s = officeLab()
	s.nodes = append(s.nodes, "kiosk")
	for _, c := range controlOf(t, s, guest, policyTest("kiosk>printer:9100", suite.Deny, []string{"tcp"})) {
		if !is(c, "laptop", true, false) {
			t.Errorf("a shared control: %+v", c)
		}
	}
	if n := s.count("probe laptop>printer:9100"); n != 1 {
		t.Errorf("laptop was asked %d times, want once", n)
	}
	// And the filter and the kernel are asked anew for each of them.
	if f, k := s.count("filter office-router"), s.count("forwards office-router"); f < 2 || k != 2 {
		t.Errorf("the filter was read %d times and the kernel asked %d times, for two blocked paths", f, k)
	}
}

// An open path needs the machine's own answer, and nothing of the router's.
func TestLANAllow(t *testing.T) {
	for proto, broken := range map[string]func(*scripted){
		"tcp": func(s *scripted) {
			s.reply = func(string, string, agent.ProbeSpec) *agent.ProbeResult {
				return &agent.ProbeResult{Outcome: agent.Success, Peer: "nas"}
			}
		},
		"icmp": func(s *scripted) { s.holds = map[string]string{"printer": "10.20.0.99"} },
	} {
		test := policyTest("laptop>printer:9100", suite.Allow, []string{proto})
		s := officeLab()
		if p := onlyPair(t, execute(t, s.config(), test)); p.Result != Pass || p.Halves[0].Control != nil {
			t.Errorf("%s: %+v", proto, p)
		}
		s = officeLab()
		broken(s)
		if p := onlyPair(t, execute(t, s.config(), test)); p.Result != Unknown || p.Halves[0].Cause != "other-peer" {
			t.Errorf("%s, when something else answers: %+v", proto, p)
		}
	}
}

// A run without LANs has no key of one, and one with them reads back as it was.
func TestLANJSON(t *testing.T) {
	s := officeLab()
	run := execute(t, s.config(), policyTest("laptop>nas:445", suite.Deny, []string{"tcp"}), policyTest("guest>printer:9100", suite.Deny, []string{"tcp"}))
	b, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), `"onLAN"`); n != 1 {
		t.Errorf("%d controls on the LAN, want the one of nas: %s", n, b)
	}
	var back Run
	if err := json.Unmarshal(b, &back); err != nil || Compare(run, &back) != nil || !back.Tests[0].Pairs[0].Halves[0].Control.OnLAN {
		t.Errorf("read back: %v %+v", err, back.Tests)
	}
	if b, err := json.Marshal(sampleRun(false)); err != nil || slices.ContainsFunc([]string{`"onLAN"`, `"through"`}, func(key string) bool { return strings.Contains(string(b), key) }) {
		t.Errorf("a run without LANs: %v %s", err, b)
	}
}

// The tunnel is with the router, so whatever goes to its machines takes turns with
// what goes to the router itself, and the other way (0062).
func TestLANTakesTurnsWithTheRouter(t *testing.T) {
	r := driving(t, officeLab())
	defer r.end()
	for _, to := range []string{"printer", "nas", "office-router"} {
		if _, err := r.probe(t.Context(), "laptop", to, 9100, "tcp"); err != nil {
			t.Fatal(err)
		}
	}
	if got := slices.Collect(maps.Keys(r.tunnels)); len(got) != 1 || got[0] != [2]string{"laptop", "office-router"} {
		t.Errorf("the tunnels are %q", got)
	}
}
