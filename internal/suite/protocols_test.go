package suite

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// protocolsProject is testdata/protocols: UDP and ping beside TCP.
func protocolsProject(t *testing.T) (*project.Project, engine.Lowering) {
	t.Helper()
	p, err := project.Load("testdata/protocols")
	if err != nil {
		t.Fatal(err)
	}
	low, err := headscale.Lower(p.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	return p, low
}

func TestTheProtocolsProjectLoads(t *testing.T) {
	p, low := protocolsProject(t)
	tests, err := ReadDir(p.Dir)
	if err != nil {
		t.Fatal(err)
	}
	planned, err := Build(p, append(tests, PolicyTests(p.Tailnet.Policy)...), headscale.New(headscale.Config{}).Capabilities(), low)
	if err != nil {
		t.Fatal(err)
	}
	type plan struct {
		protocols  string
		port       int
		probe      string
		noListener string
		labels     string
	}
	want := map[string]plan{
		"laptops can ask the DNS server":                   {"udp", 53, "udp", "", "probe:udp"},
		"laptops can't reach the DNS server over TCP":      {"tcp", 53, "tcp", "", "probe:tcp"},
		"laptops can't ask the database over UDP":          {"udp", 5432, "udp", "", "probe:udp"},
		"laptops can ping the DNS server":                  {"icmp", 0, "icmp", "", "probe:icmp"},
		"laptops can't ping the database":                  {"icmp", 0, "icmp", "", "probe:icmp"},
		"the database can't ping the DNS server":           {"icmp", 0, "icmp", "", "probe:icmp"},
		"policy tests[0]: alice@example.com → tag:dns:53":  {"tcp udp", 53, "tcp", "", "probe:tcp probe:udp"},
		"policy tests[0]: alice@example.com → tag:db:5432": {"tcp udp", 5432, "tcp", "", "probe:tcp probe:udp"},
		"policy tests[0]: alice@example.com → tag:db:9000": {"tcp udp", 9000, "tcp", "udp", "probe:tcp"},
		"policy tests[1]: tag:dns → tag:db:5432":           {"udp", 5432, "udp", "", "probe:udp"},
		"policy tests[2]: alice@example.com → tag:dns:0":   {"icmp", 0, "icmp", "", "probe:icmp"},
		"policy tests[2]: alice@example.com → tag:db:0":    {"icmp", 0, "icmp", "", "probe:icmp"},
	}
	for _, pt := range planned {
		w, ok := want[pt.Name]
		if !ok {
			t.Errorf("unexpected test %q", pt.Name)
			continue
		}
		delete(want, pt.Name)
		if len(pt.Pairs) != 1 || len(pt.Pairs[0].Needs.Refused) != 0 || pt.Unknown != "" {
			t.Errorf("%s: %+v, want one pair that can run", pt.Name, pt)
			continue
		}
		probes := slices.DeleteFunc(slices.Clone(pt.AllLabels), func(l string) bool { return !strings.HasPrefix(l, "probe:") })
		if got := (plan{strings.Join(pt.Protocols, " "), pt.Port, pt.Pairs[0].Probe, strings.Join(pt.Pairs[0].NoListener, " "), strings.Join(probes, " ")}); got != w {
			t.Errorf("%s: planned as %+v, want %+v", pt.Name, got, w)
		}
	}
	for name := range want {
		t.Errorf("no test %q", name)
	}
	// So --only finds the policy's tests with a UDP half too.
	if _, err := Select(planned, Options{Only: []string{"probe:udp"}}); err != nil {
		t.Fatal(err)
	}
	if pt := byName(t, planned, "policy tests[0]: alice@example.com → tag:db:5432"); pt.Skipped != "" {
		t.Errorf("--only probe:udp skipped it: %s", pt.Skipped)
	}
	if pt := byName(t, planned, "policy tests[0]: alice@example.com → tag:db:9000"); pt.Skipped == "" {
		t.Error("--only probe:udp ran a test that sends nothing over UDP")
	}
}

func TestPolicyTestsCanPing(t *testing.T) {
	f, err := policy.Parse([]byte(`{"tests": [
		{"src": "alice@example.com", "proto": "icmp", "accept": ["tag:dns:0"]},
		{"src": "alice@example.com", "proto": "1", "deny": ["tag:db:5432"]},
		{"src": "alice@example.com", "proto": "ICMP", "deny": ["tag:db:*"]},
		{"src": "alice@example.com", "proto": "17", "accept": ["tag:dns:53"]},
		{"src": "alice@example.com", "proto": "ipv6-icmp", "deny": ["tag:db:0"]},
		{"src": "alice@example.com", "proto": "sctp", "deny": ["tag:db:5432"]},
		{"src": "alice@example.com", "deny": ["tag:db:5432"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	tests := PolicyTests(f)
	for i, want := range []struct {
		protocols string
		port      int
	}{{"icmp", 0}, {"icmp", 0}, {"icmp", 0}, {"udp", 53}, {"ipv6-icmp", 0}, {"sctp", 5432}, {"tcp udp", 5432}} {
		if got := strings.Join(tests[i].Protocols, " "); got != want.protocols || tests[i].Port != want.port {
			t.Errorf("%s: %s on port %d, want %s on %d", tests[i].Name, got, tests[i].Port, want.protocols, want.port)
		}
	}
	// A ping needs no port and no listener. A protocol there's no probe for
	// is planned with none, and says nothing about a port or a listener:
	// adding one wouldn't help.
	p, low := protocolsProject(t)
	planned, err := Build(p, tests, headscale.New(headscale.Config{}).Capabilities(), low)
	if err != nil {
		t.Fatal(err)
	}
	for i, probe := range []string{"icmp", "icmp", "icmp", "udp", "", "", "tcp"} {
		pt := planned[i]
		if pt.Unknown != "" || len(pt.Pairs) != 1 || pt.Pairs[0].Probe != probe || len(pt.Pairs[0].NoListener) != 0 {
			t.Errorf("%s: %+v, want one pair probed with %q", pt.Name, pt, probe)
		}
		if has := slices.ContainsFunc(pt.AllLabels, func(l string) bool { return strings.HasPrefix(l, "probe:") }); has != (probe != "") {
			t.Errorf("%s: labels %v for probe %q", pt.Name, pt.AllLabels, probe)
		}
	}
}

// A listener on one transport says nothing about the other. The half with
// none is named, whichever it is, and a test with nothing to probe is
// UNKNOWN as a whole.
func TestBuildHalfWithNoListener(t *testing.T) {
	p, low := protocolsProject(t)
	caps := headscale.New(headscale.Config{}).Capabilities()
	db := p.Lab.Devices["db"]
	db.Listen = []project.Listen{{Proto: "udp", Port: 53}, {Proto: "http", Port: 80}, {Proto: "udp", Port: 5432}, {Proto: "tcp", Port: 5432}}
	p.Lab.Devices["db"] = db
	both := []string{"tcp", "udp"}
	for _, c := range []struct {
		name       string
		port       int
		protocols  []string
		probe      string
		noListener []string
		unknown    string // what the test's own reason has to say, if it has one
	}{
		{"both listen", 5432, both, "tcp", nil, ""},
		{"UDP only, of two", 53, both, "udp", []string{"tcp"}, ""},
		{"TCP only, of two", 80, both, "http", []string{"udp"}, ""},
		{"neither", 9999, both, "", nil, "listen: [{ tcp: 9999 }, { udp: 9999 }]"},
		{"TCP asked, UDP listens", 53, []string{"tcp"}, "", nil, "listen: [{ tcp: 53 }]"},
		{"UDP asked, TCP listens", 80, []string{"udp"}, "", nil, "listen: [{ udp: 80 }]"},
	} {
		planned, err := Build(p, []Test{{Name: c.name, From: "laptop", To: "db", Port: c.port, Expect: Deny, Source: SourcePolicy, Protocols: c.protocols}}, caps, low)
		if err != nil {
			t.Fatal(err)
		}
		pt := planned[0]
		if c.unknown != "" {
			if pt.Cause != "no-listener" || !strings.Contains(pt.Unknown, c.unknown) || len(pt.Pairs) != 0 {
				t.Errorf("%s: %+v, want no-listener, saying %q", c.name, pt, c.unknown)
			}
			continue
		}
		if len(pt.Pairs) != 1 || pt.Unknown != "" || pt.Pairs[0].Probe != c.probe || !slices.Equal(pt.Pairs[0].NoListener, c.noListener) {
			t.Errorf("%s: %+v, want probe %s and no listener for %v", c.name, pt, c.probe, c.noListener)
		}
	}
}

// A test from tests/ without a probe: is about what listens on its port.
// Where that could be either protocol, it has to say: picking one would
// leave the other looking tested.
func TestATestsProtocolIsWhatListens(t *testing.T) {
	p, low := protocolsProject(t)
	caps := headscale.New(headscale.Config{}).Capabilities()
	listen := func(device string, ls ...project.Listen) {
		d := p.Lab.Devices[device]
		d.Listen = ls
		p.Lab.Devices[device] = d
	}
	listen("dns", project.Listen{Proto: "udp", Port: 53}, project.Listen{Proto: "http", Port: 80}, project.Listen{Proto: "udp", Port: 80}, project.Listen{Proto: "http", Port: 8080}, project.Listen{Proto: "udp", Port: 9000})
	listen("db", project.Listen{Proto: "tcp", Port: 53}, project.Listen{Proto: "tcp", Port: 8080}, project.Listen{Proto: "udp", Port: 7000})
	for _, c := range []struct {
		name, yaml string
		protocol   string
		probes     []string // by pair, in Build's order
		problem    string
	}{
		{"a UDP port", "{to: dns, port: 53}", "udp", []string{"udp"}, ""},
		{"a TCP port", "{to: db, port: 53}", "tcp", []string{"tcp"}, ""},
		{"an HTTP port", "{to: dns, port: 8080}", "tcp", []string{"http"}, ""},
		{"TCP on one device, HTTP on another", "{to: 'autogroup:tagged', port: 8080}", "tcp", []string{"http", "tcp"}, ""},
		{"both on one port", "{to: dns, port: 80}", "", nil, "dns listens on port 80 over both TCP and UDP; say which the test is about, with `probe: http` or `probe: udp`"},
		{"both, and it says UDP", "{to: dns, port: 80, probe: udp}", "udp", []string{"udp"}, ""},
		{"both, and it says HTTP", "{to: dns, port: 80, probe: http}", "tcp", []string{"http"}, ""},
		{"UDP on one device, TCP on another", "{to: 'autogroup:tagged', port: 53}", "", nil, "port 53 is"},
		{"UDP on one device, nothing on another", "{to: 'autogroup:tagged', port: 9000}", "", nil, "nothing listens on db port 9000 over UDP"},
		{"UDP asked, TCP listens", "{to: db, port: 53, probe: udp}", "", nil, "listen: [{ udp: 53 }]"},
		{"TCP asked, UDP listens", "{to: dns, port: 53, probe: tcp}", "", nil, "listen: [{ tcp: 53 }]"},
		{"nothing listens", "{to: dns, port: 1234}", "", nil, "listen: [{ tcp: 1234 }]"},
	} {
		src := "version: 1\ntests:\n  - {name: x, from: laptop, expect: deny, " + strings.TrimPrefix(c.yaml, "{") + "\n"
		tests, err := ReadFile([]byte(src), "tests/x.yaml")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		planned, err := Build(p, tests, caps, low)
		if c.problem != "" {
			var le *LoadError
			if !errors.As(err, &le) || !strings.Contains(err.Error(), c.problem) {
				t.Errorf("%s: %v, want a load error saying %q", c.name, err, c.problem)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		var probes []string
		for _, pp := range planned[0].Pairs {
			probes = append(probes, pp.Probe)
		}
		slices.Sort(probes)
		if !slices.Equal(planned[0].Protocols, []string{c.protocol}) || !slices.Equal(probes, c.probes) {
			t.Errorf("%s: %v probed with %v, want %s with %v", c.name, planned[0].Protocols, probes, c.protocol, c.probes)
		}
	}
}
