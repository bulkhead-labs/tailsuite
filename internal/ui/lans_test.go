package ui

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// The page draws the machines behind the routers, and says which rules open a
// path to one, as it does for a device. Otherwise it would say "No rule" beside
// a path that a rule opens, and that a LAN's range names nothing in the lab.
func TestThePageNamesRulesForAMachine(t *testing.T) {
	p, err := project.Load("../suite/testdata/office")
	if err != nil {
		t.Fatal(err)
	}
	if v := NewView(p); !slices.Equal(v.Machines, []Machine{
		{Name: "scale", IP: "10.30.4.9", LAN: "depot", Router: "depot-router"},
		{Name: "nas", IP: "10.20.0.40", LAN: "office", Router: "office-router"},
		{Name: "printer", IP: "10.20.0.15", LAN: "office", Router: "office-router"},
	}) || len(v.Devices) != 5 {
		t.Errorf("machines %+v, devices %+v", v.Machines, v.Devices)
	}
	for _, c := range []struct {
		dst           string
		paths, unsure []string
		missing       int
		blurs         string
	}{
		{dst: "10.20.0.0/24", paths: []string{"laptop>nas", "laptop>printer"}},
		{dst: "print-server", paths: []string{"laptop>printer"}},
		{dst: "10.0.0.0/8", paths: []string{"laptop>nas", "laptop>printer", "laptop>scale"}},
		{dst: "*", paths: []string{"laptop>depot-router", "laptop>guest", "laptop>nas", "laptop>office-router", "laptop>printer", "laptop>scale", "laptop>server"}},
		{dst: "autogroup:tagged", paths: []string{"laptop>office-router", "laptop>server"}},
		{dst: "10.20.0.0/29", missing: 1},
		{dst: "10.20.0.10-10.20.0.20", unsure: []string{"laptop>printer"}, blurs: "which machines behind a router 10.20.0.10-10.20.0.20 names"},
	} {
		f, err := policy.Parse([]byte(fmt.Sprintf(`{"hosts": {"print-server": "10.20.0.15"}, "grants": [{"src": ["alice@example.com"], "dst": [%q], "ip": ["tcp:22"]}]}`, c.dst)))
		if err != nil {
			t.Fatal(err)
		}
		p.Tailnet.Policy = f
		v := NewView(p)
		var paths, unsure []string
		for _, path := range v.Paths {
			paths = append(paths, path.From+">"+path.To)
		}
		for _, r := range v.Reads {
			if r.Opens[0].Unsure == UnsureNames {
				unsure = append(unsure, r.From+">"+r.To)
			}
		}
		if !slices.Equal(paths, c.paths) || !slices.Equal(unsure, c.unsure) || len(v.Rules[0].Missing) != c.missing || strings.Join(v.Rules[0].Unclear, "; ") != c.blurs {
			t.Errorf("%s: paths %q, unsure %q, rule %+v", c.dst, paths, unsure, v.Rules[0])
		}
	}
}

// The page says "between devices" of the matrix when there are paths to the internet
// too, which the matrix leaves out.
func TestThePageKnowsOfAnExitNode(t *testing.T) {
	p, err := project.Load("../suite/testdata/office")
	if err != nil {
		t.Fatal(err)
	}
	if NewView(p).Internet != nil {
		t.Error("the internet, with no exit node")
	}
	for i := range p.Tailnet.Devices {
		if d := &p.Tailnet.Devices[i]; d.Name == "server" || d.Name == "depot-router" {
			d.ExitNode = true
			if d.Name == "server" { // the one that's on is the way there, and not the first
				d.Routes.Enabled = []netip.Prefix{model.ExitRoute}
			}
		}
	}
	if in := NewView(p).Internet; in == nil || in.Router != "server" {
		t.Errorf("with two exit nodes, and server on: %+v", in)
	} else if in.On != nil {
		t.Errorf("one is on, and the page has %q", in.On)
	}
	both := *p
	both.Tailnet.Devices = slices.Clone(p.Tailnet.Devices)
	for i := range both.Tailnet.Devices {
		if d := &both.Tailnet.Devices[i]; d.ExitNode {
			d.Routes.Enabled = []netip.Prefix{model.ExitRoute}
		}
	}
	if in := NewView(&both).Internet; in == nil || !slices.Equal(in.On, []string{"depot-router", "server"}) {
		t.Errorf("with both on: %+v", in)
	}
	// Which rules open the way, and that none is said to name nothing in the lab. An
	// exit node isn't a source for it.
	for _, c := range []struct {
		dst           string
		paths, unsure []string
		missing       int
		blurs         string
	}{
		{dst: "autogroup:internet", paths: []string{"guest", "laptop", "office-router"}},
		{dst: "*", paths: []string{"guest", "laptop", "office-router"}},
		{dst: "198.51.100.0/24", unsure: []string{"guest", "laptop", "office-router"}, blurs: "whether 198.51.100.0/24 names the internet"},
		{dst: "10.99.0.0/24", missing: 1},
	} {
		f, err := policy.Parse([]byte(fmt.Sprintf(`{"grants": [{"src": ["*"], "dst": [%q], "ip": ["tcp:443"]}]}`, c.dst)))
		if err != nil {
			t.Fatal(err)
		}
		p.Tailnet.Policy = f
		v := NewView(p)
		var paths, unsure []string
		for _, path := range v.Paths {
			if path.To == model.Internet {
				paths = append(paths, path.From)
			}
		}
		for _, r := range v.Reads {
			if r.To == model.Internet && r.Opens[0].Unsure == UnsureNames {
				unsure = append(unsure, r.From)
			}
		}
		if !slices.Equal(paths, c.paths) || !slices.Equal(unsure, c.unsure) || len(v.Rules[0].Missing) != c.missing || strings.Join(v.Rules[0].Unclear, "; ") != c.blurs {
			t.Errorf("%s: paths %q, unsure %q, rule %+v", c.dst, paths, unsure, v.Rules[0])
		}
	}
}
