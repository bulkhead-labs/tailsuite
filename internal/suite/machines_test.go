package suite

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// office is testdata/office: a printer and a nas behind office-router, and a
// scale behind depot-router.
func office(t *testing.T) *project.Project {
	t.Helper()
	p, err := project.Load("testdata/office")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func withPolicy(t *testing.T, p *project.Project, src string) *project.Project {
	t.Helper()
	f, err := policy.Parse([]byte(src))
	if err != nil {
		t.Fatalf("%v\n%s", err, src)
	}
	p.Tailnet.Policy = f
	return p
}

// labEngine is one of the two engines, as the planner sees it.
type labEngine struct {
	caps engine.Capabilities
	low  engine.Lowering
}

// both lowers a project's policy for both engines, neither of which may refuse
// the run.
func both(t *testing.T, p *project.Project) map[string]labEngine {
	t.Helper()
	out := map[string]labEngine{}
	for name, e := range map[string]engine.Engine{headscale.Name: headscale.New(headscale.Config{}), tailscale.Name: tailscale.New(tailscale.Config{})} {
		low, err := e.Lower(p.Tailnet)
		if err == nil {
			err = low.Err()
		}
		if err != nil {
			t.Fatalf("%s refuses the run: %v", name, err)
		}
		out[name] = labEngine{e.Capabilities(), low}
	}
	return out
}

// building is an engine's table once it has every kind of route but these.
func building(caps engine.Capabilities, but ...engine.Capability) engine.Capabilities {
	out := slices.Clone(caps)
	for i, row := range out {
		switch row.Capability {
		case engine.SubnetRoutes, engine.ExitNodes, engine.Via, engine.IPv6Routes, engine.OverlappingRoutes:
			if !slices.Contains(but, row.Capability) {
				out[i].Support = engine.Native
			}
		}
	}
	return out
}

func refusedFor(n Needs) []engine.Capability {
	var out []engine.Capability
	for _, r := range n.Refusals {
		out = append(out, r.Capability)
	}
	return out
}

// Every form a rule's destination or source can take, against a machine with a
// private address, one with a public address, and one with an IPv6 address. A
// machine has no tags and no user, and must not be read as a device without
// them.
func TestNamesOfMachines(t *testing.T) {
	f, err := policy.Parse([]byte(`{
		"hosts": {"print-server": "10.20.0.15", "office": "10.20.0.0/24", "elsewhere": "10.21.0.0/24", "some": "10.20.0.10-10.20.0.20",
			"others": "10.21.0.10-10.21.0.20", "bad": "nowhere", "none": null, "tag:host": "192.0.2.1"},
		"groups": {"group:eng": ["alice@example.com"], "group:null": null, "group:domain": ["user:*@example.com"]},
		"grants": []}`))
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(model.Tailnet{Policy: f,
		Users:   []model.User{{Login: "alice@example.com", Roles: []string{"owner"}}},
		Devices: []model.Device{{Name: "router", Tags: []string{"tag:router"}}, {Name: "laptop", User: "alice@example.com"}},
		LANs: []model.LAN{{Name: "lan", Router: "router", Machines: []model.Machine{
			{Name: "printer", IP: netip.MustParseAddr("10.20.0.15")},
			{Name: "site", IP: netip.MustParseAddr("198.51.100.7")},
			{Name: "six", IP: netip.MustParseAddr("fd00:20::15")},
		}}}})
	// A letter for each: y names it, n doesn't, ? may.
	const any = "???"
	for id, want := range map[string]string{
		"*": "yyy",
		"":  any, // a null
		// Addresses and ranges.
		"10.20.0.15":                       "ynn",
		"10.20.0.15/32":                    "ynn",
		"10.20.0.16":                       "nnn",
		"10.20.0.0/24":                     "ynn",
		"10.0.0.0/8":                       "ynn",
		"10.20.0.0/29":                     "nnn", // part of the LAN, without it
		"0.0.0.0/0":                        "yyn",
		"198.51.100.0/24":                  "nyn",
		"100.64.0.0/10":                    "nnn",
		"10.20.0.5/24":                     "?nn", // host bits
		"10.21.0.5/24":                     "nnn",
		"10.20.0.10-10.20.0.20":            "?nn",
		"10.20.0.16-10.20.0.20":            "nnn",
		"10.20.0.20-10.20.0.10":            any, // the wrong way round
		"::ffff:10.20.0.15":                any,
		"::ffff:10.20.0.0/120":             any,
		"fd00:20::/64":                     "nny",
		"fd00:20::15":                      "nny",
		"fd00:21::/64":                     "nnn",
		"fd00:20::5/64":                    "nn?",
		"fd00:20::1-fd00:20::20":           "nn?",
		"::/0":                             "nny",
		"fd00:20::15%eth0":                 any,
		"10.20.0":                          any,
		"10.20.0.015":                      any,
		"10.20.0.*":                        any,
		"10.20.0.0/024":                    any,
		"10.20.0.15:9100":                  any,
		" 10.20.0.15":                      any,
		"[10.20.0.15]":                     any,
		"10.20.0.0-10.20.0.15-10.20.0.255": any,
		// The policy's hosts.
		"print-server": "ynn",
		"office":       "ynn",
		"elsewhere":    "nnn",
		"some":         "?nn",
		"others":       "nnn",
		"bad":          any,
		"none":         any,
		"tag:host":     any,
		"Office":       any,
		"nobody":       any, // not a host: nobody knows what it is
		"printer":      any, // the lab's name for it means nothing in a policy
		// What names devices.
		"tag:router":               "nnn",
		"tag:none":                 "nnn",
		"tag:*":                    any,
		"Tag:router":               any,
		"alice@example.com":        "nnn",
		"Alice@example.com":        "nnn",
		"user:*@example.com":       "nnn",
		"user:alice@example.com":   any,
		"alice@":                   any,
		"group:eng":                "nnn",
		"group:none":               any,
		"group:null":               any,
		"group:domain":             any, // as for a device: a member nobody can read
		"group:synced@example.com": "nnn",
		"autogroup:self":           "nnn",
		"autogroup:member":         "nnn",
		"autogroup:tagged":         "nnn",
		"autogroup:owner":          "nnn",
		"autogroup:admin":          "nnn",
		"autogroup:internet":       "n?n", // both private ones are no part of the internet
		"autogroup:shared":         any,
		"autogroup:nonroot":        any,
		"autogroup:new":            any,
		"ipset:office":             any,
		"svc:print":                any,
		"posture:up":               any,
	} {
		got := ""
		for _, n := range r.NamingMachines(id) {
			got += map[Naming]string{Names: "y", NamesNot: "n", MayName: "?"}[n]
		}
		if got != want {
			t.Errorf("%q names %s, want %s", id, got, want)
		}
	}
}

// Every way a test can name a machine as its destination, and every device that
// can reach for it.
func TestATestsDestinationCanBeAMachine(t *testing.T) {
	r := NewResolver(office(t).Tailnet)
	for id, want := range map[string]string{
		"printer":          "printer",
		"10.20.0.15":       "printer",
		"print-server":     "printer",
		"10.20.0.0/24":     "nas printer",
		"10.0.0.0/8":       "nas printer scale",
		"10.30.0.0/16":     "scale",
		"*":                "nas printer scale",
		"tag:router":       "",
		"office-router":    "",
		"autogroup:member": "",
	} {
		m, err := r.Resolve(id, AsDestination)
		slices.Sort(m.Machines)
		if err != nil || strings.Join(m.Machines, " ") != want || len(m.UnclearMachines) > 0 {
			t.Errorf("%s: %q, may be %v (%v), want %q", id, m.Machines, m.UnclearMachines, err, want)
		}
		if behind := !strings.Contains(id, "router") && id != "*" && id != "autogroup:member"; behind && len(m.Devices) > 0 {
			t.Errorf("%s: it names the devices %q too", id, m.Devices)
		}
	}
	for id, want := range map[string]string{
		"10.20.0.77":            "is on the LAN office, and no host has it; add one under lans.office.hosts",
		"10.20.0.0/29":          "is on the LAN office, and no host is in that range; add one under lans.office.hosts",
		"10.40.0.1":             "matches no device in the lab",
		"10.20.0.10-10.20.0.20": "names no machine for sure, and tailsuite can't tell whether that's printer",
	} {
		if _, err := r.Resolve(id, AsDestination); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", id, err, want)
		}
	}
}

// The lab sends nothing from a LAN, so a test from a machine, however it's
// named, is a problem with the suite or UNKNOWN, and "*" is every device.
func TestAMachineIsNeverASource(t *testing.T) {
	p := withPolicy(t, office(t), `{
		"hosts": {"print-server": "10.20.0.15"},
		"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}],
		"tests": [{"src": "10.20.0.15", "accept": ["tag:prod:443"]}, {"src": "print-server", "deny": ["tag:prod:443"]}],
	}`)
	r := NewResolver(p.Tailnet)
	for id, who := range map[string]string{"printer": "is", "10.20.0.15": "is printer,", "print-server": "is printer,", "10.20.0.0/24": "has nas in it,", "10.20.0.10-10.20.0.20": "may name printer,"} {
		m, err := r.Resolve(id, AsSource)
		if re, ok := err.(*ResolveError); !ok || re.Kind != ResolveLANSource || !strings.HasSuffix(err.Error(), id+": "+who+" behind office-router, and the lab sends nothing from there") { //nolint:errorlint // Resolve's own
			t.Errorf("%s: %+v, %v", id, m, err)
		}
	}
	if m, err := r.Resolve("*", AsSource); err != nil || len(m.Devices) != 5 || len(m.Machines)+len(m.UnclearMachines) != 0 {
		t.Errorf("*: %+v, %v", m, err)
	}
	for name, e := range both(t, p) {
		planned, err := Build(p, PolicyTests(p.Tailnet.Policy), e.caps, e.low)
		if err != nil || len(planned) != 2 {
			t.Fatalf("%s: %+v, %v", name, planned, err)
		}
		for _, pt := range planned {
			if pt.Unknown == "" || pt.Cause != "unresolved" || pt.Identity != ResolveLANSource || pt.Side != "from" || len(pt.Pairs) != 0 {
				t.Errorf("%s: %+v", name, pt)
			}
		}
		if _, err := Build(p, []Test{{Name: "x", From: "printer", To: "server", Port: 443, Expect: Allow, Source: SourceTests, Protocols: []string{"tcp"}}}, e.caps, e.low); err == nil || !strings.Contains(err.Error(), "printer is behind office-router") && !strings.Contains(err.Error(), "printer: is behind office-router") {
			t.Errorf("%s: a suite's test from printer: %v", name, err)
		}
	}
}

// A router reaches its own LAN without the tailnet, so its answer would prove
// nothing, and neither would a block.
func TestARouterIsNeverPairedWithItsLAN(t *testing.T) {
	p := office(t)
	r := NewResolver(p.Tailnet)
	froms := func(js []Joined, to string) (out []string) {
		for _, j := range js {
			if j.To == to {
				out = append(out, j.From)
			}
		}
		slices.Sort(out)
		return out
	}
	for to, want := range map[string][]string{
		"printer": {"depot-router", "guest", "laptop", "server"},
		"scale":   {"guest", "laptop", "office-router", "server"},
	} {
		if got := froms(r.JoinsMachines("*", "*"), to); !slices.Equal(got, want) {
			t.Errorf("a rule from * to * joins %s with %q, want %q", to, got, want)
		}
	}
	e := both(t, p)[headscale.Name]
	planned, err := Build(p, []Test{
		{Name: "all", From: "*", To: "printer", Port: 22, Expect: Deny, Source: SourceTests, Protocols: []string{"tcp"}},
		{Name: "router", From: "tag:router", To: "printer", Port: 22, Expect: Deny, Source: SourcePolicy, Protocols: []string{"tcp"}},
	}, e.caps, e.low)
	if err != nil {
		t.Fatal(err)
	}
	var all []Joined
	for _, pp := range byName(t, planned, "all").Pairs {
		all = append(all, Joined{Pair: pp.Pair})
	}
	if got := froms(all, "printer"); !slices.Equal(got, []string{"depot-router", "guest", "laptop", "server"}) {
		t.Errorf("a test from * has the sources %q", got)
	}
	if pt := byName(t, planned, "router"); pt.Cause != CauseOwnLAN || len(pt.Pairs) != 0 ||
		pt.Unknown != "office-router is the router of the LAN office, so what it sends to printer never goes through the tailnet" {
		t.Errorf("a test from the router alone: %+v", pt)
	}
	_, err = Build(p, []Test{{Name: "router", From: "office-router", To: "printer", Port: 22, Expect: Deny, Source: SourceTests, Protocols: []string{"tcp"}}}, e.caps, e.low)
	if err == nil || !strings.Contains(err.Error(), "is the router of the LAN office") {
		t.Errorf("the same in a suite: %v", err)
	}
}

// Tailscale's engine doesn't build a LAN yet (#234). So every path to a machine is
// REFUSED there, whether a rule names it or not, and says what's missing. On
// headscale none is. What's between devices is as it would be with no LAN at all.
func TestWhichEngineRefusesMachines(t *testing.T) {
	p := office(t)
	bare := office(t)
	bare.Lab.LANs, bare.Tailnet.LANs = nil, nil
	for i := range bare.Tailnet.Devices {
		bare.Tailnet.Devices[i].Routes = model.Routes{}
	}
	bares := both(t, bare)
	for name, e := range both(t, p) {
		pl, without := NewPlanner(p.Tailnet, e.caps, e.low), NewPlanner(bare.Tailnet, bares[name].caps, bares[name].low)
		for _, from := range p.Tailnet.Devices {
			for _, l := range p.Tailnet.LANs {
				for _, m := range l.Machines {
					n := pl.Needs(Test{Port: 9100}, Pair{From: from.Name, To: m.Name})
					if name == headscale.Name {
						if !n.OpenProvable || len(n.Refused) != 0 {
							t.Errorf("%s: %s → %s: %+v", name, from.Name, m.Name, n)
						}
						continue
					}
					if n.OpenProvable || n.Cause() != CauseEngine || !slices.Equal(refusedFor(n), []engine.Capability{engine.SubnetRoutes}) ||
						n.Refused[0] != fmt.Sprintf("%s refuses subnet-routes: %s is behind the subnet router %s", name, m.Name, l.Router) {
						t.Errorf("%s: %s → %s: %+v", name, from.Name, m.Name, n)
					}
				}
			}
			for _, to := range p.Tailnet.Devices {
				pair := Pair{From: from.Name, To: to.Name}
				if got, want := pl.Needs(Test{Port: 443}, pair), without.Needs(Test{Port: 443}, pair); fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) || len(got.Refused) != 0 {
					t.Errorf("%s: %+v: %+v, and with no LAN %+v", name, pair, got, want)
				}
			}
		}
	}
}

// A route that tofu/ doesn't list leads nowhere in the lab, whatever the policy
// says. The pair then says which route, and what to write.
func TestRouteNotEnabled(t *testing.T) {
	prefixes := func(ps ...string) (out []netip.Prefix) {
		for _, p := range ps {
			out = append(out, netip.MustParsePrefix(p))
		}
		return out
	}
	const off = "office-router advertises 10.20.0.0/24, and tofu/ doesn't turn it on, so nobody reaches printer through it. Give office-router `routes = "
	for name, c := range map[string]struct {
		advertised, enabled []netip.Prefix
		approvers           string
		route, why          string // the route it goes through, or why there's none
		other               bool   // server has a wider route, which is on
	}{
		"on":                         {advertised: prefixes("10.20.0.0/24"), enabled: prefixes("10.20.0.0/24"), route: "10.20.0.0/24"},
		"the narrowest of two":       {advertised: prefixes("10.0.0.0/8", "10.20.0.0/24"), enabled: prefixes("10.0.0.0/8", "10.20.0.0/24"), route: "10.20.0.0/24"},
		"only the wider is on":       {advertised: prefixes("10.0.0.0/8", "10.20.0.0/24"), enabled: prefixes("10.0.0.0/8"), route: "10.0.0.0/8"},
		"off":                        {advertised: prefixes("10.20.0.0/24"), why: off + "[\"10.20.0.0/24\"]` in tofu/tailnet.auto.tfvars"},
		"a wider one is listed":      {advertised: prefixes("10.20.0.0/24"), enabled: prefixes("10.0.0.0/8"), why: off + "[\"10.20.0.0/24\", \"10.0.0.0/8\"]` in tofu/tailnet.auto.tfvars"},
		"a narrower one is listed":   {advertised: prefixes("10.20.0.0/24"), enabled: prefixes("10.20.0.0/28"), why: off + "[\"10.20.0.0/24\", \"10.20.0.0/28\"]` in tofu/tailnet.auto.tfvars"},
		"approved, and another list": {advertised: prefixes("10.20.0.0/24"), enabled: prefixes("10.99.0.0/24"), approvers: `["tag:router"]`, why: "may have turned it on in production; OpenTofu turns it off again unless it's listed"},
		"approved, and no list":      {advertised: prefixes("10.20.0.0/24"), approvers: `["tag:router"]`, why: "may have turned it on in production, and the lab goes by tofu/ alone"},
		"another router's is on":     {advertised: prefixes("10.20.0.0/24"), other: true, why: "in tofu/tailnet.auto.tfvars. In production server may still lead there, by its route 10.0.0.0/8, which is on"},
		"nobody can tell":            {advertised: prefixes("10.20.0.0/24"), approvers: `["tag:Router"]`, why: "tailsuite can't tell whether the policy's autoApprovers name office-router: 10.0.0.0/8 has tag:Router: it differs only in case"},
	} {
		p := office(t)
		approvers := c.approvers
		if approvers == "" {
			approvers = `["bob@example.com"]`
		}
		withPolicy(t, p, `{"autoApprovers": {"routes": {"10.0.0.0/8": `+approvers+`}}, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`)
		i := slices.IndexFunc(p.Tailnet.Devices, func(d model.Device) bool { return d.Name == "office-router" })
		p.Tailnet.Devices[i].Routes = model.Routes{Advertised: c.advertised, Enabled: c.enabled}
		if c.other {
			i := slices.IndexFunc(p.Tailnet.Devices, func(d model.Device) bool { return d.Name == "server" })
			p.Tailnet.Devices[i].Routes = model.Routes{Advertised: prefixes("10.0.0.0/8"), Enabled: prefixes("10.0.0.0/8")}
		}
		for engineName, e := range both(t, p) {
			planned, err := Build(p, []Test{{Name: "x", From: "laptop", To: "printer", Port: 22, Expect: Deny, Source: SourceTests, Protocols: []string{"tcp"}}}, building(e.caps), e.low)
			if err != nil || len(planned[0].Pairs) != 1 {
				t.Fatalf("%s: %+v, %v", name, planned, err)
			}
			pp := planned[0].Pairs[0]
			if pp.Through == nil || *pp.Through != (Through{Router: "office-router", LAN: "office", Route: c.route}) {
				t.Errorf("%s on %s: through %+v", name, engineName, pp.Through)
			}
			if (pp.NoRoute == "") != (c.why == "") || !strings.Contains(pp.NoRoute, c.why) || strings.Contains(pp.NoRoute, "autoApprovers") != (c.approvers != "") || strings.Contains(pp.NoRoute, "server") != c.other {
				t.Errorf("%s on %s: %q, want %q", name, engineName, pp.NoRoute, c.why)
			}
		}
	}
}

// An approver is read as a rule's source is, by the same reader, and only in
// the forms Tailscale's docs give one.
func TestApproversAreReadByTheOneReader(t *testing.T) {
	devices := []model.Device{
		{Name: "tagged", Tags: []string{"tag:router"}}, {Name: "alices", User: "alice@example.com"}, {Name: "bobs", User: "bob@example.com"},
	}
	// A letter for each device: y names it, n doesn't, ? can't tell.
	for approver, want := range map[string]string{
		`"tag:router"`:             "ynn",
		`"tag:Router"`:             "?nn",
		`"tag:other"`:              "nnn",
		`"alice@example.com"`:      "nyn",
		`"Alice@example.com"`:      "n?n",
		`"group:eng"`:              "nyn",
		`"group:none"`:             "???",
		`"autogroup:admin"`:        "nyn",
		`"autogroup:member"`:       "nyy",
		`"autogroup:tagged"`:       "ynn",
		`"autogroup:danger-all"`:   "???",
		`"*"`:                      "???",
		`"web"`:                    "???",
		`"100.64.0.10"`:            "???",
		`"ipset:x"`:                "???",
		`""`:                       "???",
		`null`:                     "???",
		`"tag:other", "tag:route"`: "nnn",
	} {
		f, err := policy.Parse([]byte(`{"hosts": {"web": "100.64.0.10"}, "groups": {"group:eng": ["alice@example.com"]}, "autoApprovers": {"routes": {"10.20.0.0/16": [` + approver + `]}}}`))
		if err != nil {
			t.Fatal(err)
		}
		r := NewResolver(model.Tailnet{Policy: f, Devices: devices, Users: []model.User{{Login: "alice@example.com", Roles: []string{"admin"}}, {Login: "bob@example.com", Roles: []string{"member"}}}})
		got := ""
		for _, d := range devices {
			who, why := r.Approves(d, netip.MustParsePrefix("10.20.0.0/24"))
			got += map[Naming]string{Names: "y", NamesNot: "n", MayName: "?"}[who]
			if (who == MayName) != (why != "") {
				t.Errorf("%s for %s: %v, because %q", approver, d.Name, who, why)
			}
		}
		if got != want {
			t.Errorf("%s: %s, want %s", approver, got, want)
		}
	}
	// The ranges: the listed one, or a part of it.
	for at, want := range map[string]Naming{
		`"10.20.0.0/24": ["tag:router"]`:                            Names,
		`"0.0.0.0/0": ["tag:router"]`:                               Names,
		`"10.20.0.0/25": ["tag:router"]`:                            NamesNot,
		`"10.21.0.0/16": ["tag:router"]`:                            NamesNot,
		`"10.20.0.0/16": []`:                                        NamesNot,
		`"10.20.0.0/16": null`:                                      MayName,
		`"10.20.0.5/16": ["tag:router"]`:                            MayName,
		`"10.20.0.0-10.20.0.255": ["tag:router"]`:                   MayName,
		`"::ffff:10.20.0.0/112": ["tag:router"]`:                    MayName,
		`"office": ["tag:router"]`:                                  MayName,
		`"office": ["tag:router"], "10.20.0.0/24": ["tag:router"]`:  Names,
		`"10.20.0.0/24": ["tag:other"], "10.0.0.0/8": ["tag:none"]`: NamesNot,
	} {
		f, err := policy.Parse([]byte(`{"autoApprovers": {"routes": {` + at + `}}}`))
		if err != nil {
			t.Fatal(err)
		}
		if who, why := NewResolver(model.Tailnet{Policy: f, Devices: devices}).Approves(devices[0], netip.MustParsePrefix("10.20.0.0/24")); who != want {
			t.Errorf("%s: %v (%s), want %v", at, who, why, want)
		}
	}
}

// headscale rejects a whole policy over a range written as its first and last
// address. Its copy leaves the rule out, and then every path the rule may open
// is REFUSED, on every pair the lab has: one that isn't would read as closed.
// No other path is.
func TestAFirstLastRangeOutsideTheTailnet(t *testing.T) {
	const hosts = `"hosts": {"some": "10.20.0.10-10.20.0.20"}, `
	for _, c := range []struct {
		name, rule string
		from, to   []string // whom the rule may join
	}{
		{"one that holds the printer", `{"src": ["alice@example.com"], "dst": ["10.20.0.10-10.20.0.20"], "ip": ["tcp:9100"]}`, []string{"laptop"}, []string{"printer"}},
		{"from everyone", `{"src": ["*"], "dst": ["10.20.0.10-10.20.0.20"], "ip": ["*"]}`, []string{"laptop", "guest", "server", "depot-router"}, []string{"printer"}},
		{"both LANs", `{"src": ["tag:prod"], "dst": ["10.20.0.0-10.30.255.255"], "ip": ["*"]}`, []string{"server"}, []string{"printer", "nas", "scale"}},
		{"by a host's name", `{"src": ["bob@example.com"], "dst": ["some"], "ip": ["*"]}`, []string{"guest", "depot-router"}, []string{"printer"}},
		{"beside a device", `{"src": ["alice@example.com"], "dst": ["tag:prod", "10.20.0.10-10.20.0.20"], "ip": ["*"]}`, []string{"laptop"}, []string{"printer", "server"}},
		{"nobody there", `{"src": ["*"], "dst": ["192.0.2.10-192.0.2.20"], "ip": ["*"]}`, nil, nil},
		{"as a source beside a login", `{"src": ["alice@example.com", "10.20.0.10-10.20.0.20"], "dst": ["tag:prod"], "ip": ["*"]}`, []string{"laptop"}, []string{"server"}},
		{"all of the tailnet, and more", `{"src": ["alice@example.com"], "dst": ["100.0.0.0-100.255.255.255"], "ip": ["*"]}`, []string{"laptop"}, []string{"laptop", "guest", "server", "office-router", "depot-router"}},
	} {
		for _, form := range []string{"grants", "acls"} {
			p := withPolicy(t, office(t), `{`+hosts+asSection(form, c.rule)+`}`)
			e := both(t, p)[headscale.Name]
			if strings.Contains(string(e.low.Policy), "-10") || strings.Contains(string(e.low.Policy), "-192") || !strings.Contains(string(e.low.Policy), "tcp:9") && form == "grants" {
				t.Fatalf("%s: headscale's copy is\n%s", c.name, e.low.Policy)
			}
			pl := NewPlanner(p.Tailnet, building(e.caps), e.low)
			to := []string{"printer", "nas", "scale"}
			for _, d := range p.Tailnet.Devices {
				to = append(to, d.Name)
			}
			tried := 0
			for _, from := range p.Tailnet.Devices {
				for _, to := range to {
					if m, lan, ok := p.Tailnet.Machine(to); from.Name == to || ok && lan.Router == from.Name {
						_ = m
						continue
					}
					tried++
					n := pl.Needs(Test{Port: 9100}, Pair{From: from.Name, To: to})
					want := slices.Contains(c.from, from.Name) && slices.Contains(c.to, to)
					if got := len(n.Refused) > 0; got != want {
						t.Errorf("%s in %s: %s → %s refused is %v, want %v: %q", c.name, form, from.Name, to, got, want, n.Refused)
					}
				}
			}
			if tried != 5*4+3*5-3 {
				t.Fatalf("%d pairs tried", tried)
			}
		}
	}
}

// asSection is a grant as the policy's one rule, or the ACL that says the same,
// beside a rule that keeps something in the copy.
func asSection(form, grant string) string {
	if form == "grants" {
		return `"grants": [` + grant + `, {"src": ["tag:none"], "dst": ["tag:none"], "ip": ["tcp:9"]}]`
	}
	f, err := policy.Parse([]byte(`{"grants": [` + grant + `]}`))
	if err != nil {
		panic(err)
	}
	quoted := func(names []string, port string) string {
		var out []string
		for _, n := range names {
			out = append(out, fmt.Sprintf("%q", n+port))
		}
		return "[" + strings.Join(out, ", ") + "]"
	}
	g := f.Policy.Grants[0]
	return `"acls": [{"action": "accept", "src": ` + quoted(g.Src, "") + `, "dst": ` + quoted(g.Dst, ":*") + `}, {"action": "accept", "src": ["tag:none"], "dst": ["tag:none:9"]}]`
}

// stays checks that one capability alone refuses a path on both engines, by the
// engines' own rows for it, and that the path beside it is not refused.
func stays(t *testing.T, p *project.Project, c engine.Capability, refused, beside Pair) {
	t.Helper()
	for name, e := range both(t, p) {
		if got := e.caps.Support(c); got != engine.Refused {
			t.Errorf("%s's row for %s says %s", name, c, got)
		}
		pl := NewPlanner(p.Tailnet, building(e.caps, c), e.low)
		n := pl.Needs(Test{Port: 9100}, refused)
		if n.OpenProvable && !strings.Contains(strings.Join(n.Refused, ""), "leaves out") || !slices.Contains(refusedFor(n), c) {
			t.Errorf("%s: %+v isn't refused for %s: %+v", name, refused, c, n)
		}
		if n := pl.Needs(Test{Port: 9100}, beside); len(n.Refused) != 0 {
			t.Errorf("%s: the control, %+v, is refused: %q", name, beside, n.Refused)
		}
	}
}

// A grant's via picks the router a path goes through. Without it in the copy,
// or with it unread, an open path could be another one.
func TestViaStaysRefused(t *testing.T) {
	stays(t, withPolicy(t, office(t), `{
		"tagOwners": {"tag:router": [], "tag:prod": []},
		"grants": [{"src": ["alice@example.com"], "dst": ["10.20.0.0/24"], "ip": ["*"], "via": ["tag:router"]}, {"src": ["bob@example.com"], "dst": ["10.20.0.0/24"], "ip": ["*"]}],
	}`), engine.Via, Pair{From: "laptop", To: "printer"}, Pair{From: "guest", To: "printer"})
	stays(t, withPolicy(t, office(t), `{
		"tagOwners": {"tag:router": [], "tag:prod": []},
		"grants": [{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["*"], "via": ["tag:router"]}, {"src": ["bob@example.com"], "dst": ["tag:prod"], "ip": ["*"]}],
	}`), engine.Via, Pair{From: "laptop", To: "server"}, Pair{From: "guest", To: "server"})
}

// autogroup:internet is what an exit node leads to. It never names a machine
// with a private address, and nobody can say of a public one.
func TestInternetStaysRefused(t *testing.T) {
	p := withPolicy(t, office(t), `{"grants": [{"src": ["*"], "dst": ["autogroup:internet"], "ip": ["*"]}]}`)
	i := slices.IndexFunc(p.Tailnet.LANs, func(l model.LAN) bool { return l.Name == "depot" })
	p.Tailnet.LANs[i].Machines[0].IP = netip.MustParseAddr("198.51.100.7")
	stays(t, p, engine.ExitNodes, Pair{From: "laptop", To: "scale"}, Pair{From: "laptop", To: "printer"})
	for name, e := range both(t, p) {
		planned, err := Build(p, []Test{{Name: "x", From: "laptop", To: "autogroup:internet", Port: 443, Expect: Allow, Source: SourcePolicy, Protocols: []string{"tcp"}}}, e.caps, e.low)
		if err != nil || planned[0].Unknown == "" || planned[0].Identity != ResolveUnbuildable || len(planned[0].Pairs) != 0 {
			t.Errorf("%s: a test to autogroup:internet: %+v, %v", name, planned, err)
		}
	}
}

// Nothing tofu/ or the policy says of exit nodes puts one in the lab: an exit
// route is no route to a machine, and no second one.
func TestExitNodesStayRefused(t *testing.T) {
	p := withPolicy(t, office(t), `{"autoApprovers": {"exitNode": ["tag:prod"]}, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`)
	exit := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	for i, d := range p.Tailnet.Devices {
		if d.Name == "server" || d.Name == "depot-router" {
			p.Tailnet.Devices[i].Routes.Enabled = exit
		}
	}
	for name, e := range both(t, p) {
		if got := e.caps.Support(engine.ExitNodes); got != engine.Refused {
			t.Errorf("%s's row for exit-nodes says %s", name, got)
		}
		planned, err := Build(p, []Test{{Name: "x", From: "laptop", To: "*", Port: 22, Expect: Deny, Source: SourcePolicy, Protocols: []string{"tcp"}}}, building(e.caps), e.low)
		if err != nil {
			t.Fatal(err)
		}
		for _, pp := range planned[0].Pairs {
			switch pp.To {
			case "printer": // one route, and the exit node's isn't another
				if len(pp.Needs.Refused) != 0 || pp.NoRoute != "" || pp.Through.Route != "10.20.0.0/24" {
					t.Errorf("%s: printer: %+v", name, pp)
				}
			case "scale": // its own router has only an exit route on
				if pp.NoRoute == "" || pp.Through.Route != "" {
					t.Errorf("%s: scale: %+v", name, pp)
				}
			}
		}
	}
}

// The lab's probes are IPv4.
func TestIPv6RoutesStayRefused(t *testing.T) {
	p := withPolicy(t, office(t), `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`)
	i := slices.IndexFunc(p.Tailnet.LANs, func(l model.LAN) bool { return l.Name == "depot" })
	p.Tailnet.LANs[i].Machines[0].IP = netip.MustParseAddr("fd00:30:4::9")
	stays(t, p, engine.IPv6Routes, Pair{From: "laptop", To: "scale"}, Pair{From: "laptop", To: "printer"})
	// An IPv6 range beside an IPv4 one, as in Tailscale's own example for
	// subnet routers, refuses nothing by itself.
	p = withPolicy(t, office(t), `{"grants": [{"src": ["alice@example.com", "10.20.0.0/24"], "dst": ["10.20.0.0/24", "fd00:20::/64"], "ip": ["*"]}]}`)
	for name, e := range both(t, p) {
		for _, pair := range []Pair{{From: "laptop", To: "printer"}, {From: "laptop", To: "server"}} {
			if n := NewPlanner(p.Tailnet, building(e.caps, engine.IPv6Routes), e.low).Needs(Test{Port: 9100}, pair); len(n.Refused) != 0 {
				t.Errorf("%s: %+v is refused: %q", name, pair, n.Refused)
			}
		}
	}
}

// When two devices' routes to one machine are on, the lab can't say which one
// carries a path, and so whose filter decides it.
func TestOverlappingRoutesAreRefused(t *testing.T) {
	for _, second := range []string{"10.20.0.0/24", "10.20.0.0/28", "10.0.0.0/8"} {
		p := withPolicy(t, office(t), `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`)
		i := slices.IndexFunc(p.Tailnet.Devices, func(d model.Device) bool { return d.Name == "server" })
		route := []netip.Prefix{netip.MustParsePrefix(second)}
		p.Tailnet.Devices[i].Routes = model.Routes{Advertised: route, Enabled: route}
		beside := Pair{From: "laptop", To: "scale"}
		if second == "10.0.0.0/8" {
			beside.To = "server" // the wide route leads to every machine
		}
		stays(t, p, engine.OverlappingRoutes, Pair{From: "laptop", To: "printer"}, beside)
		// One that's only advertised is no second way.
		p.Tailnet.Devices[i].Routes.Enabled = nil
		for name, e := range both(t, p) {
			if n := NewPlanner(p.Tailnet, building(e.caps, engine.OverlappingRoutes), e.low).Needs(Test{Port: 9100}, Pair{From: "laptop", To: "printer"}); len(n.Refused) != 0 {
				t.Errorf("%s: %s is off, and printer is refused: %q", name, second, n.Refused)
			}
		}
	}
}

// The matrix and the baseline pack are about devices alone (#173), and say so
// to whoever counts their paths.
func TestNoLANInTheMatrixOrTheBaseline(t *testing.T) {
	p := withPolicy(t, office(t), `{"groups": {"group:office": ["alice@example.com"]}, "grants": [{"src": ["*"], "dst": ["10.20.0.0/24"], "ip": ["*"]}, {"src": ["*"], "dst": ["tag:prod"], "ip": ["*"]}]}`)
	e := both(t, p)[headscale.Name]
	m, b := BuildMatrix(p, e.caps, e.low, Options{}), planBaseline(t, p, Options{})
	if !m.LANs || !b.LANs || len(m.Cells) != 4 || len(b.Paths) == 0 {
		t.Fatalf("matrix: LANs %v, %d cells; baseline: LANs %v, %d paths", m.LANs, len(m.Cells), b.LANs, len(b.Paths))
	}
	var tos []string
	for _, c := range m.Cells {
		tos = append(tos, c.To)
	}
	for _, path := range b.Paths {
		tos = append(tos, path.To)
	}
	for _, to := range tos {
		if _, _, ok := p.Tailnet.Machine(to); ok {
			t.Errorf("a path to %s", to)
		}
	}
	// A rule that leads only to a LAN isn't clean, and says why.
	r := check(t, b, "wildcard-sources").Rules
	if len(r) != 2 || r[0].Cause != "no-device" || r[0].Reason != "it leads to nas, behind a subnet router, and these checks try devices alone (#173)" {
		t.Errorf("rules %+v", r)
	}
	none, _ := startup(t)
	if m, b := matrixOf(t, Options{}, nil), planBaseline(t, none, Options{}); m.LANs || b.LANs {
		t.Errorf("with no LAN: %v, %v", m.LANs, b.LANs)
	}
}

// lanTests are a suite with no LAN in mind, in tailsuite's words and in the
// policy's own.
func lanTests(p *project.Project) []Test {
	var out []Test
	for _, to := range []string{"*", "0.0.0.0/0", "100.0.0.0/8", "tag:prod", "autogroup:member", "server"} {
		for _, probe := range [][]string{nil, {"tcp"}} {
			out = append(out, Test{Name: fmt.Sprintf("%s over %v", to, probe), From: "*", To: to, Port: 443, Expect: Deny, Source: SourceTests, Protocols: probe})
		}
		out = append(out, Test{Name: "ping " + to, From: "laptop", To: to, Expect: Allow, Source: SourceTests, Protocols: []string{"icmp"}})
	}
	for _, to := range []string{"*", "0.0.0.0/0", "100.0.0.0/8", "tag:router", "server"} {
		out = append(out, Test{Name: "log in to " + to, From: "laptop", To: to, Port: 22, SSH: "root", Expect: Deny, Source: SourceTests, Protocols: []string{"tcp"}},
			Test{Name: "port 22 of " + to, From: "laptop", To: to, Port: 22, Expect: Allow, Source: SourceTests})
	}
	return append(out, PolicyTests(p.Tailnet.Policy)...)
}

// Describing a LAN changes nothing of what isn't about it, whatever its
// machines are called and listen on: the suite loads, and each test between
// devices has the same paths, protocol, listeners, needs and labels as before.
// So does each path of the matrix and each check of the baseline pack.
func TestALANChangesNothingBetweenDevices(t *testing.T) {
	load := func(listen []project.Listen, lans bool) *project.Project {
		p := withPolicy(t, office(t), `{
			"tagOwners": {"tag:router": [], "tag:prod": []},
			"hosts": {"printer": "100.64.0.9"},
			"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}, {"src": ["alice@example.com"], "dst": ["printer"], "ip": ["tcp:443"]}, {"src": ["*"], "dst": ["printer"], "ip": ["tcp:443"]}],
			"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:router", "alice@example.com"], "users": ["root"]}],
			"tests": [{"src": "alice@example.com", "proto": "tcp", "accept": ["*:443", "printer:443", "100.0.0.0/8:443"]}, {"src": "printer", "proto": "tcp", "deny": ["guest:443", "*:443"]}],
			"sshTests": [{"src": "alice@example.com", "dst": ["tag:router", "tag:prod"], "accept": ["root"], "deny": ["ops"]}],
		}`)
		for name, d := range p.Lab.Devices {
			d.Listen = []project.Listen{{Proto: "tcp", Port: 443}}
			p.Lab.Devices[name] = d
			runsSSH(p, name)
		}
		i := slices.IndexFunc(p.Tailnet.Devices, func(d model.Device) bool { return d.Name == "server" })
		p.Tailnet.Devices[i].IPv4 = "100.64.0.9"
		for _, l := range p.Lab.LANs {
			for name, h := range l.Hosts {
				h.Listen = listen
				l.Hosts[name] = h
			}
		}
		if !lans {
			p.Lab.LANs, p.Tailnet.LANs = nil, nil
		}
		return p
	}
	plan := func(p *project.Project, e labEngine) (out []string) {
		planned, err := Build(p, lanTests(p), e.caps, e.low)
		if err != nil {
			t.Fatal(err)
		}
		for _, pt := range planned {
			pairs := 0
			for _, pp := range pt.Pairs {
				if pp.Through == nil {
					pairs++
					out = append(out, fmt.Sprintf("%s: %+v", pt.Name, pp))
				}
			}
			out = append(out, fmt.Sprintf("%s: %d pairs, %v %q %q %q %s", pt.Name, pairs, pt.Protocols, pt.AllLabels, pt.Cause, pt.Unknown, pt.Identity))
		}
		pack, _, err := SelectAll(planned, Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range BuildMatrix(p, e.caps, e.low, Options{}).Cells {
			out = append(out, fmt.Sprintf("cell %+v", c))
		}
		b := BuildBaseline(p, e.caps, e.low, planned, pack)
		for _, c := range b.Paths {
			out = append(out, fmt.Sprintf("path %+v", c))
		}
		for _, c := range b.Checks {
			for _, r := range c.Rules {
				if r.Reason == "it leads to scale, behind a subnet router, and these checks try devices alone (#173)" && len(r.Targets) > 0 {
					r.Cause, r.Reason = "", "" // said of the LAN, and only when no device settles it
				}
				out = append(out, fmt.Sprintf("%s %+v", c.Name, r))
			}
		}
		return out
	}
	for name, listen := range map[string][]project.Listen{
		"nothing": nil, "another port": {{Proto: "tcp", Port: 9100}}, "the same": {{Proto: "tcp", Port: 443}}, "over HTTP": {{Proto: "http", Port: 443}},
		"port 22": {{Proto: "tcp", Port: 22}}, "over UDP": {{Proto: "udp", Port: 443}}, "over both": {{Proto: "tcp", Port: 443}, {Proto: "udp", Port: 443}},
	} {
		p, bare := load(listen, true), load(nil, false)
		with, without := both(t, p), both(t, bare)
		for engineName := range with {
			got, want := plan(p, with[engineName]), plan(bare, without[engineName])
			if len(want) < 100 || !slices.Equal(got, want) {
				t.Errorf("machines that listen on %s, on %s: %d lines and %d with no LAN", name, engineName, len(got), len(want))
				for i := range min(len(got), len(want)) {
					if got[i] != want[i] {
						t.Errorf("got  %s\nwant %s", got[i], want[i])
						break
					}
				}
			}
		}
	}
}

// Only a test that names one machine asks for its listener. "*" and a range
// take in whatever is there: a machine that doesn't listen keeps its path, with
// nothing to probe, on an engine that builds routes and on one that doesn't.
func TestAMachinesListenerIsAskedForByNameAlone(t *testing.T) {
	p := office(t)
	h := p.Lab.LANs["office"].Hosts["nas"]
	h.Listen = append(h.Listen, project.Listen{Proto: "udp", Port: 9100})
	p.Lab.LANs["office"].Hosts["nas"] = h
	for name, e := range both(t, p) {
		for _, caps := range []engine.Capabilities{e.caps, building(e.caps)} {
			build := func(to string, port int, protocols ...string) ([]Planned, error) {
				return Build(p, []Test{{Name: "x", From: "laptop", To: to, Port: port, Expect: Deny, Source: SourceTests, Protocols: protocols}}, caps, e.low)
			}
			for _, to := range []string{"printer", "10.20.0.15", "10.20.0.15/32", "print-server"} {
				if _, err := build(to, 443); err == nil || !strings.Contains(err.Error(), "nothing listens on printer port 443 over TCP in the lab; add it to lab.yaml, such as `listen: [{ tcp: 443 }]` under lans.office.hosts.printer") {
					t.Errorf("%s: to %s: %v", name, to, err)
				}
			}
			for _, c := range []struct {
				to        string
				port      int
				given     []string
				protocols string
				missing   map[string]string // what each machine has no listener for
			}{
				{"10.0.0.0/8", 22, nil, "tcp", map[string]string{"nas": "tcp", "printer": "", "scale": "tcp"}},
				{"10.0.0.0/8", 5000, nil, "udp", map[string]string{"nas": "udp", "printer": "udp", "scale": ""}},
				{"10.0.0.0/8", 1, nil, "tcp", map[string]string{"nas": "tcp", "printer": "tcp", "scale": "tcp"}},
				// TCP on one and UDP on another, which may be another LAN's: about both.
				{"10.20.0.0/24", 9100, nil, "tcp udp", map[string]string{"nas": "tcp", "printer": "udp"}},
				{"10.20.0.0/24", 9100, []string{"tcp"}, "tcp", map[string]string{"nas": "tcp", "printer": ""}},
			} {
				planned, err := build(c.to, c.port, c.given...)
				if err != nil {
					t.Errorf("%s: %s: %v", name, c.to, err)
					continue
				}
				got := map[string]string{}
				for _, pp := range planned[0].Pairs {
					got[pp.To] = strings.Join(pp.NoListener, " ")
					if refused := caps.Support(engine.SubnetRoutes) == engine.Refused; (len(pp.Needs.Refused) > 0) != refused {
						t.Errorf("%s: %s: %+v", name, c.to, pp)
					}
				}
				if strings.Join(planned[0].Protocols, " ") != c.protocols || !maps.Equal(got, c.missing) {
					t.Errorf("%s: %s on %d is over %q, and no listener for %q; want %q, %q", name, c.to, c.port, planned[0].Protocols, got, c.protocols, c.missing)
				}
				if !slices.Contains(planned[0].AllLabels, "needs:subnet-routes") {
					t.Errorf("%s: a test of machines alone is labelled %q", name, planned[0].AllLabels)
				}
			}
		}
	}
}

// A machine behind a router runs no Tailscale, so there's no login on it to test.
// A test that names one says so, and not to give it ssh: true. "*" and a range
// keep its path, REFUSED or for the run to call UNKNOWN: a deny there would be the
// missing server's doing.
func TestNobodyLogsInToAMachine(t *testing.T) {
	const says = "printer is behind office-router and runs no Tailscale, so it has no Tailscale SSH server to log in to; name a device, or test who reaches its port 22, with no login"
	p := withPolicy(t, office(t), `{
		"tagOwners": {"tag:router": [], "tag:prod": []},
		"hosts": {"print-server": "10.20.0.15"},
		"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}],
		"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"]}],
	}`)
	var all []string
	for _, d := range p.Tailnet.Devices {
		all = append(all, d.Name)
	}
	runsSSH(p, all...)
	for name, e := range both(t, p) {
		for _, caps := range []engine.Capabilities{withoutSSH(e.caps), withSSH(e.caps), building(withSSH(e.caps))} {
			built := caps.Support(engine.SubnetRoutes) != engine.Refused
			for _, expect := range []string{Allow, Deny, Check} {
				tst := Test{Name: "x", From: "laptop", Port: 22, SSH: "root", Expect: expect, Source: SourceTests, Protocols: []string{"tcp"}}
				for _, to := range []string{"printer", "10.20.0.15", "print-server"} { // it listens on TCP 22
					tst.To, tst.Source = to, SourceTests
					if _, err := Build(p, []Test{tst}, caps, e.low); err == nil || !strings.Contains(err.Error(), says) {
						t.Errorf("%s: %s to %s: %v", name, expect, to, err)
					}
					tst.Source = SourcePolicy
					planned, err := Build(p, []Test{tst}, caps, e.low)
					if err != nil || planned[0].Cause != CauseNoSSHServer || planned[0].Unknown != says || len(planned[0].Pairs) != 0 {
						t.Errorf("%s: the policy's %s to %s: %+v, %v", name, expect, to, planned, err)
					}
				}
				tst.Source = SourceTests
				for to, want := range map[string][2]int{"*": {4, 3}, "10.0.0.0/8": {0, 3}, "10.20.0.0/24": {0, 2}} {
					tst.To = to
					planned, err := Build(p, []Test{tst}, caps, e.low)
					if err != nil {
						t.Errorf("%s: %s to %s: %v", name, expect, to, err)
						continue
					}
					devices, machines := 0, 0
					for _, pp := range planned[0].Pairs {
						if pp.Through == nil {
							devices++
							continue
						}
						machines++
						if pp.Probe != "" || pp.ProbeFor("tcp") != "" || len(pp.NoListener) > 0 {
							t.Errorf("%s: %s to %s would be probed: %+v", name, expect, to, pp)
						}
						if !built && !slices.Contains(refusedFor(pp.Needs), engine.SubnetRoutes) || built && caps.Support(engine.SSH) != engine.Refused && expect != Check && len(pp.Needs.Refused) > 0 {
							t.Errorf("%s: %s to %s: %q", name, expect, to, pp.Needs.Refused)
						}
						if len(pp.Needs.SSHRules) > 0 {
							t.Errorf("%s: an ssh rule lets somebody in to %s: %q", name, pp.To, pp.Needs.SSHRules)
						}
					}
					if got := [2]int{devices, machines}; got != want {
						t.Errorf("%s: %s to %s has %d devices and %d machines, want %d", name, expect, to, devices, machines, want)
					}
				}
			}
		}
	}
}

// A router can be an SSH server too: its own port 22 is a path between devices,
// whatever is behind it.
func TestARouterThatRunsSSH(t *testing.T) {
	p := withPolicy(t, office(t), `{
		"tagOwners": {"tag:router": []},
		"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}],
		"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:router"], "users": ["root"]}],
	}`)
	runsSSH(p, "office-router")
	e := both(t, p)[headscale.Name]
	tests := []Test{
		{Name: "login", From: "laptop", To: "office-router", Port: 22, SSH: "root", Expect: Allow, Source: SourceTests, Protocols: []string{"tcp"}},
		{Name: "port", From: "guest", To: "office-router", Port: 22, Expect: Allow, Source: SourceTests},
		{Name: "both", From: "laptop", To: "*", Port: 22, Expect: Allow, Source: SourceTests, Protocols: []string{"tcp"}},
	}
	for _, d := range []string{"guest", "server", "depot-router"} {
		listen(p, d, project.Listen{Proto: "tcp", Port: 22})
	}
	planned, err := Build(p, tests, withSSH(e.caps), e.low)
	if err != nil {
		t.Fatal(err)
	}
	for _, pt := range planned {
		for _, pp := range pt.Pairs {
			if len(pp.Needs.Refused) > 0 || pp.To == "office-router" && pp.Probe != "ssh" {
				t.Errorf("%s: %+v", pt.Name, pp)
			}
		}
	}
	if got := planned[0].Pairs[0].Needs.SSHRules; !slices.Equal(got, []string{"/ssh/0"}) {
		t.Errorf("the login's rules are %q", got)
	}
	from := map[string]bool{}
	for _, c := range BuildMatrix(p, withSSH(e.caps), e.low, Options{}).Cells {
		if c.To == "office-router" && c.Port == 22 && c.Probe == "ssh" && len(c.Needs.Refused) == 0 {
			from[c.From] = true
		}
		if _, ok := p.Lab.Devices[c.To]; !ok {
			t.Errorf("the matrix has the machine %s", c.To)
		}
	}
	if len(from) != len(p.Lab.Devices)-1 {
		t.Errorf("the matrix has office-router's port 22 from %v", from)
	}
	pack, err := BaselineTests()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range BuildBaseline(p, withSSH(e.caps), e.low, nil, pack).Paths {
		if c.To == "office-router" && c.Port == 22 {
			found = true
			if c.StandIn || c.Probe != "ssh" {
				t.Errorf("the baseline's path to the router: %+v", c)
			}
		}
	}
	if !found {
		t.Error("the baseline has no path to the router's port 22")
	}
}

// A machine and one of the policy's hosts with the same name and another
// address: a suite's test of that name could mean either. In the policy's own
// words it's the host, and only a host that's nothing in the lab leaves such a
// test unresolved.
func TestAMachineWithAHostsName(t *testing.T) {
	p := withPolicy(t, office(t), `{
		"hosts": {"printer": "10.30.4.9", "nas": "10.99.0.1"},
		"grants": [{"src": ["alice@example.com"], "dst": ["printer"], "ip": ["*"]}, {"src": ["*"], "dst": ["tag:prod"], "ip": ["*"]}],
		"tests": [{"src": "alice@example.com", "proto": "udp", "accept": ["printer:5000"]}, {"src": "alice@example.com", "proto": "tcp", "accept": ["nas:445"]}],
	}`)
	for name, e := range both(t, p) {
		planned, err := Build(p, PolicyTests(p.Tailnet.Policy), e.caps, e.low)
		if err != nil || len(planned) != 2 {
			t.Fatalf("%s: %+v, %v", name, planned, err)
		}
		if pt := planned[0]; len(pt.Pairs) != 1 || pt.Pairs[0].To != "scale" {
			t.Errorf("%s: the policy's printer is scale's address: %+v", name, pt)
		}
		if pt := planned[1]; pt.Cause != "unresolved" || pt.Identity != ResolveLANConflict || pt.Side != "to" ||
			pt.Unknown != "to nas: is both a machine on the LAN office and a host (10.99.0.1) whose address isn't the machine's" {
			t.Errorf("%s: %+v", name, pt)
		}
		if _, err := Build(p, []Test{{Name: "x", From: "laptop", To: "printer", Port: 9100, Expect: Allow, Source: SourceTests}}, e.caps, e.low); err == nil || !strings.Contains(err.Error(), "is both a machine on the LAN office and a host (10.30.4.9)") {
			t.Errorf("%s: a suite's test: %v", name, err)
		}
	}
}
