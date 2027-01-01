package suite

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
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

// asExit makes a device of the project an exit node, which tofu/ turns on or not.
func asExit(p *project.Project, name string, on bool) *project.Project {
	d := p.Lab.Devices[name]
	d.ExitNode = true
	p.Lab.Devices[name] = d
	for i := range p.Tailnet.Devices {
		if p.Tailnet.Devices[i].Name == name {
			p.Tailnet.Devices[i].ExitNode = true
			if on {
				p.Tailnet.Devices[i].Routes.Enabled = append(slices.Clone(p.Tailnet.Devices[i].Routes.Enabled), model.ExitRoute)
			}
		}
	}
	return p
}

const everyoneOut = `{"tagOwners": {"tag:prod": []}, "grants": [{"src": ["*"], "dst": ["autogroup:internet"], "ip": ["*"]}, {"src": ["*"], "dst": ["tag:prod"], "ip": ["*"]}]}`

// buildOne plans one test, which has to load.
func buildOne(t *testing.T, p *project.Project, tst Test, caps engine.Capabilities, low engine.Lowering) Planned {
	t.Helper()
	tst.Name = "x"
	planned, err := Build(p, []Test{tst}, caps, low)
	if err != nil {
		t.Fatalf("%+v: %v", tst, err)
	}
	return planned[0]
}

// Every form a rule's destination can take, against the internet. One that names
// some of its addresses can't be told, whatever the family, and is never said to
// name none.
func TestNamesOfTheInternet(t *testing.T) {
	f, err := policy.Parse([]byte(`{
		"hosts": {"site": "198.51.100.7", "office": "10.20.0.0/24", "all": "0.0.0.0/0", "range": "10.20.0.1-10.20.0.9", "bad": "nowhere", "none": null, "tag:host": "10.0.0.1", "Office": "10.21.0.0/24", "internet": "10.0.0.9"},
		"groups": {"group:eng": ["alice@example.com"], "group:null": null, "group:domain": ["user:*@example.com"]},
		"grants": []}`))
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(model.Tailnet{Policy: f,
		Users:   []model.User{{Login: "alice@example.com", Roles: []string{"owner"}}},
		Devices: []model.Device{{Name: "exit", Tags: []string{"tag:exit"}, ExitNode: true}, {Name: "laptop", User: "alice@example.com"}}})
	for want, ids := range map[Naming][]string{
		Names: {"*", "autogroup:internet"},
		NamesNot: {"tag:exit", "tag:none", "alice@example.com", "carol@example.com", "user:*@example.com", "group:eng", "group:synced@example.com",
			"autogroup:member", "autogroup:tagged", "autogroup:self", "autogroup:admin", "autogroup:owner",
			"10.0.0.0/8", "10.20.0.0/24", "10.20.0.5/24", "10.20.0.15", "172.16.0.0/12", "192.168.7.0/24", "100.64.0.0/10", "100.64.0.10", "fd7a:115c:a1e0::/48", "fd00:20::/64", "fc00::/7",
			"::1", "169.254.1.1", "fe80::/64", "10.20.0.1-10.20.0.9", "range", "internet"},
		MayName: {"", "0.0.0.0/0", "::/0", "0.0.0.0/1", "128.0.0.0/1", "198.51.100.0/24", "198.51.100.7", "198.51.100.7/32", "203.0.113.2", "192.0.2.77", "127.0.0.1", "127.0.0.0/8", "2001:db8::/32", "2000::/3", "2001:db8::1", "224.0.0.1", "0.0.0.0",
			"100.0.0.0/8", "192.0.0.0/8", "172.16.0.0/11", "10.0.0.0/7", "fc00::/6", // some of each
			"198.51.100.1-198.51.100.9", "10.255.255.255-11.0.0.0", "10.0.0.1-192.168.0.1", "10.0.0.9-10.0.0.1", "::ffff:10.0.0.1", "::ffff:203.0.113.2", "fe80::1%eth0",
			"site", "all", "bad", "none", "tag:host", "office", "Office", // the last two look alike
			"autogroup:Internet", "Autogroup:internet", "AUTOGROUP:INTERNET", "autogroup:internets", " autogroup:internet", "autogroup:internet ", "autogroup:internet:443", "Internet", "any", "**", "* ",
			"0.0.0.0/00", "0.0.0.0", "10.0.0.0/08", "10.0.0", "group:null", "group:missing", "group:domain", "group://partner/eng", "tag: exit", "tag:exit ", "alice@", "autogroup:shared", "autogroup:danger-all", "ipset:x", "svc:web", "appc:app"},
	} {
		for _, id := range ids {
			got := r.namesInternet(id, AsDestination)
			if got.Naming != want || (got.why == "") != (want != MayName) {
				t.Errorf("%q: %+v, want %d", id, got, want)
			}
		}
	}
	for _, d := range r.t.Devices { // it stays an error as a source
		if got := r.names(autogroupInternet, AsSource, d); got.Naming != MayName {
			t.Errorf("autogroup:internet as a source, for %s: %+v", d.Name, got)
		}
	}
}

// Where a misspelled autogroup doesn't refuse the run, it holds back only the paths of
// its own rule: guest's, by the rule beside it, stays open.
func TestAMisspelledInternetIsItsOwnRules(t *testing.T) {
	p := asExit(withPolicy(t, office(t), `{"grants": [{"src": ["alice@example.com"], "dst": ["autogroup:Internet"], "ip": ["*"]}, {"src": ["bob@example.com"], "dst": ["autogroup:internet"], "ip": ["*"]}]}`), "server", true)
	low, err := tailscale.Lower(p.Tailnet)
	if err != nil || low.Refused() {
		t.Fatal(err, low.Err())
	}
	pl := NewPlanner(p.Tailnet, building(tailscale.New(tailscale.Config{}).Capabilities()), low)
	if n := pl.Needs(Test{Port: 443}, Pair{From: "laptop", To: model.Internet}); len(n.Refused) == 0 || n.Cause() != CauseUnclearName {
		t.Errorf("laptop: %+v", n)
	}
	if n := pl.Needs(Test{Port: 443}, Pair{From: "guest", To: model.Internet}); len(n.Refused) > 0 || !slices.Contains(n.All, engine.GrantsACLs) {
		t.Errorf("the control, guest: %+v", n)
	}
}

// A path to the internet is planned for each device but the exit node. headscale's lab
// proves it. On Tailscale it's REFUSED, naming the issue that builds it, whether the
// exit node is on or not and whatever the policy says.
func TestExitNodesOnEachEngine(t *testing.T) {
	for _, src := range []string{everyoneOut, `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`, `{"tagOwners": {"tag:prod": []}, "grants": [{"src": ["*"], "dst": ["tag:prod"], "ip": ["*"]}]}`} {
		for _, on := range []bool{true, false} {
			p := asExit(withPolicy(t, office(t), src), "server", on)
			for name, e := range both(t, p) {
				refused := name == tailscale.Name
				for _, to := range []string{"internet", "autogroup:internet"} {
					for _, tst := range []Test{
						{From: "*", To: to, Port: 443, Expect: Allow, Source: SourceTests},
						{From: "*", To: to, Port: 443, Expect: Deny, Source: SourceTests, Protocols: []string{"udp"}},
						{From: "*", To: to, Expect: Deny, Source: SourceTests, Protocols: []string{"icmp"}},
					} {
						pt := buildOne(t, p, tst, e.caps, e.low)
						var from []string
						for _, pp := range pt.Pairs {
							from = append(from, pp.From)
							if pp.To != model.Internet || pp.Needs.OpenProvable == refused || slices.Contains(refusedFor(pp.Needs), engine.ExitNodes) != refused || (len(pp.Needs.Refused) > 0) != refused ||
								strings.Contains(strings.Join(pp.Needs.Refused, "; "), "the internet is behind the exit node server (#249") != refused {
								t.Errorf("%s: %+v", name, pp)
							}
							if (pp.NoRoute == "") != on || pp.Through == nil || !pp.Through.Internet || pp.Through.Router != "server" || pp.Through.LAN != "" || (pp.Through.Route == "0.0.0.0/0") != on {
								t.Errorf("%s, on %v: %+v by %+v", name, on, pp, pp.Through)
							}
							if pp.Probe == "" || len(pp.NoListener) > 0 {
								t.Errorf("%s: nothing would be sent: %+v", name, pp)
							}
						}
						if want := []string{"depot-router", "guest", "laptop", "office-router"}; !slices.Equal(from, want) {
							t.Errorf("%s: from %q, want %q", name, from, want)
						}
						if !slices.Contains(pt.AllLabels, "needs:exit-nodes") {
							t.Errorf("%s: labels %q", name, pt.AllLabels)
						}
					}
				}
			}
		}
	}
}

// With an engine that builds exit nodes, what's left to refuse is the policy's
// doing. So nothing but the capability holds the paths back above.
func TestWhichRulesOpenTheInternet(t *testing.T) {
	const beside = `{"src": ["bob@example.com"], "dst": ["autogroup:internet"], "ip": ["*"]}`
	to := func(dst string) *project.Project {
		return asExit(withPolicy(t, office(t), `{"tagOwners": {"tag:prod": []}, "grants": [{"src": ["alice@example.com"], "dst": [`+dst+`], "ip": ["*"]}, `+beside+`]}`), "server", true)
	}
	for dst, want := range map[string]string{
		`"autogroup:internet"`: "open", `"*"`: "open", `"tag:prod", "autogroup:internet"`: "open",
		`"tag:prod"`: "closed", `"alice@example.com"`: "closed", `"10.20.0.0/24"`: "closed",
		`"127.0.0.0/8"`: "unclear", `"198.51.100.0/24"`: "unclear", `"198.51.100.7"`: "unclear", `"0.0.0.0/0"`: "unclear", `"::/0"`: "unclear", `"2001:db8::/32"`: "unclear",
		`"autogroup:internet", "198.51.100.0/24"`: "open",
	} {
		p := to(dst)
		for name, e := range both(t, p) {
			pl := NewPlanner(p.Tailnet, building(e.caps), e.low)
			n := pl.Needs(Test{Port: 443}, Pair{From: "laptop", To: model.Internet})
			got := "closed"
			if slices.Contains(n.All, engine.GrantsACLs) {
				got = "open"
			}
			if len(n.Refused) > 0 {
				got = "refused"
				if n.Cause() == CauseUnclearName {
					got = "unclear"
				}
			}
			if got != want {
				t.Errorf("%s: %s: %s, want %s: %q", name, dst, got, want, n.Refused)
			}
			if n := pl.Needs(Test{Port: 443}, Pair{From: "guest", To: model.Internet}); len(n.Refused) > 0 || !slices.Contains(n.All, engine.GrantsACLs) {
				t.Errorf("%s: %s: the control, guest: %+v", name, dst, n)
			}
		}
	}

	// A misspelled autogroup refuses the whole run on headscale (0072), and only the
	// path on the other engine.
	p := to(`"autogroup:Internet"`)
	if low, err := headscale.Lower(p.Tailnet); err != nil || !low.Refused() {
		t.Errorf("headscale runs with a misspelled autogroup: %v", err)
	}
	low, err := tailscale.Lower(p.Tailnet)
	if err != nil || low.Refused() {
		t.Fatal(err, low.Err())
	}
	pl := NewPlanner(p.Tailnet, building(tailscale.New(tailscale.Config{}).Capabilities()), low)
	if n := pl.Needs(Test{Port: 443}, Pair{From: "laptop", To: model.Internet}); len(n.Refused) == 0 || n.Cause() != CauseUnclearName {
		t.Errorf("tailscale, with a misspelled autogroup: %+v", n)
	}
}

// A device uses one exit node at a time, and nothing says which of two.
func TestTwoExitNodesAreRefused(t *testing.T) {
	for _, on := range []bool{true, false} {
		p := asExit(asExit(withPolicy(t, office(t), everyoneOut), "server", on), "guest", true)
		for name, e := range both(t, p) {
			pt := buildOne(t, p, Test{From: "*", To: "internet", Port: 443, Expect: Deny, Source: SourceTests}, building(e.caps, engine.OverlappingRoutes), e.low)
			if len(pt.Pairs) != 3 { // one that's off can't use another either
				t.Errorf("%s: %+v", name, pt.Pairs)
			}
			for _, pp := range pt.Pairs {
				// An engine without exit nodes names both too.
				none := strings.Join(NewPlanner(p.Tailnet, nil, e.low).Needs(Test{Port: 443}, pp.Pair).Refused, "; ")
				if want := map[bool]string{true: "the internet is behind the exit nodes guest and server", false: "the internet is behind the exit node guest"}[on]; !strings.Contains(none, want) {
					t.Errorf("%s, both on %v: %q, want %q", name, on, none, want)
				}
				if got := slices.Contains(refusedFor(pp.Needs), engine.OverlappingRoutes); got != on || pp.Through.Router != "guest" || on && !strings.Contains(pp.Needs.Refused[0], "guest and server are each an exit node that's on") {
					t.Errorf("%s, both on %v: %+v", name, on, pp)
				}
			}
		}
	}
}

// Why nobody gets to the internet by an exit node that's off, and the line that
// turns it on. That's UNKNOWN on an engine with exit nodes, and never a deny.
func TestAnExitNodeThatIsOff(t *testing.T) {
	const line = "server is an exit node, and tofu/ doesn't turn on 0.0.0.0/0 for it, so nobody reaches the internet through it. Give server `routes = [\"0.0.0.0/0\", \"::/0\"]` in tofu/tailnet.auto.tfvars"
	for approvers, says := range map[string]string{
		`[]`:                         "",
		`["bob@example.com"]`:        "",
		`null`:                       ". tailsuite can't tell whether the policy's autoApprovers name server: exitNode is null",
		`["tag:prod"]`:               ". The policy's autoApprovers may have turned it on in production, and the lab goes by tofu/ alone",
		`["tag:Prod"]`:               ". tailsuite can't tell whether the policy's autoApprovers name server: exitNode has tag:Prod: it differs only in case",
		`["tag:x", "*", "tag:prod"]`: ". The policy's autoApprovers may have",
	} {
		p := asExit(withPolicy(t, office(t), `{"tagOwners": {"tag:prod": []}, "autoApprovers": {"exitNode": `+approvers+`}, "grants": []}`), "server", false)
		_, got := NewResolver(p.Tailnet).through(model.Internet)
		if rest, ok := strings.CutPrefix(got, line); !ok || (rest == "") != (says == "") || !strings.HasPrefix(rest, says) {
			t.Errorf("%s: %q, want %q", approvers, got, line+says)
		}
	}
	p := asExit(withPolicy(t, office(t), everyoneOut), "office-router", false)
	if _, got := NewResolver(p.Tailnet).through(model.Internet); !strings.Contains(got, `"0.0.0.0/0", "::/0", "10.20.0.0/24"]`) {
		t.Errorf("a router's own route isn't kept: %q", got)
	}
}

// What a test can and can't say about the internet.
func TestTestsOfTheInternet(t *testing.T) {
	src := `{"hosts": {"site": "198.51.100.7"}, "tagOwners": {"tag:prod": []}, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}],
		"tests": [{"src": "alice@example.com", "proto": "tcp", "accept": ["autogroup:internet:443"]}, {"src": "alice@example.com", "proto": "tcp", "deny": ["internet:443"]}]}`
	bare, p := withPolicy(t, office(t), src), asExit(withPolicy(t, office(t), src), "server", true)
	e := both(t, p)[headscale.Name]
	for _, c := range []struct {
		p             *project.Project
		from, to, ssh string
		want          string // of the problem
		cause, kind   string // the same in the policy's own words
	}{
		{bare, "laptop", "internet", "", "to internet: is behind an exit node, and lab.yaml has none. Write `exit_node: true` under the device that is one", "", ""},
		{bare, "laptop", "autogroup:internet", "", "to autogroup:internet: is behind an exit node, and lab.yaml has none", "unresolved", ResolveUnbuildable},
		{bare, "laptop", "198.51.100.7", "", "matches no device in the lab", "unresolved", ResolveNoDevice},
		{p, "internet", "server", "", "from internet: is only ever a destination", "", ""},
		{p, "autogroup:internet", "server", "", "from autogroup:internet: is only ever a destination", "unresolved", ResolveUnbuildable},
		{p, "server", "internet", "", "server is an exit node, so what it sends to the internet never goes through the tailnet", "", ""},
		{p, "tag:prod", "autogroup:internet", "", "server is an exit node", CauseOwnExit, ""},
		{p, "laptop", "198.51.100.7", "", "names no device for sure, and tailsuite can't tell whether that's internet: it has only some of the internet's addresses", "unresolved", ResolveUnclear},
		{p, "laptop", "site", "", "can't tell whether that's internet: the policy's hosts say it's \"198.51.100.7\"", "unresolved", ResolveUnclear},
		{p, "laptop", "10.99.0.1", "", "matches no device in the lab", "unresolved", ResolveNoDevice},
		{p, "laptop", "autogroup:internet", "root", "the internet is behind server, and no Tailscale SSH server is there to log in to", CauseNoSSHServer, ""},
	} {
		tst := Test{Name: "x", From: c.from, To: c.to, SSH: c.ssh, Port: 22, Expect: Deny, Source: SourceTests, Protocols: []string{"tcp"}}
		if _, err := Build(c.p, []Test{tst}, building(e.caps), e.low); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s to %s: %v, want %q", c.from, c.to, err, c.want)
		}
		if c.cause == "" {
			continue
		}
		tst.Source = SourcePolicy
		if pt := buildOne(t, c.p, tst, building(e.caps), e.low); !strings.Contains(pt.Unknown, c.want) || pt.Cause != c.cause || pt.Identity != c.kind || len(pt.Pairs) > 0 {
			t.Errorf("the policy's %s to %s: %+v", c.from, c.to, pt)
		}
	}
	// The policy's own tests: autogroup:internet is the internet there, and the name
	// that only tailsuite gives it isn't.
	planned, err := Build(p, PolicyTests(p.Tailnet.Policy), building(e.caps), e.low)
	if err != nil || len(planned) != 2 || len(planned[0].Pairs) != 1 || planned[0].Pairs[0].To != model.Internet || len(planned[0].Pairs[0].Needs.Refused) > 0 ||
		planned[1].Identity != ResolveUnknownIdentity || len(planned[1].Pairs) > 0 {
		t.Errorf("the policy's own tests: %+v, %v", planned, err)
	}
	// A host with the internet's name could be either, except in the policy's words.
	p = asExit(withPolicy(t, office(t), `{"hosts": {"internet": "10.20.0.15"}, "grants": [], "tests": [{"src": "alice@example.com", "proto": "tcp", "accept": ["internet:9100"]}]}`), "server", true)
	e = both(t, p)[headscale.Name]
	if _, err := Build(p, []Test{{Name: "x", From: "laptop", To: "internet", Port: 443, Expect: Allow, Source: SourceTests}}, e.caps, e.low); err == nil || !strings.Contains(err.Error(), "is both the internet and a host (10.20.0.15) in the policy. Write autogroup:internet") {
		t.Errorf("a host called internet: %v", err)
	}
	if planned, err := Build(p, PolicyTests(p.Tailnet.Policy), e.caps, e.low); err != nil || len(planned[0].Pairs) != 1 || planned[0].Pairs[0].To != "printer" {
		t.Errorf("the policy's host called internet: %+v, %v", planned, err)
	}
	bare = withPolicy(t, office(t), `{"hosts": {"internet": "10.20.0.15"}, "grants": []}`)
	if pt := buildOne(t, bare, Test{From: "laptop", To: "internet", Port: 9100, Expect: Deny, Source: SourceTests}, e.caps, e.low); len(pt.Pairs) != 1 || pt.Pairs[0].To != "printer" {
		t.Errorf("a host called internet, with no exit node: %+v", pt)
	}
	// What's probed is the test's own to say.
	p = asExit(withPolicy(t, office(t), everyoneOut), "server", true)
	for _, c := range []struct {
		tst  Test
		want string
	}{
		{Test{Port: 443}, "tcp"}, {Test{Port: 80, Probe: "http", Protocols: []string{"tcp"}}, "http"}, {Test{Port: 53, Probe: "udp", Protocols: []string{"udp"}}, "udp"},
		{Test{Protocols: []string{"icmp"}}, "icmp"}, {Test{Port: 1, Protocols: []string{"132", "udp"}}, "udp"}, {Test{Port: 1, Protocols: []string{"132"}}, ""},
	} {
		c.tst.From, c.tst.To, c.tst.Expect, c.tst.Source = "laptop", "internet", Allow, SourceTests
		if pt := buildOne(t, p, c.tst, e.caps, e.low); len(pt.Pairs) != 1 || pt.Pairs[0].Probe != c.want {
			t.Errorf("%+v is probed as %+v, want %q", c.tst, pt.Pairs, c.want)
		}
	}
}

// An exit node changes nothing between devices, nor of a LAN: the suite loads, and
// each test has the paths, the protocol, the labels and the needs that it had, and
// one more path where "*" takes the internet in. The lab that's built is the same.
func TestAnExitNodeChangesNothingElse(t *testing.T) {
	load := func(exit bool) *project.Project {
		p := withPolicy(t, office(t), `{
			"tagOwners": {"tag:router": [], "tag:prod": []},
			"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}, {"src": ["alice@example.com"], "dst": ["autogroup:internet", "198.51.100.0/24"], "ip": ["tcp:443"]}, {"src": ["*"], "dst": ["0.0.0.0/0"], "ip": ["*"]}],
			"tests": [{"src": "alice@example.com", "proto": "tcp", "accept": ["*:443", "100.0.0.0/8:443", "tag:prod:443"]}],
		}`)
		for name, d := range p.Lab.Devices {
			d.Listen = []project.Listen{{Proto: "tcp", Port: 443}}
			p.Lab.Devices[name] = d
			runsSSH(p, name)
		}
		if exit {
			asExit(p, "office-router", true)
		}
		return p
	}
	with, bare := load(true), load(false)
	plan, without := engine.PlanEveryDevice(with.Tailnet), engine.PlanEveryDevice(bare.Tailnet)
	for i, d := range plan.Devices { // tofu/ may list the exit routes of any device
		plan.Devices[i].Routes.Enabled = slices.DeleteFunc(slices.Clone(d.Routes.Enabled), func(r netip.Prefix) bool { return r == model.ExitRoute })
	}
	if !reflect.DeepEqual(plan, without) {
		t.Errorf("the lab's plan is %+v, and without the exit node %+v", plan, without)
	}
	lines := func(p *project.Project, e labEngine) (out []string, internet int) {
		planned, err := Build(p, lanTests(p), e.caps, e.low)
		if err != nil {
			t.Fatal(err)
		}
		for _, pt := range planned {
			for _, pp := range pt.Pairs {
				if pp.To == model.Internet {
					internet++
					continue
				}
				by, _ := json.Marshal(pp.Through)
				pp.Through = nil
				out = append(out, fmt.Sprintf("%s: %+v %s", pt.Name, pp, by))
			}
			out = append(out, fmt.Sprintf("%s: %v %q %q %q", pt.Name, pt.Protocols, pt.AllLabels, pt.Cause, pt.Unknown))
		}
		pack, _, err := SelectAll(planned, Options{})
		if err != nil {
			t.Fatal(err)
		}
		b := BuildBaseline(p, e.caps, e.low, planned, pack)
		return append(out, fmt.Sprintf("%+v", BuildMatrix(p, e.caps, e.low, Options{}).Cells), fmt.Sprintf("%+v", b.Paths)), internet
	}
	eWith, eBare := both(t, with), both(t, bare)
	for name := range eWith {
		got, internet := lines(with, eWith[name])
		want, none := lines(bare, eBare[name])
		if internet == 0 || none != 0 || len(want) < 50 {
			t.Errorf("%s: %d paths to the internet, and %d with no exit node, of %d lines", name, internet, none, len(want))
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %d lines, and %d without the exit node", name, len(got), len(want))
			for i := range min(len(got), len(want)) {
				if got[i] != want[i] {
					t.Errorf("got  %.600s\nwant %.600s", got[i], want[i])
					break
				}
			}
		}
	}
}

// "*" takes the internet in, and a range that covers it may. So neither test can
// pass as if the internet had been tried.
func TestEveryDestinationHasTheInternet(t *testing.T) {
	p := asExit(withPolicy(t, office(t), everyoneOut), "server", true)
	i := slices.IndexFunc(p.Tailnet.LANs, func(l model.LAN) bool { return l.Name == "depot" })
	p.Tailnet.LANs[i].Range, p.Tailnet.LANs[i].Machines[0].IP = netip.MustParsePrefix("203.0.113.0/24"), netip.MustParseAddr("203.0.113.9")
	e := both(t, p)[headscale.Name]
	for to, want := range map[string]string{"*": "sure", "0.0.0.0/0": "unclear", "200.0.0.0/6": "unclear", "203.0.113.9": "", "203.0.113.0/24": "", "10.0.0.0/8": "", "tag:prod": "", "autogroup:member": ""} {
		pt := buildOne(t, p, Test{From: "laptop", To: to, Port: 1, Expect: Deny, Source: SourcePolicy, Protocols: []string{"132"}}, building(e.caps), e.low)
		got := ""
		for _, pp := range pt.Pairs {
			if pp.To == model.Internet {
				got = "sure"
				if slices.Contains(refusedFor(pp.Needs), UnclearName) {
					got = "unclear"
				}
			}
		}
		if got != want || len(pt.Pairs) == 0 {
			t.Errorf("%s: %q, want %q: %+v", to, got, want, pt)
		}
	}
}

// A "*" rule that leads to the internet isn't clean, and says why.
func TestWildcardRuleToTheInternet(t *testing.T) {
	for dst, want := range map[string]string{
		"autogroup:internet": "it leads to the internet, behind an exit node, and these checks try devices alone (#173)",
		"198.51.100.0/24":    "its destination 198.51.100.0/24: names no device for sure, and tailsuite can't tell whether that's internet",
	} {
		p := asExit(withPolicy(t, office(t), `{"groups": {"group:office": ["alice@example.com"]}, "grants": [{"src": ["*"], "dst": ["`+dst+`"], "ip": ["*"]}]}`), "server", true)
		r := check(t, planBaseline(t, p, Options{}), "wildcard-sources").Rules
		if len(r) != 1 || r[0].Cause != "no-device" || !strings.HasPrefix(r[0].Reason, want) || len(r[0].Targets) > 0 {
			t.Errorf("%s: %+v", dst, r)
		}
	}
}
