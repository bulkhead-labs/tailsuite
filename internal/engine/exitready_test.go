package engine

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// publicIPv4 is every public IPv4 address, as a rule may list them: without the
// private ranges, Tailscale's own and the link-local one. theInternet is what headscale
// 0.29.6 makes of autogroup:internet, which has IPv6's too.
var (
	publicIPv4  = strings.Fields("0.0.0.0/5 8.0.0.0/7 11.0.0.0/8 12.0.0.0/6 16.0.0.0/4 32.0.0.0/3 64.0.0.0/3 96.0.0.0/6 100.0.0.0/10 100.128.0.0/9 101.0.0.0/8 102.0.0.0/7 104.0.0.0/5 112.0.0.0/4 128.0.0.0/3 160.0.0.0/5 168.0.0.0/8 169.0.0.0/9 169.128.0.0/10 169.192.0.0/11 169.224.0.0/12 169.240.0.0/13 169.248.0.0/14 169.252.0.0/15 169.255.0.0/16 170.0.0.0/7 172.0.0.0/12 172.32.0.0/11 172.64.0.0/10 172.128.0.0/9 173.0.0.0/8 174.0.0.0/7 176.0.0.0/4 192.0.0.0/9 192.128.0.0/11 192.160.0.0/13 192.169.0.0/16 192.170.0.0/15 192.172.0.0/14 192.176.0.0/12 192.192.0.0/10 193.0.0.0/8 194.0.0.0/7 196.0.0.0/6 200.0.0.0/5 208.0.0.0/4 224.0.0.0/3")
	theInternet = append(slices.Clone(publicIPv4), "2000::/3")
)

// but is a list without one of its entries.
func but(list []string, one string) []string {
	return slices.DeleteFunc(slices.Clone(list), func(s string) bool { return s == one })
}

func to(src string, dsts ...string) FilterRule {
	r := FilterRule{SrcIPs: []string{src}}
	for _, d := range dsts {
		r.DstPorts = append(r.DstPorts, DstPort{IP: d, Ports: PortRange{443, 443}})
	}
	return r
}

// A plan's networks end with its stand-in's, and no plan has one with a real address.
func TestPlanNetworks(t *testing.T) {
	in := standIn(t)
	plan := LabPlan{Devices: []PlanDevice{{Name: "exit-1"}}, LANs: []model.LAN{aLAN("office", "office-router", "10.20.0.0/24", "printer=10.20.0.15")}}
	if got, err := plan.Networks(); err != nil || len(got) != 1 || plan.ExitNodeOn() {
		t.Errorf("without a stand-in: %+v, %v", got, err)
	}
	plan.Internet = &in
	got, err := plan.Networks()
	if err != nil || len(got) != 2 || !got[1].internet || got[1].Range != in.Range || got[1].RouterIP != in.RouterIP {
		t.Errorf("with one: %+v, %v", got, err)
	}
	for routes, on := range map[string]bool{"": false, "::/0": false, "10.0.0.0/8": false, "0.0.0.0/0": true, "0.0.0.0/0 ::/0": true} {
		plan.Devices[0].Routes.Enabled = prefixes(strings.Fields(routes)...)
		if plan.ExitNodeOn() != on {
			t.Errorf("with %q in tofu/ it's on: %v", routes, !on)
		}
	}
	plan.Internet = &LAN{LAN: model.LAN{Router: "exit-1", Range: netip.MustParsePrefix("9.9.9.0/28")}}
	if got, err := plan.Networks(); err == nil {
		t.Errorf("a stand-in at a real address: %+v", got)
	}
}

// The stand-in is found apart from the LANs' machines, and only at the plan's address.
func TestStandInNode(t *testing.T) {
	plan := append(twoLANs(t), standIn(t))
	at := func(ip string) sandbox.Node {
		return sandbox.Node{Name: model.Internet, Role: sandbox.RoleMachine, Addrs: map[string]netip.Addr{"internet": netip.MustParseAddr(ip)}}
	}
	machines := []sandbox.Node{{Name: "camera", Role: sandbox.RoleMachine}, {Name: "printer", Role: sandbox.RoleMachine}}
	nodes := append(slices.Clone(machines), at("198.51.100.2"))
	in, ok, err := StandInNode(plan, nodes)
	if err != nil || !ok || in.Name != model.Internet || in.IPv4.String() != "198.51.100.2" || in.Router != "exit-1" || in.RouterIP.String() != "198.51.100.14" || in.LAN != "" || in.Range.String() != "198.51.100.0/28" || in.Sandbox.Name != model.Internet {
		t.Errorf("%+v, %v, %v", in, ok, err)
	}
	if got, err := LANNodes(plan, nodes); err != nil || len(got) != 2 {
		t.Errorf("the machines: %+v, %v", got, err)
	}
	if _, ok, err := StandInNode(twoLANs(t), machines); ok || err != nil {
		t.Errorf("a plan without one: %v, %v", ok, err)
	}
	if _, err := LANNodes(twoLANs(t), nodes); err == nil || !strings.Contains(err.Error(), "has a machine internet the plan doesn't") {
		t.Errorf("one that the plan doesn't have: %v", err)
	}
	for want, nodes := range map[string][]sandbox.Node{
		"the lab has no stand-in for the internet":      machines,
		"is at 203.0.113.2, and the plan has it at 198": {at("203.0.113.2")},
	} {
		if _, _, err := StandInNode(plan, nodes); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
}

// Each reversed marker is from a machine to its router, beside the ones that the
// policy has.
func TestWithReversedMarkers(t *testing.T) {
	src := []byte(`{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`)
	router := netip.MustParseAddr("100.64.0.3")
	served := []Served{{LANNode: LANNode{IPv4: netip.MustParseAddr("10.20.0.15")}}}
	out, ops, err := WithReversedMarkers(src, 41001, served, router)
	if err != nil {
		t.Fatal(err)
	}
	f, err := policy.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if g := f.Policy.Grants; len(g) != 2 || len(ops) != 1 || ops[0].Note != reversedMarkerNote || g[1].Src[0] != "10.20.0.15" || g[1].Dst[0] != "100.64.0.3" || g[1].IP[0] != "tcp:41001" {
		t.Errorf("%+v, by %+v", g, ops)
	}
	if out, ops, err := WithReversedMarkers(src, 41001, nil, router); err != nil || string(out) != string(src) || len(ops) != 0 {
		t.Errorf("with no machine: %s, %+v, %v", out, ops, err)
	}
	if _, _, err := WithReversedMarkers([]byte(`{}`), 41001, served, router); err == nil {
		t.Error("markers in a policy without one of its own")
	}
	// The stand-in's own marker says what it's for.
	_, ops, err = WithMachineMarkers(src, 41001, []Served{{LANNode: LANNode{IPv4: netip.MustParseAddr("198.51.100.2")}, Route: model.ExitRoute}})
	if err != nil || len(ops) != 1 || ops[0].Note != standInMarkerNote {
		t.Errorf("the stand-in's: %+v, %v", ops, err)
	}
}

// An exit node's filter has everybody's rules. The wait takes from it only whom the
// exit node has to know: those let in to itself, to a machine behind it, or to the
// internet as a whole.
func TestWaitForAnExitNodesPeers(t *testing.T) {
	const laptop, exit = "100.64.0.1", "100.64.0.3"
	marker := FilterRule{SrcIPs: []string{"192.0.2.77"}, DstPorts: []DstPort{{IP: "*", Ports: PortRange{41000, 41000}}}, IPProto: []int{6}}
	behind := func(ip, route string) Served {
		return Served{LANNode: LANNode{Name: ip, IPv4: netip.MustParseAddr(ip), Router: "exit-1"}, Route: netip.MustParsePrefix(route)}
	}
	served := []Served{behind("10.20.0.15", "10.20.0.0/24"), behind("198.51.100.2", "0.0.0.0/0")}
	nodes := []Node{{Name: "laptop"}, {Name: "exit-1"}}
	for name, c := range map[string]struct {
		rule  FilterRule
		off   bool
		peers bool
	}{
		"to itself":                           {rule: to(laptop, exit), peers: true},
		"to everything":                       {rule: to(laptop, "*"), peers: true},
		"to a machine behind it":              {rule: to(laptop, "10.0.0.0/8"), peers: true},
		"to the internet":                     {rule: to(laptop, theInternet...), peers: true},
		"to somebody else's device":           {rule: to(laptop, "100.64.0.9")},
		"to one's own, by autogroup:self":     {rule: to(laptop, laptop, "100.64.0.8")},
		"to another router's LAN":             {rule: to(laptop, "10.30.0.0/24")},
		"to a range with the stand-in in":     {rule: to(laptop, "198.51.100.0/24")},
		"to half of the internet":             {rule: to(laptop, "128.0.0.0/1")},
		"to both halves of IPv4":              {rule: to(laptop, "128.0.0.0/1", "0.0.0.0-127.255.255.255"), peers: true},
		"to all of IPv4":                      {rule: to(laptop, "0.0.0.0/0"), peers: true},
		"to all of IPv6 alone":                {rule: to(laptop, "::/0")}, // headscale makes them peers, and the stand-in has no IPv6
		"to every public IPv4 address":        {rule: to(laptop, publicIPv4...)},
		"to those, less 8.0.0.0/7":            {rule: to(laptop, but(publicIPv4, "8.0.0.0/7")...)},
		"to the internet, less 8.0.0.0/7":     {rule: to(laptop, but(theInternet, "8.0.0.0/7")...)},
		"to the internet, less some IPv6":     {rule: to(laptop, append(slices.Clone(publicIPv4), "2000::/4")...)},
		"to the internet and more":            {rule: to(laptop, append([]string{"100.64.0.9", "fd00::/8"}, theInternet...)...), peers: true},
		"from nobody here":                    {rule: to("100.64.0.9", "*")},
		"to somebody else's, by a router":     {rule: to(laptop, "100.64.0.9"), off: true, peers: true}, // no such rule reaches it there
		"to a destination that can't be read": {rule: to(laptop, "nowhere"), peers: true},
	} {
		self := func(ip string, rules ...FilterRule) Netmap {
			return Netmap{Self: []netip.Addr{netip.MustParseAddr(ip)}, SelfHomeDERP: 999, Filter: Filter{Rules: append(rules, marker)}}
		}
		nm := []Netmap{self(laptop), self(exit, c.rule)}
		if !c.off {
			nm[1].Routes = prefixes("0.0.0.0/0", "::/0")
		}
		got := missingPeer(nodes, nm, served)
		if (got != nil) != c.peers {
			t.Errorf("a rule %s: they have to be peers: %v, want %v", name, got != nil, c.peers)
		}
	}
}

// Whom the exit node's filter lets in to the internet has its route in the map, and
// sends the stand-in's address into the tunnel, before anything is probed.
func TestWaitForTheWayToTheInternet(t *testing.T) {
	addr := netip.MustParseAddr
	marker := FilterRule{SrcIPs: []string{"192.0.2.77"}, DstPorts: []DstPort{{IP: "*", Ports: PortRange{41000, 41000}}}, IPProto: []int{6}}
	nodes := []Node{{Name: "laptop"}, {Name: "exit-1"}}
	served := []Served{{LANNode: LANNode{Name: "internet", IPv4: addr("198.51.100.2"), Router: "exit-1"}, Route: model.ExitRoute}}
	for name, c := range map[string]struct {
		dst     []string
		offered []netip.Prefix
		unsent  bool
		says    string
	}{
		"all there":                    {dst: theInternet, offered: prefixes("0.0.0.0/0", "::/0")},
		"no route in its map":          {dst: theInternet, says: "node laptop: it doesn't have exit-1's route to 0.0.0.0/0 yet"},
		"its kernel sends it nowhere":  {dst: theInternet, offered: prefixes("0.0.0.0/0"), unsent: true, says: "node laptop: it doesn't send 198.51.100.2 to exit-1 yet"},
		"every public IPv4 address":    {dst: publicIPv4, unsent: true},
		"only a range with it in":      {dst: []string{"198.51.100.0/24"}, unsent: true},
		"only somebody else's address": {dst: []string{"100.64.0.9"}, unsent: true},
	} {
		nm := []Netmap{
			{Self: []netip.Addr{addr("100.64.0.1")}, SelfHomeDERP: 1, Filter: Filter{Rules: []FilterRule{marker}}, Peers: []Peer{{Addrs: []netip.Addr{addr("100.64.0.3")}, Online: true, HomeDERP: 1, Routes: c.offered}}},
			{Self: []netip.Addr{addr("100.64.0.3")}, SelfHomeDERP: 1, Routes: prefixes("0.0.0.0/0", "::/0"), Filter: Filter{Rules: []FilterRule{marker, to("100.64.0.1", c.dst...)}}, Peers: []Peer{{Addrs: []netip.Addr{addr("100.64.0.1")}, Online: true, HomeDERP: 1}}},
		}
		err := WaitRoutes(context.Background(), nodes, func(_ context.Context, i int) (Netmap, error) { return nm[i], nil }, 41000,
			func(Netmap, Served) string { return "" }, Wait{Bound: 20 * time.Millisecond, Poll: 5 * time.Millisecond}, served,
			func(_ context.Context, _ Node, to []netip.Addr) (netip.Addr, error) {
				if c.unsent {
					return to[0], nil
				}
				return netip.Addr{}, nil
			})
		if (err == nil) != (c.says == "") || err != nil && (!errors.Is(err, ErrNotReady) || !strings.Contains(err.Error(), c.says)) {
			t.Errorf("%s: %v, want %q", name, err, c.says)
		}
	}
}
