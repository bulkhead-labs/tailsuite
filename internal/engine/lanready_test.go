package engine

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

func rule(src, dst string, first, last uint16, protos ...int) FilterRule {
	return FilterRule{SrcIPs: []string{src}, IPProto: protos, DstPorts: []DstPort{{IP: dst, Ports: PortRange{First: first, Last: last}}}}
}

// A filter admits a source to one port of one address, and what it can't read
// counts as a yes.
func TestAdmits(t *testing.T) {
	laptop, printer := netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("10.20.0.15")
	for name, c := range map[string]struct {
		r                  FilterRule
		tcp, udp, anything bool // TCP or UDP 9100, and any protocol on any port
	}{
		"its address":             {rule("100.64.0.1", "10.20.0.15/32", 9100, 9100), true, true, true},
		"its LAN":                 {rule("100.64.0.0/10", "10.20.0.0/24", 9000, 9200), true, true, true},
		"everything":              {rule("*", "*", 0, 65535), true, true, true},
		"TCP alone":               {rule("*", "10.20.0.15", 9100, 9100, 6), true, false, true},
		"a protocol of its own":   {rule("*", "10.20.0.15", 0, 65535, 47), false, false, true},
		"another port":            {rule("*", "10.20.0.15", 22, 22), false, false, true},
		"the router's own":        {rule("*", "100.64.0.3/32", 9100, 9100), false, false, false},
		"its neighbour":           {rule("*", "10.20.0.16/32", 0, 65535), false, false, false},
		"part of the LAN":         {rule("*", "10.20.0.0/29", 0, 65535), false, false, false},
		"another source":          {rule("100.64.0.2", "10.20.0.0/24", 0, 65535), false, false, false},
		"an unreadable source":    {rule("cap:example.com/x", "10.20.0.0/24", 9100, 9100), true, true, true},
		"an unreadable address":   {rule("100.64.0.1", "something-new", 9100, 9100), true, true, true},
		"an IPv6 range beside it": {rule("*", "2001:db8::/32", 0, 65535), false, false, false},
	} {
		f := Filter{Rules: []FilterRule{rule("192.0.2.77", "*", 41000, 41000, 6), c.r}}
		if tcp, udp, anything := f.Admits(laptop, 6, 9100, printer), f.Admits(laptop, 17, 9100, printer), f.Admits(laptop, 0, 0, printer); tcp != c.tcp || udp != c.udp || anything != c.anything {
			t.Errorf("%s: TCP %v, UDP %v, anything %v, want %+v", name, tcp, udp, anything, c)
		}
	}
}

// A machine's marker is a rule from the markers' source, for its address and port
// alone. Whatever else has them in it was there for another reason.
func TestHasMachineMarker(t *testing.T) {
	const port = 41001
	for name, c := range map[string]struct {
		r    FilterRule
		want bool
	}{
		"its own":              {rule(MarkerSource, "10.20.0.15/32", port, port, 6), true},
		"without a length":     {rule(MarkerSource, "10.20.0.15", port, port, 6), true},
		"another machine's":    {rule(MarkerSource, "10.20.0.16/32", port, port, 6), false},
		"an earlier one":       {rule(MarkerSource, "10.20.0.15/32", port+1, port+1, 6), false},
		"for its LAN":          {rule(MarkerSource, "10.20.0.0/24", port, port, 6), false},
		"for everything":       {rule(MarkerSource, "*", port, port, 6), false},
		"from a device":        {rule("100.64.0.1", "10.20.0.15/32", port, port, 6), false},
		"from anyone":          {rule("*", "10.20.0.15/32", port, port, 6), false},
		"for a range of ports": {rule(MarkerSource, "10.20.0.15/32", 0, 65535, 6), false},
		"over UDP":             {rule(MarkerSource, "10.20.0.15/32", port, port, 17), false},
	} {
		if got := (Filter{Rules: []FilterRule{c.r}}).HasMachineMarker(port, netip.MustParseAddr("10.20.0.15")); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// A peer's routes are what a node sends it besides what's for the peer itself.
func TestPeerRoutes(t *testing.T) {
	nm, err := ParseNetmap([]byte(`{"SelfNode": {"Addresses": ["100.64.0.1/32"]}, "Peers": [
		{"Addresses": ["100.64.0.2/32", "fd7a:115c:a1e0::2/128"], "AllowedIPs": ["100.64.0.2/32", "10.20.0.0/24", "fd7a:115c:a1e0::2/128", "10.30.0.9/32", "0.0.0.0/0"]},
		{"Addresses": ["100.64.0.3/32"], "AllowedIPs": ["100.64.0.3/32"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range nm.Peers[0].Routes {
		got = append(got, r.String())
	}
	if !slices.Equal(got, []string{"10.20.0.0/24", "10.30.0.9/32", "0.0.0.0/0"}) || nm.Peers[1].Routes != nil {
		t.Errorf("%q, and %v for one without", got, nm.Peers[1].Routes)
	}
	if _, err := ParseNetmap([]byte(`{"Peers": [{"AllowedIPs": ["10.20.0.0"]}]}`)); err == nil {
		t.Error("a route nobody can read is taken for none")
	}
}

// A machine is served by the narrowest route to it that's on, and only where no
// other device has one: then nobody can say whose filter decides.
func TestServed(t *testing.T) {
	prefixes := func(ss string) (out []netip.Prefix) {
		for _, s := range strings.Fields(ss) {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	machines := []LANNode{{Name: "printer", IPv4: netip.MustParseAddr("10.20.0.15"), Router: "office-router"}, {Name: "far", IPv4: netip.MustParseAddr("10.20.0.200"), Router: "office-router"}}
	for name, c := range map[string]struct {
		office, annex string // what each router has on
		want          string
	}{
		"no route":                {"", "", ""},
		"the LAN":                 {"10.20.0.0/24", "", "printer by 10.20.0.0/24, far by 10.20.0.0/24"},
		"one inside another":      {"10.0.0.0/8 10.20.0.0/25", "", "printer by 10.20.0.0/25, far by 10.0.0.0/8"},
		"part of the LAN":         {"10.20.0.0/25", "", "printer by 10.20.0.0/25"},
		"another router's too":    {"10.20.0.0/24", "10.20.0.0/25", "far by 10.20.0.0/24"},
		"another router's, wider": {"10.20.0.0/24", "10.0.0.0/8", ""},
		"another router's alone":  {"", "10.20.0.0/24", ""},
	} {
		on := func(name, routes string) PlanDevice {
			return PlanDevice{Name: name, Routes: model.Routes{Advertised: prefixes("10.0.0.0/8 10.20.0.0/24 10.20.0.0/25"), Enabled: prefixes(routes)}}
		}
		var got []string
		for _, s := range (LabPlan{Devices: []PlanDevice{on("office-router", c.office), on("annex-router", c.annex)}}).Served(machines) {
			got = append(got, s.Name+" by "+s.Route.String())
		}
		if strings.Join(got, ", ") != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// Each machine's marker is a grant of its own, after the policy's, and the applied
// policy says what it's for.
func TestWithMachineMarkers(t *testing.T) {
	src := []byte(`{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`)
	served := []Served{{LANNode: LANNode{IPv4: netip.MustParseAddr("10.20.0.15")}}, {LANNode: LANNode{IPv4: netip.MustParseAddr("10.20.0.40")}}}
	out, ops, err := WithMachineMarkers(src, 41001, served)
	if err != nil {
		t.Fatal(err)
	}
	f, err := policy.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if g := f.Policy.Grants; len(g) != 3 || len(ops) != 2 || ops[0].Note != machineMarkerNote ||
		!slices.Equal(g[1].Src, []string{MarkerSource}) || !slices.Equal(g[1].Dst, []string{"10.20.0.15"}) || !slices.Equal(g[2].Dst, []string{"10.20.0.40"}) || !slices.Equal(g[2].IP, []string{"tcp:41001"}) {
		t.Errorf("%+v, by %+v", g, ops)
	}
	if out, ops, err := WithMachineMarkers(src, 41001, nil); err != nil || string(out) != string(src) || len(ops) != 0 {
		t.Errorf("with no machine: %s, %+v, %v", out, ops, err)
	}
	if _, _, err := WithMachineMarkers([]byte(`{}`), 41001, served); err == nil {
		t.Error("markers in a policy without one of its own")
	}
	// No marker has the port of another kind's.
	for range 200 {
		if p, err := NewMarkerPort(nil, 41000); err != nil || p == 41000 {
			t.Fatalf("%d, %v", p, err)
		}
	}
}

// The kernel's own word on where a machine's address would go.
func TestUnsent(t *testing.T) {
	printer, scale := netip.MustParseAddr("10.20.0.15"), netip.MustParseAddr("10.30.4.9")
	const tunnel = "10.20.0.15 dev tailscale0 table 52 src 100.64.0.1 uid 0 \n    cache \n"
	for name, c := range map[string]struct {
		out, stderr string
		code        int
		want, fails string
	}{
		"both by the tunnel":    {tunnel + "10.30.4.9 dev tailscale0 table 52 src 100.64.0.1 uid 0 \n    cache \n", "", 0, "invalid IP", ""},
		"the first has no way":  {"", "RTNETLINK answers: Network unreachable\nCommand failed -:1\n", 1, "10.20.0.15", ""},
		"the second has none":   {tunnel, "RTNETLINK answers: Network unreachable\nCommand failed -:2\n", 1, "10.30.4.9", ""},
		"the second by another": {tunnel + "10.30.4.9 via 172.18.0.1 dev eth0 src 172.18.0.4 uid 0 \n    cache \n", "", 0, "10.30.4.9", ""},
		"another error":         {"", "Cannot open netlink socket: Operation not permitted\n", 1, "", "Operation not permitted"},
		"no node":               {"", "", -1, "", "the node is gone"},
	} {
		sb := &ipSandbox{say: func(command string) (string, string, int) {
			if command != "ip -batch -" {
				t.Errorf("%s: ran %q", name, command)
			}
			return c.out, c.stderr, c.code
		}}
		got, err := Unsent(t.Context(), sb, sandbox.Node{Name: "laptop"}, []netip.Addr{printer, scale})
		if c.fails == "" && (err != nil || got.String() != c.want) || c.fails != "" && (err == nil || !strings.Contains(err.Error(), c.fails)) {
			t.Errorf("%s: %s, %v; want %s%s", name, got, err, c.want, c.fails)
		}
		if sb.guard != "route get 10.20.0.15\nroute get 10.30.4.9\n" {
			t.Errorf("%s: asked %q", name, sb.guard)
		}
	}
}

// A lab's machines are exactly the plan's.
func TestLANNodes(t *testing.T) {
	plan := twoLANs(t)
	camera, printer := sandbox.Node{Name: "camera", Role: sandbox.RoleMachine}, sandbox.Node{Name: "printer", Role: sandbox.RoleMachine}
	got, err := LANNodes(plan, []sandbox.Node{{Name: "laptop"}, printer, camera})
	if err != nil || len(got) != 2 || got[1].Name != "printer" || got[1].Router != "office-router" || got[1].RouterIP != plan[1].RouterIP || got[1].LAN != "office" || got[1].Sandbox.Name != "printer" {
		t.Errorf("%+v, %v", got, err)
	}
	for want, nodes := range map[string][]sandbox.Node{
		"no machine camera on the LAN annex": {printer},
		"no machine printer":                 {camera, {Name: "printer"}}, // a device
		"has a machine fax the plan doesn't": {camera, printer, {Name: "fax", Role: sandbox.RoleMachine}},
	} {
		if _, err := LANNodes(plan, nodes); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
}

// A node's own routes are read apart from its addresses, as a peer's are.
func TestParseNetmapRoutes(t *testing.T) {
	nm, err := ParseNetmap([]byte(`{"SelfNode": {"Addresses": ["100.64.0.3/32", "fd7a:115c:a1e0::3/128"], "AllowedIPs": ["100.64.0.3/32", "fd7a:115c:a1e0::3/128", "10.20.0.0/24", "10.30.0.7/32"]},
		"Peers": [{"Addresses": ["100.64.0.1/32"], "AllowedIPs": ["100.64.0.1/32", "10.40.0.0/24"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("10.30.0.7/32")}; !slices.Equal(nm.Routes, want) {
		t.Errorf("own routes %v, want %v", nm.Routes, want)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("10.40.0.0/24")}; len(nm.Peers) != 1 || !slices.Equal(nm.Peers[0].Routes, want) {
		t.Errorf("a peer's routes %+v, want %v", nm.Peers, want)
	}
	if _, err := ParseNetmap([]byte(`{"SelfNode": {"AllowedIPs": ["10.20.0"]}}`)); err == nil {
		t.Error("an own route that can't be read is taken for none")
	}
}
