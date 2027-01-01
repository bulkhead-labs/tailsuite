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
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

func prefixes(ss ...string) (out []netip.Prefix) {
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestPlanStandIn(t *testing.T) {
	lan := func(r string) LabPlan { return LabPlan{LANs: []model.LAN{aLAN("office", "r", r)}} }
	route := func(advertised, enabled []netip.Prefix) LabPlan {
		return LabPlan{Devices: []PlanDevice{{Name: "r", Routes: model.Routes{Advertised: advertised, Enabled: enabled}}}}
	}
	for name, tc := range map[string]struct {
		plan  LabPlan
		taken []netip.Prefix
		want  string // "" for an error
	}{
		"nothing in the way":           {want: "198.51.100.0/28"},
		"a LAN has the first":          {plan: lan("198.51.100.0/29"), want: "198.51.100.16/28"},
		"a route has the first two":    {plan: route(prefixes("198.51.100.0/27"), nil), want: "198.51.100.32/28"},
		"a route that tofu/ turns on":  {plan: route(nil, prefixes("198.51.100.4/32")), want: "198.51.100.16/28"},
		"an exit node's own":           {plan: route(prefixes("0.0.0.0/0", "::/0"), prefixes("0.0.0.0/0")), want: "198.51.100.0/28"},
		"another lab has the first":    {taken: prefixes("172.17.0.0/16", "198.51.100.0/28"), want: "198.51.100.16/28"},
		"the first range is a LAN's":   {plan: lan("198.51.100.0/24"), want: "203.0.113.0/28"},
		"only the last block is free":  {plan: lan("198.51.0.0/16"), taken: prefixes("203.0.113.0/25", "203.0.113.128/26", "203.0.113.192/27", "203.0.113.224/28"), want: "203.0.113.240/28"},
		"a LAN and a network have all": {plan: lan("198.51.100.0/24"), taken: prefixes("203.0.112.0/20")},
		"a route has all":              {plan: route(prefixes("128.0.0.0/1"), nil)},
	} {
		got, err := PlanStandIn("exit-1", tc.plan, tc.taken)
		switch {
		case tc.want == "":
			if err == nil || !strings.Contains(err.Error(), "needs a free /28 in 198.51.100.0/24 or 203.0.113.0/24") {
				t.Errorf("%s: %s, %v", name, got.Range, err)
			}
		case err != nil || got.Range.String() != tc.want:
			t.Errorf("%s: %s, %v; want %s", name, got.Range, err, tc.want)
		}
	}
	// One lab after another: every block it gives is inside the two ranges, and it
	// gives each of them once.
	var taken []netip.Prefix
	for {
		got, err := PlanStandIn("exit-1", LabPlan{}, taken)
		if err != nil {
			break
		}
		if !slices.ContainsFunc(StandInRanges(), func(r netip.Prefix) bool { return r.Contains(got.Range.Addr()) && r.Contains(lastIPv4(got.Range)) }) {
			t.Fatalf("%s isn't reserved for documentation", got.Range)
		}
		taken = append(taken, got.Range)
	}
	if len(taken) != 32 {
		t.Errorf("%d blocks: %v", len(taken), taken)
	}
}

func TestStandInAt(t *testing.T) {
	got := standIn(t)
	if got.RouterIP.String() != "198.51.100.14" || got.Spare.String() != "198.51.100.13" || got.Router != "exit-1" ||
		len(got.Machines) != 1 || got.Machines[0].Name != model.Internet || got.Machines[0].IP.String() != "198.51.100.2" {
		t.Errorf("%+v", got)
	}
	for _, block := range []string{
		"8.8.8.0/28", "10.20.0.0/28", "100.64.0.0/28", "192.0.2.0/28", // the markers'
		"198.51.101.0/28", "203.0.112.240/28", "198.51.100.0/24", "198.51.100.0/27", "198.51.100.0/29", "198.51.0.0/16", "198.51.100.1/28", "2001:db8::/28",
	} {
		if got, err := StandInAt("exit-1", netip.MustParsePrefix(block)); err == nil {
			t.Errorf("%s: %+v", block, got)
		}
	}
	if _, err := StandInAt("exit-1", netip.Prefix{}); err == nil {
		t.Error("no block is taken for one")
	}
	if _, err := StandInAt("", got.Range); err == nil {
		t.Error("a stand-in without an exit node")
	}
}

// standIn is the stand-in behind exit-1.
func standIn(t *testing.T) LAN {
	t.Helper()
	in, err := StandInAt("exit-1", netip.MustParsePrefix("198.51.100.0/28"))
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func TestStartTheStandIn(t *testing.T) {
	sb := &ipSandbox{}
	in := standIn(t)
	lans, err := StartLANs(context.Background(), sb, append(twoLANs(t), in), pinnedImage, []byte("agent"))
	if err != nil {
		t.Fatal(err)
	}
	// It's a network with a range, so the sandbox makes it internal and keeps the
	// computer off it.
	if n := sb.networks[2]; n.Name != "internet" || n.Range != in.Range || n.Spare != in.Spare || n.Internet {
		t.Errorf("its network: %+v", n)
	}
	node := sb.nodes[2]
	if node.Name != model.Internet || node.Role != sandbox.RoleMachine || len(node.Networks) != 1 || node.Addrs["internet"] != in.Machines[0].IP || node.Forward ||
		!slices.Equal(node.Entrypoint, []string{"/opt/tailsuite/tailsuite-agent", "run", "--node", "internet"}) || len(node.Cmd) != 0 {
		t.Errorf("the stand-in: %+v", node)
	}
	if got, ok := lans.StandIn(); !ok || got.Name != model.Internet {
		t.Errorf("StandIn: %+v, %v", got, ok)
	}
	if m := lans.Machines(); len(m) != 2 || m[1].Name != "printer" {
		t.Errorf("Machines: %+v", m)
	}
	tailnet := []sandbox.Network{{Name: "tailnet", ID: "id-tailnet"}}
	exit := lans.Join(sandbox.NodeSpec{Name: "exit-1", Image: pinnedImage, Networks: tailnet})
	if !exit.Forward || len(exit.Networks) != 2 || exit.Networks[1].Name != "internet" || exit.Addrs["internet"] != in.RouterIP || exit.Role != "" {
		t.Errorf("exit-1: %+v", exit)
	}
	if exit.Entrypoint != nil {
		t.Errorf("exit-1 runs %q in place of its image's own command", exit.Entrypoint)
	}
	// Its address is a /32 before tailscaled starts.
	runs := lans.Join(sandbox.NodeSpec{Name: "exit-1", Entrypoint: []string{"agent", "tailscaled"}, Networks: tailnet}).Entrypoint
	if n := len(runs); n != 8 || runs[0] != "sh" || !strings.HasSuffix(runs[2], `ip addr add "$1/32" dev "$i" && shift 2 && exec "$@"`) || !slices.Equal(runs[4:], []string{"198.51.100.14", "28", "agent", "tailscaled"}) {
		t.Errorf("exit-1 runs %q", runs)
	}
	if laptop := lans.Join(sandbox.NodeSpec{Name: "laptop", Image: pinnedImage, Networks: tailnet}); laptop.Forward || len(laptop.Networks) != 1 {
		t.Errorf("laptop: %+v", laptop)
	}

	none, err := StartLANs(context.Background(), &ipSandbox{}, twoLANs(t), pinnedImage, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := none.StandIn(); ok {
		t.Errorf("a lab without an exit node has the stand-in %+v", got)
	}
}

// exitKernel is the kernel of exit-1: a device with the stand-in behind it on eth7,
// as the guard finds it and as it leaves it. It has joined.
type exitKernel struct {
	// narrow says that its address there is a /32. Its container sees to that, once
	// Guard has looked late times, and has no address for the last of them.
	narrow bool
	late   int
	// without is a line it doesn't list, more one it lists beside the guard's, and
	// more6 the same for IPv6.
	without, more, more6 string
	// passes is what it says of a question about a packet, by the question's start.
	passes map[string]string
}

const (
	exitRules = `0:	from all lookup local
100:	from all iif tailscale0 lookup 171
101:	from all to 198.51.100.0/28 lookup 171
102:	from all to 172.18.0.0/16 lookup main
5270:	from all lookup 52
32766:	from all lookup main
198.51.100.0/28 dev eth7 table 171 scope link src 198.51.100.14 
unreachable default table 171 
throw 100.64.0.0/10 metric 4096 
throw 198.51.100.0/28 metric 4096 
local 198.51.100.14 dev eth7 table local proto kernel scope host src 198.51.100.14 
` + ownListed
	exitRules6 = `0:	from all lookup local
100:	from all iif tailscale0 lookup 171
5270:	from all lookup 52
32766:	from all lookup main
unreachable default dev lo table 171 metric 1024 pref medium
fd7a:115c:a1e0::/48 dev tailscale0 table 52 metric 1024 pref medium
fe80::/64 dev tailscale0 proto kernel metric 256 pref medium
local fd7a:115c:a1e0::2 dev tailscale0 table local proto kernel metric 0 pref medium
multicast ff00::/8 dev tailscale0 table local proto kernel metric 256 pref medium
`
	exitAddrs = laptopAddrs + `7: eth7    inet 198.51.100.14/28 brd 198.51.100.15 scope global eth7\       valid_lft forever preferred_lft forever
`
)

func (k *exitKernel) say(command string) (string, string, int) {
	list := func(all, more string) (string, string, int) {
		var out strings.Builder
		for line := range strings.Lines(all + more) {
			if k.without == "" || strings.Join(strings.Fields(line), " ") != k.without {
				out.WriteString(line)
			}
		}
		return out.String(), "", 0
	}
	for asked, out := range k.passes {
		if strings.HasPrefix(command, asked) {
			return out, "", 0
		}
	}
	switch {
	case command == "ip -batch -" && !k.narrow:
		return "", "a rule before the address is there goes with it", 9
	case command == "ip -batch -":
		return "", "", 0
	case command == "ip -o -4 addr show" && k.late > 0:
		k.late--
		k.narrow = k.late == 0
		if k.narrow {
			return laptopAddrs, "", 0
		}
		return exitAddrs, "", 0
	case command == "ip -6 -batch - set":
		return "", "", 0
	case command == "ip -4 -batch -":
		return list(exitRules, k.more)
	case command == "ip -6 -batch -":
		return list(exitRules6, k.more6)
	case command == "ip -o -4 addr show" && k.narrow:
		return strings.Replace(exitAddrs, "198.51.100.14/28 brd 198.51.100.15", "198.51.100.14/32", 1), "", 0
	case command == "ip -o -4 addr show":
		return exitAddrs, "", 0
	case command == "ip -o -d link show":
		return routerLinks, "", 0
	case command == "ip route get 198.51.100.13":
		return "198.51.100.13 dev eth7 table 171 src 198.51.100.14 uid 0 \n    cache \n", "", 0
	case command == "ip route get 198.51.100.13 from 100.100.100.100 iif tailscale0":
		return "198.51.100.13 from 100.100.100.100 dev eth7 table 171 \n    cache iif tailscale0 \n", "", 0
	case strings.HasPrefix(command, "ip route get "):
		return "", "RTNETLINK answers: Host is unreachable\n", 2
	}
	return "", "not a question of the guard's: " + command, 9
}

func exitNode() sandbox.Node {
	return sandbox.Node{Name: "exit-1", Addrs: map[string]netip.Addr{"tailnet": netip.MustParseAddr("172.18.0.4"), "internet": netip.MustParseAddr("198.51.100.14")}}
}

func TestGuardOfAnExitNode(t *testing.T) {
	ctx, plan := context.Background(), []LAN{standIn(t)}
	k := &exitKernel{late: 3}
	sb := &ipSandbox{say: k.say}
	if err := errors.Join(Guard(ctx, sb, exitNode(), plan), CheckGuard(ctx, sb, exitNode(), plan)); err != nil {
		t.Fatal(err)
	}
	if want := `route add 198.51.100.0/28 dev eth7 src 198.51.100.14 table 171
rule add pref 101 to 198.51.100.0/28 lookup 171
route add unreachable default table 171
rule add pref 100 iif tailscale0 lookup 171
rule add pref 102 to 172.18.0.0/16 lookup main
route replace throw 198.51.100.0/28 metric 4096
route replace throw 100.64.0.0/10 metric 4096
`; sb.guard != want {
		t.Errorf("exit-1 was given:\n%s", sb.guard)
	}
	if want := "route add unreachable default table 171\nrule add pref 100 iif tailscale0 lookup 171\n"; sb.guard6 != want {
		t.Errorf("exit-1 was given for IPv6:\n%s", sb.guard6)
	}

	// Another device keeps what it sends to the stand-in out of its own way out, and
	// has nothing for IPv6.
	other := guardRules("laptop", plan, nil, onLab)
	if got := lines(other); !strings.Contains(got, "throw 198.51.100.0/28") || strings.Contains(got, "eth") {
		t.Errorf("laptop is given:\n%s", got)
	}
	// An exit node can be a subnet router too, and has the lines of both.
	both := lines(guardRules("office-router", append(twoLANs(t), LAN{LAN: model.LAN{Name: "internet", Range: plan[0].Range, Router: "office-router"}, RouterIP: plan[0].RouterIP, internet: true}),
		map[string]string{"lan-office": "eth7", "internet": "eth8"}, onLab))
	for _, want := range []string{"rule add pref 101 to 10.20.0.0/24 lookup 171\n", "rule add pref 101 to 198.51.100.0/28 lookup 171\n", "route add 198.51.100.0/28 dev eth8 src 198.51.100.14 table 171\n"} {
		if !strings.Contains(both, want) {
			t.Errorf("a router that's an exit node too isn't given %q:\n%s", want, both)
		}
	}
}

// An exit node may be the router of LANs too, whatever they're called and also where
// their ranges are among those reserved for documentation. Each has its own interface
// in the guard, and CheckGuard takes no LAN of its own for a place past the stand-in.
func TestGuardOfAnExitNodeWithLANs(t *testing.T) {
	ctx, in := context.Background(), standIn(t)
	node := exitNode()
	node.Addrs["lan-internet"] = netip.MustParseAddr("203.0.113.254")
	node.Addrs["lan-docs"] = netip.MustParseAddr("198.51.100.254")
	lans, err := PlanLANs([]model.LAN{aLAN("docs", "exit-1", "198.51.100.128/25", "wiki=198.51.100.130"), aLAN("internet", "exit-1", "203.0.113.0/24", "printer=203.0.113.15")})
	if err != nil {
		t.Fatal(err)
	}
	const listed = `101:	from all to 203.0.113.0/24 lookup 171
101:	from all to 198.51.100.128/25 lookup 171
203.0.113.0/24 dev eth8 table 171 scope link src 203.0.113.254 
198.51.100.128/25 dev eth9 table 171 scope link src 198.51.100.254 
throw 203.0.113.0/24 metric 4096 
throw 198.51.100.128/25 metric 4096 
local 203.0.113.254 dev eth8 table local proto kernel scope host src 203.0.113.254 
local 198.51.100.254 dev eth9 table local proto kernel scope host src 198.51.100.254 
`
	const past = " from 100.100.100.100 iif tailscale0"
	behind := map[string]string{"eth8": "203.0.113.0/24", "eth9": "198.51.100.128/25"}
	// says is exit-1's kernel. leaks is an address that it passes on past the guard.
	says := func(k *exitKernel, leaks string) func(string) (string, string, int) {
		return func(command string) (string, string, int) {
			if f := strings.Fields(command); strings.HasPrefix(command, "ip route get ") && !strings.Contains(command, "mark") {
				to := netip.MustParseAddr(f[3])
				if f[3] == leaks && strings.HasSuffix(command, past) {
					return f[3] + past + " dev out0 \n", "", 0
				}
				for iface, r := range behind {
					if netip.MustParsePrefix(r).Contains(to) {
						return f[3] + " dev " + iface + " table 171 \n", "", 0
					}
				}
			}
			out, stderr, code := k.say(command)
			switch command {
			case "ip -4 -batch -":
				out += listed
			case "ip -o -4 addr show":
				out += "8: eth8    inet 203.0.113.254/24 brd 203.0.113.255 scope global eth8\n9: eth9    inet 198.51.100.254/25 brd 198.51.100.255 scope global eth9\n"
			case "ip -o -d link show":
				for _, iface := range []string{"eth8", "eth9"} {
					out += "8: " + iface + "@if9: <UP> mtu 1500 \\    macvlan mode bridge bcqueuelen 1000\n"
				}
			}
			return out, stderr, code
		}
	}
	for name, plan := range map[string][]LAN{"the stand-in last": append(slices.Clone(lans), in), "the stand-in first": append([]LAN{in}, lans...)} {
		sb := &ipSandbox{say: says(&exitKernel{narrow: true}, "")}
		if err := Guard(ctx, sb, node, plan); err != nil {
			t.Errorf("%s: Guard: %v", name, err)
		}
		for _, want := range []string{
			"route add 198.51.100.0/28 dev eth7 src 198.51.100.14 table 171\n",
			"route add 203.0.113.0/24 dev eth8 src 203.0.113.254 table 171\n",
			"route add 198.51.100.128/25 dev eth9 src 198.51.100.254 table 171\n",
		} {
			if !strings.Contains(sb.guard, want) {
				t.Errorf("%s: exit-1 isn't given %q:\n%s", name, want, sb.guard)
			}
		}
		if err := CheckGuard(ctx, sb, node, plan); err != nil {
			t.Errorf("%s: CheckGuard of a whole guard: %v", name, err)
		}
		// It still asks right past the stand-in and the LAN beside it, and the markers' range.
		for _, leaks := range []string{"198.51.100.16", "198.51.100.127", "192.0.2.77"} {
			sb := &ipSandbox{say: says(&exitKernel{narrow: true}, leaks)}
			if err := CheckGuard(ctx, sb, node, plan); err == nil || !strings.Contains(err.Error(), "for "+leaks+" to out0") {
				t.Errorf("%s: exit-1 passes on what's for %s, and CheckGuard says %v", name, leaks, err)
			}
		}
	}
}

func TestPastStandIn(t *testing.T) {
	lan := func(router, r string) LAN { return LAN{LAN: aLAN("internet", router, r)} }
	for name, tc := range map[string]struct {
		lans []LAN
		lab  []nodeAddr
		want string
	}{
		"no LANs":                      {nil, onLab, "198.51.100.16 198.51.100.254 203.0.113.1 203.0.113.254"},
		"a LAN elsewhere":              {[]LAN{lan("exit-1", "10.20.0.0/24")}, onLab, "198.51.100.16 198.51.100.254 203.0.113.1 203.0.113.254"},
		"a range is its LAN":           {[]LAN{lan("exit-1", "203.0.113.0/24")}, onLab, "198.51.100.16 198.51.100.254"},
		"a range is in its LAN":        {[]LAN{lan("exit-1", "203.0.112.0/20")}, onLab, "198.51.100.16 198.51.100.254"},
		"another device's LAN":         {[]LAN{lan("r", "203.0.113.0/24")}, onLab, "198.51.100.16 198.51.100.254 203.0.113.1 203.0.113.254"},
		"LANs at both ends":            {[]LAN{lan("exit-1", "203.0.113.0/25"), lan("exit-1", "203.0.113.192/26")}, onLab, "198.51.100.16 198.51.100.254 203.0.113.128 203.0.113.191"},
		"all but one address":          {[]LAN{lan("exit-1", "203.0.113.0/25"), lan("exit-1", "203.0.113.129/32"), lan("exit-1", "203.0.113.130/31"), lan("exit-1", "203.0.113.132/30"), lan("exit-1", "203.0.113.136/29"), lan("exit-1", "203.0.113.144/28"), lan("exit-1", "203.0.113.160/27"), lan("exit-1", "203.0.113.192/26")}, onLab, "198.51.100.16 198.51.100.254 203.0.113.128"},
		"LANs beside the stand-in":     {[]LAN{lan("exit-1", "198.51.100.16/28"), lan("exit-1", "198.51.100.128/25")}, onLab, "198.51.100.32 198.51.100.127 203.0.113.1 203.0.113.254"},
		"the lab's own network is one": {nil, []nodeAddr{{"eth0", netip.MustParsePrefix("203.0.113.1/25")}}, "198.51.100.16 198.51.100.254 203.0.113.128 203.0.113.254"},
	} {
		var got []string
		for _, a := range pastStandIn(append(tc.lans, standIn(t)), "exit-1", tc.lab) {
			got = append(got, a.String())
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: %v, want %s", name, got, tc.want)
		}
	}
	if got := pastStandIn([]LAN{standIn(t)}, "laptop", onLab); got != nil {
		t.Errorf("laptop, no exit node: %v", got)
	}
}

// An IPv6 address may end in "::", which ip prints with a space after it. Such a route
// isn't a rule, and a rule about such an address is still one.
func TestGoesBeforeIPv6(t *testing.T) {
	for line, want := range map[string]bool{
		"fd00:1:: dev tailscale0 table 52 metric 1024 pref medium":      false,
		"unreachable fd00:1:: dev lo table 52 metric 1024 pref medium":  false,
		"fd00:1::/48 dev tailscale0 table 52 metric 1024 pref medium":   false,
		"5270: from all lookup 52":                                      false,
		"0: from all lookup local":                                      false,
		"fd00:1:: dev out0 table 171 metric 1024 pref medium":           true,
		"unreachable fd00:1:: dev lo table 171 metric 1024 pref medium": true,
		"50: from all to fd00:1:: lookup main":                          true,
		"50: from fd00:1:: iif tailscale0 lookup main":                  true,
		"100: from all to fd00:1:: iif tailscale0 lookup main":          true,
		"0: from all to fd00:1:: lookup main":                           true,
	} {
		if got := goesBeforeIPv6(line); got != want {
			t.Errorf("%q: %v, want %v", line, got, want)
		}
	}
}

// Each piece of an exit node's guard is missed when it alone isn't there, and so is
// whatever goes before one.
func TestCheckGuardOfAnExitNodeFails(t *testing.T) {
	plan := []LAN{standIn(t)}
	const (
		past = " from 100.100.100.100 iif tailscale0"
		out  = " dev out0 src 172.18.0.4 uid 0 \n"
	)
	cases := map[string]struct {
		k    exitKernel
		want string
	}{
		"its address as Docker gave it": {exitKernel{}, "is 198.51.100.14/28, not a /32"},
		"past it in its own range":      {exitKernel{narrow: true, passes: map[string]string{"ip route get 198.51.100.254" + past: "198.51.100.254" + out}}, "for 198.51.100.254 to out0"},
		"in the other range":            {exitKernel{narrow: true, passes: map[string]string{"ip route get 203.0.113.1" + past: "203.0.113.1" + out}}, "for 203.0.113.1 to out0"},
		"at the other range's end":      {exitKernel{narrow: true, passes: map[string]string{"ip route get 203.0.113.254" + past: "203.0.113.254" + out}}, "for 203.0.113.254 to out0"},
		"to the markers' range":         {exitKernel{narrow: true, passes: map[string]string{"ip route get 192.0.2.77" + past: "192.0.2.77" + out}}, "for 192.0.2.77 to out0"},
		"over IPv6":                     {exitKernel{narrow: true, passes: map[string]string{"ip route get 2001:db8::1 from": "2001:db8::1 from fd7a:115c:a1e0::53" + out}}, "over IPv6, for 2001:db8::1 to out0"},
		"the stand-in by another way":   {exitKernel{narrow: true, passes: map[string]string{"ip route get 198.51.100.13" + past: "198.51.100.13" + out}}, "passes traffic for the lab's stand-in for the internet (198.51.100.0/28) on to out0"},
		"a rule before it, for IPv6":    {exitKernel{narrow: true, more6: "50:	from all iif tailscale0 lookup main\n"}, "which goes before"},
		"a route in it, for IPv6":       {exitKernel{narrow: true, more6: "2000::/3 dev out0 table 171 metric 1024 pref medium\n"}, "which goes before"},
		"a rule before it":              {exitKernel{narrow: true, more: "50:	from all iif tailscale0 lookup main\n"}, "which goes before"},
		"a route in it":                 {exitKernel{narrow: true, more: "0.0.0.0/1 dev out0 table 171 scope link\n"}, "which goes before"},
	}
	for _, r := range guardRules("exit-1", plan, map[string]string{"internet": "eth7"}, onLab) {
		cases["without "+r.set] = struct {
			k    exitKernel
			want string
		}{exitKernel{narrow: true, without: r.listed}, `doesn't have "` + r.listed + `"`}
	}
	for name, tc := range cases {
		sb := &ipSandbox{say: tc.k.say}
		if err := CheckGuard(context.Background(), sb, exitNode(), plan); err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "node exit-1") {
			t.Errorf("%s: %v; want %q in it", name, err, tc.want)
		}
	}
	// The rule for IPv6 has the same words as the one for IPv4, so each is taken out
	// where it is.
	for _, r := range guardRulesIPv6 {
		k := exitKernel{narrow: true}
		sb := &ipSandbox{say: func(command string) (string, string, int) {
			k.without = ""
			if command == "ip -6 -batch -" {
				k.without = r.listed
			}
			return k.say(command)
		}}
		for what, check := range map[string]func(context.Context, sandbox.Sandbox, sandbox.Node, []LAN) error{"Guard": Guard, "CheckGuard": CheckGuard} {
			if err := check(context.Background(), sb, exitNode(), plan); err == nil || !strings.Contains(err.Error(), `doesn't have "`+r.listed+`"`) {
				t.Errorf("%s without %q for IPv6: %v", what, r.set, err)
			}
		}
	}
}

// A line that the kernel doesn't take, for either family, stops the lab before the
// device joins. So does an address that its container never changed.
func TestGuardOfAnExitNodeNotSet(t *testing.T) {
	for name, broken := range map[string]func(k *exitKernel, command string) bool{
		"IPv4":        func(_ *exitKernel, command string) bool { return command == "ip -batch -" },
		"IPv6":        func(_ *exitKernel, command string) bool { return command == "ip -6 -batch - set" },
		"its address": func(k *exitKernel, _ string) bool { k.narrow = false; return false },
	} {
		k := &exitKernel{narrow: true}
		sb := &ipSandbox{say: func(command string) (string, string, int) {
			if broken(k, command) {
				return "", "RTNETLINK answers: Operation not permitted\nCommand failed -:1", 2
			}
			return k.say(command)
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		err := Guard(ctx, sb, exitNode(), []LAN{standIn(t)})
		cancel()
		if want := map[bool]string{true: "didn't make its address", false: "not permitted"}[name == "its address"]; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
}
