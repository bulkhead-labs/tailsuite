package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

func aLAN(name, router, r string, machines ...string) model.LAN {
	l := model.LAN{Name: name, Range: netip.MustParsePrefix(r), Router: router}
	for _, m := range machines {
		name, ip, _ := strings.Cut(m, "=")
		l.Machines = append(l.Machines, model.Machine{Name: name, IP: netip.MustParseAddr(ip)})
	}
	return l
}

// twoLANs is office-router's office, and annex-router's annex.
func twoLANs(t *testing.T) []LAN {
	t.Helper()
	plan, err := PlanLANs([]model.LAN{
		aLAN("annex", "annex-router", "10.21.0.0/24", "camera=10.21.0.15"),
		aLAN("office", "office-router", "10.20.0.0/24", "printer=10.20.0.15"),
	}, sandbox.HostAddrs{Known: true})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestPlanLANs(t *testing.T) {
	for name, tc := range map[string]struct {
		lan           model.LAN
		own           []string
		unknown       bool   // whether own is what this computer has
		router, spare string // "" for an error
	}{
		"the highest two":                   {lan: aLAN("office", "r", "10.20.0.0/24", "printer=10.20.0.15"), router: "10.20.0.254", spare: "10.20.0.253"},
		"not a machine's":                   {lan: aLAN("office", "r", "10.20.0.0/24", "a=10.20.0.254", "b=10.20.0.252"), router: "10.20.0.253", spare: "10.20.0.251"},
		"not this computer's":               {lan: aLAN("office", "r", "10.20.0.0/24"), own: []string{"127.0.0.1", "10.20.0.254", "::1"}, router: "10.20.0.253", spare: "10.20.0.252"},
		"no telling what's this computer's": {lan: aLAN("office", "r", "10.20.0.0/24"), own: []string{"10.20.0.254"}, unknown: true, router: "10.20.0.254", spare: "10.20.0.253"},
		"a range that isn't on a byte":      {lan: aLAN("office", "r", "10.20.0.64/27"), router: "10.20.0.94", spare: "10.20.0.93"},
		"a wide range":                      {lan: aLAN("office", "r", "10.0.0.0/8"), router: "10.255.255.254", spare: "10.255.255.253"},
		"the smallest there's room in":      {lan: aLAN("office", "r", "10.20.0.0/30"), router: "10.20.0.2", spare: "10.20.0.1"},
		"no room beside this computer":      {lan: aLAN("office", "r", "10.20.0.0/29", "a=10.20.0.1", "b=10.20.0.2", "c=10.20.0.3", "d=10.20.0.4"), own: []string{"10.20.0.6"}},
		"no room in two addresses":          {lan: aLAN("office", "r", "10.20.0.0/31")},
		"no room in one":                    {lan: aLAN("office", "r", "10.20.0.0/32")},
	} {
		own := sandbox.HostAddrs{Known: !tc.unknown}
		for _, a := range tc.own {
			own.Addrs = append(own.Addrs, netip.MustParseAddr(a))
		}
		got, err := PlanLANs([]model.LAN{tc.lan}, own)
		switch {
		case tc.router == "":
			if err == nil || !strings.Contains(err.Error(), "lan office: the lab needs 2 addresses in "+tc.lan.Range.String()) {
				t.Errorf("%s: %+v, %v", name, got, err)
			}
		case err != nil:
			t.Errorf("%s: %v", name, err)
		case got[0].RouterIP.String() != tc.router || got[0].Spare.String() != tc.spare || got[0].Name != "office":
			t.Errorf("%s: %+v; want %s and %s", name, got, tc.router, tc.spare)
		}
	}
	// Paths to an IPv6 LAN are REFUSED, so nothing builds one.
	if got, err := PlanLANs([]model.LAN{aLAN("lab6", "r", "fd00::/64", "m=fd00::1")}, sandbox.HostAddrs{}); err != nil || len(got) != 0 {
		t.Errorf("an IPv6 LAN: %+v, %v", got, err)
	}
}

// ipSandbox records what's created in it, and answers `ip` with say.
type ipSandbox struct {
	sandbox.Sandbox
	networks []sandbox.NetworkSpec
	nodes    []sandbox.NodeSpec
	guard    string // what Guard set
	say      func(command string) (out, stderr string, code int)
}

func (s *ipSandbox) CreateNetwork(_ context.Context, spec sandbox.NetworkSpec) (sandbox.Network, error) {
	if len(s.nodes) > 0 {
		return sandbox.Network{}, errors.New("a machine was started before every network was there")
	}
	s.networks = append(s.networks, spec)
	return sandbox.Network{Name: spec.Name, ID: "id-" + spec.Name}, sandbox.CheckNetworkSpec(spec)
}

func (s *ipSandbox) StartNode(_ context.Context, spec sandbox.NodeSpec) (sandbox.Node, error) {
	s.nodes = append(s.nodes, spec)
	return sandbox.Node{Name: spec.Name, Role: spec.Role}, sandbox.CheckNodeSpec(spec)
}

func (s *ipSandbox) Exec(_ context.Context, _ sandbox.Node, spec sandbox.ExecSpec) (int, error) {
	command := strings.Join(spec.Cmd, " ")
	if spec.Stdin != nil {
		in, err := io.ReadAll(spec.Stdin)
		if err != nil {
			return -1, err
		}
		if command == "ip -batch -" {
			s.guard = string(in)
		} else if string(in) != "rule show\nroute show table all\n" {
			return -1, fmt.Errorf("%s was given %q", command, in)
		}
	}
	out, stderr, code := s.say(command)
	if code < 0 {
		return -1, errors.New("the node is gone")
	}
	_, _ = io.WriteString(spec.Stdout, out)
	_, _ = io.WriteString(spec.Stderr, stderr)
	return code, nil
}

const pinnedImage = "tailscale/tailscale@sha256:c507f3a2a6ab1cabd8d809b98edeb41edbd5c3fb6ad9632ffd098b4c7d0b4065"

func TestStartLANs(t *testing.T) {
	sb := &ipSandbox{}
	plan := twoLANs(t)
	lans, err := StartLANs(context.Background(), sb, plan, pinnedImage, []byte("agent"))
	if err != nil {
		t.Fatal(err)
	}
	if len(sb.networks) != 2 || sb.networks[1].Name != "lan-office" || sb.networks[1].Range != plan[1].Range || sb.networks[1].Spare != plan[1].Spare {
		t.Errorf("networks: %+v", sb.networks)
	}
	if len(sb.nodes) != 2 {
		t.Fatalf("machines: %+v", sb.nodes)
	}
	printer := sb.nodes[1]
	if printer.Name != "printer" || printer.Role != sandbox.RoleMachine || len(printer.Networks) != 1 || printer.Addrs["lan-office"] != netip.MustParseAddr("10.20.0.15") {
		t.Errorf("the printer: %+v", printer)
	}
	// It runs the agent, and nothing of Tailscale's.
	if want := []string{"/opt/tailsuite/tailsuite-agent", "run", "--node", "printer"}; !slices.Equal(printer.Entrypoint, want) || len(printer.Cmd) != 0 {
		t.Errorf("the printer runs %q %q", printer.Entrypoint, printer.Cmd)
	}
	if m := lans.Machines(); len(m) != 2 || m[1].Name != "printer" {
		t.Errorf("Machines: %+v", m)
	}

	tailnet := sandbox.Network{Name: "tailnet", ID: "id-tailnet"}
	device := func(name string) sandbox.NodeSpec {
		return sandbox.NodeSpec{Name: name, Image: pinnedImage, Networks: []sandbox.Network{tailnet}}
	}
	router := lans.Join(device("office-router"))
	if !router.Forward || !slices.Equal(router.Networks, []sandbox.Network{tailnet, {Name: "lan-office", ID: "id-lan-office"}}) ||
		len(router.Addrs) != 1 || router.Addrs["lan-office"] != plan[1].RouterIP {
		t.Errorf("office-router: %+v", router)
	}
	if err := sandbox.CheckNodeSpec(router); err != nil {
		t.Error(err)
	}
	if laptop := lans.Join(device("laptop")); laptop.Forward || laptop.Addrs != nil || len(laptop.Networks) != 1 {
		t.Errorf("laptop: %+v", laptop)
	}
}

// A device can be the router of more than one LAN.
func TestARouterOfTwoLANs(t *testing.T) {
	plan, err := PlanLANs([]model.LAN{aLAN("office", "r", "10.20.0.0/24"), aLAN("workshop", "r", "10.20.8.0/24")}, sandbox.HostAddrs{Known: true})
	if err != nil {
		t.Fatal(err)
	}
	lans, err := StartLANs(context.Background(), &ipSandbox{}, plan, pinnedImage, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := lans.Join(sandbox.NodeSpec{Name: "r", Image: pinnedImage, Networks: []sandbox.Network{{Name: "tailnet"}}})
	if len(r.Networks) != 3 || r.Addrs["lan-office"] != plan[0].RouterIP || r.Addrs["lan-workshop"] != plan[1].RouterIP {
		t.Errorf("%+v", r)
	}
}

func TestGuardRules(t *testing.T) {
	plan := twoLANs(t)
	given := func(rules []guardRule) string {
		var b strings.Builder
		for _, r := range rules {
			b.WriteString(r.set + "\n")
		}
		return b.String()
	}
	const throws = "route replace throw 10.21.0.0/24 metric 4096\nroute replace throw 10.20.0.0/24 metric 4096\nroute replace throw 100.64.0.0/10 metric 4096\n"
	if got := given(guardRules("laptop", plan, nil)); got != throws {
		t.Errorf("laptop:\n%s", got)
	}
	want := `route add 10.20.0.0/24 dev eth7 src 10.20.0.254 table 171
rule add pref 101 to 10.20.0.0/24 lookup 171
route add unreachable default table 171
rule add pref 100 iif tailscale0 lookup 171
` + throws
	if got := given(guardRules("office-router", plan, map[string]string{"office": "eth7"})); got != want {
		t.Errorf("office-router:\n%s", got)
	}
}

// aNode is a device of twoLANs, as the sandbox gives it. It's 172.18.0.4 on the
// lab's own network.
func aNode(name string) sandbox.Node {
	n := sandbox.Node{Name: name, Addrs: map[string]netip.Addr{"tailnet": netip.MustParseAddr("172.18.0.4")}}
	if name == "office-router" {
		n.Addrs["lan-office"] = netip.MustParseAddr("10.20.0.254")
	}
	return n
}

// What the kernels of twoLANs list with the guard in place, as ip prints it,
// among what's there without it.
const (
	throwsListed = `throw 10.20.0.0/24 metric 4096 
throw 10.21.0.0/24 metric 4096 
throw 100.64.0.0/10 metric 4096 
100.100.100.100 dev tailscale0 table 52 
`
	routerAddrs = `1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
4: tailscale0    inet 100.64.0.2/32 scope global tailscale0\       valid_lft forever preferred_lft forever
5: eth0    inet 172.18.0.4/16 brd 172.18.255.255 scope global eth0\       valid_lft forever preferred_lft forever
7: eth7    inet 10.20.0.254/24 brd 10.20.0.255 scope global eth7\       valid_lft forever preferred_lft forever
`
	routerRules = `0:	from all lookup local
100:	from all iif tailscale0 lookup 171
101:	from all to 10.20.0.0/24 lookup 171
5270:	from all lookup 52
32766:	from all lookup main
`
	routerRoutes = `10.20.0.0/24 dev eth7 table 171 scope link src 10.20.0.254 
unreachable default table 171 
10.20.0.0/24 dev eth7 proto kernel scope link src 10.20.0.254 
` + throwsListed
)

// guarded answers as the kernels of a lab with twoLANs do, with the guard in
// place. The router's interface on its LAN is eth7, and on the lab's own
// network eth0. No node has a default route, as in headscale's labs.
func guarded(node string) func(string) (string, string, int) {
	router := node == "office-router"
	return func(command string) (string, string, int) {
		reject := func(why string) (string, string, int) { return "", "RTNETLINK answers: " + why + "\n", 2 }
		switch command {
		case "ip -batch -":
			return "", "", 0
		case "ip route get 10.21.0.253 mark 0x80000", "ip route get 100.100.100.100 mark 0x80000":
			return reject("Network unreachable")
		case "ip -4 -batch -":
			if router {
				return routerRules + routerRoutes, "", 0
			}
			return "0:	from all lookup local\n5270:	from all lookup 52\n32766:	from all lookup main\n" + throwsListed, "", 0
		case "ip route get 10.20.0.253 mark 0x80000":
			if !router {
				return reject("Network unreachable")
			}
		}
		if router {
			switch command {
			case "ip -o -4 addr show":
				return routerAddrs, "", 0
			case "ip route get 10.20.0.253":
				return "10.20.0.253 dev eth7 table 171 src 10.20.0.254 uid 0 \n    cache \n", "", 0
			case "ip route get 10.20.0.253 from 100.100.100.100 iif tailscale0":
				return "10.20.0.253 from 100.100.100.100 dev eth7 table 171 \n    cache iif tailscale0 \n", "", 0
			case "ip route get 192.0.2.77 from 100.100.100.100 iif tailscale0", "ip route get 172.18.0.1 from 100.100.100.100 iif tailscale0":
				return reject("Host is unreachable")
			}
		}
		return "", "not a question of the guard's: " + command, 9
	}
}

func TestGuard(t *testing.T) {
	ctx, plan := context.Background(), twoLANs(t)
	for _, node := range []string{"laptop", "office-router"} {
		// Before it joins, there's no tailscale0.
		joined, inPlace := false, guarded(node)
		sb := &ipSandbox{say: func(command string) (string, string, int) {
			out, stderr, code := inPlace(command)
			if !joined {
				out = strings.Replace(out, "iif tailscale0", "iif tailscale0 [detached]", 1)
			}
			return out, stderr, code
		}}
		if err := Guard(ctx, sb, aNode(node), plan); err != nil {
			t.Errorf("%s: %v", node, err)
		}
		ifaces := map[string]string{}
		if node == "office-router" {
			ifaces["office"] = "eth7"
		}
		var want string
		for _, r := range guardRules(node, plan, ifaces) {
			want += r.set + "\n"
		}
		if sb.guard != want {
			t.Errorf("%s was given:\n%s", node, sb.guard)
		}
		joined = true
		if err := CheckGuard(ctx, sb, aNode(node), plan); err != nil {
			t.Errorf("%s: %v", node, err)
		}
	}
	// A lab without a LAN has no guard, and is asked nothing.
	none := &ipSandbox{say: func(c string) (string, string, int) { t.Errorf("asked %q", c); return "", "", 1 }}
	if err := errors.Join(Guard(ctx, none, aNode("laptop"), nil), CheckGuard(ctx, none, aNode("laptop"), nil)); err != nil {
		t.Error(err)
	}
}

// Each rule of the guard is missed when it alone isn't there, though every
// question about a packet is answered as before: on a node without a default
// route, a packet for another network goes nowhere either way.
func TestCheckGuardMissesEachRule(t *testing.T) {
	ctx, plan := context.Background(), twoLANs(t)
	for node, ifaces := range map[string]map[string]string{"laptop": {}, "office-router": {"office": "eth7"}} {
		inPlace := guarded(node)
		for _, r := range guardRules(node, plan, ifaces) {
			taken := false
			sb := &ipSandbox{say: func(command string) (string, string, int) {
				out, stderr, code := inPlace(command)
				var left strings.Builder
				for line := range strings.Lines(out) {
					if command == "ip -4 -batch -" && strings.Join(strings.Fields(line), " ") == r.listed {
						taken = true
						continue
					}
					left.WriteString(line)
				}
				return left.String(), stderr, code
			}}
			if err := CheckGuard(ctx, sb, aNode(node), plan); err == nil || !strings.Contains(err.Error(), "node "+node) || !strings.Contains(err.Error(), "doesn't have \""+r.listed+"\"") {
				t.Errorf("%s without %q: %v", node, r.set, err)
			}
			if err := Guard(ctx, sb, aNode(node), plan); err == nil {
				t.Errorf("%s joins without %q", node, r.set)
			}
			if !taken {
				t.Errorf("%s: %q wasn't listed to begin with", node, r.listed)
			}
		}
	}
}

// Each question matters: with one answer changed, the check fails and says
// why. An answer that isn't one never passes for "the kernel rejects it".
func TestCheckGuardFails(t *testing.T) {
	const (
		toLAN = "ip route get 10.20.0.253 from 100.100.100.100 iif tailscale0"
		past  = "ip route get 192.0.2.77 from 100.100.100.100 iif tailscale0"
		toLab = "ip route get 172.18.0.1 from 100.100.100.100 iif tailscale0"
		addrs = "ip -o -4 addr show"
		mine  = "ip route get 10.20.0.253"
		other = "ip route get 10.21.0.253 mark 0x80000"
		own   = "ip route get 100.100.100.100 mark 0x80000"
		rules = "ip -4 -batch -"
	)
	by := func(to, dev string) string { return to + " dev " + dev + " src 172.18.0.4 uid 0 \n    cache \n" }
	for name, tc := range map[string]struct {
		node, asked, out, stderr string
		code                     int
		want                     string
	}{
		"it doesn't forward":              {"office-router", toLAN, "", "RTNETLINK answers: Host is unreachable", 2, "doesn't pass traffic from the tailnet on to its LAN office"},
		"the wrong interface":             {"office-router", toLAN, by("10.20.0.253", "eth0"), "", 0, "on to eth0 by table main, and the LAN is on eth7 by table 171"},
		"not by the guard":                {"office-router", toLAN, by("10.20.0.253", "eth7"), "", 0, "on to eth7 by table main, and the LAN is on eth7 by table 171"},
		"past the LAN":                    {"office-router", past, by("192.0.2.77", "eth0"), "", 0, "past its LANs, for 192.0.2.77 to eth0"},
		"to the lab's network":            {"office-router", toLab, by("172.18.0.1", "eth0"), "", 0, "past its LANs, for 172.18.0.1 to eth0"},
		"not on its LAN":                  {"office-router", addrs, strings.Replace(routerAddrs, "10.20.0.254/", "10.20.0.25/", 1), "", 0, "0 of its interfaces have 10.20.0.254"},
		"on its LAN twice":                {"office-router", addrs, routerAddrs + "9: eth9    inet 10.20.0.254/24 scope global eth9\n", "", 0, "2 of its interfaces have 10.20.0.254"},
		"not on the lab's":                {"office-router", addrs, strings.Replace(routerAddrs, "172.18.0.4/", "172.18.0.40/", 1), "", 0, "0 of its interfaces have 172.18.0.4"},
		"no addresses it can read":        {"office-router", addrs, "", "", 0, "0 of its interfaces have 10.20.0.254"},
		"its own, to the tunnel":          {"office-router", mine, by("10.20.0.253", "tailscale0"), "", 0, "its own traffic for its LAN office (10.20.0.0/24) to tailscale0 by table main"},
		"its own, by luck":                {"office-router", mine, by("10.20.0.253", "eth7"), "", 0, "its own traffic for its LAN office (10.20.0.0/24) to eth7 by table main"},
		"its own, nowhere":                {"office-router", mine, "", "RTNETLINK answers: Network unreachable", 2, "its own traffic for its LAN office (10.20.0.0/24) to nowhere"},
		"another router's LAN":            {"office-router", other, by("10.21.0.253", "eth0"), "", 0, "for the LAN annex (10.21.0.0/24) out of eth0"},
		"a device's own traffic":          {"laptop", other, by("10.21.0.253", "eth0"), "", 0, "for the LAN annex (10.21.0.0/24) out of eth0"},
		"a peer that left":                {"laptop", own, by("100.100.100.100", "eth0"), "", 0, "for the tailnet out of eth0"},
		"no rules listed":                 {"laptop", rules, "", "", 0, "the guard around its LANs isn't whole"},
		"rules it can't list":             {"laptop", rules, "", "Cannot open netlink socket", 1, "Cannot open netlink socket"},
		"a packet the kernel won't judge": {"office-router", past, "", "RTNETLINK answers: Cross-device link", 2, "Cross-device link"},
		"no such interface yet":           {"office-router", toLAN, "", `Cannot find device "tailscale0"`, 1, "Cannot find device"},
		"no ip command":                   {"laptop", own, "", "sh: ip: not found", 127, "exited 127"},
		"an answer about something else":  {"laptop", own, "local 100.100.100.100 dev lo\n", "", 0, "it answered"},
		"the node is gone":                {"laptop", own, "", "", -1, "the node is gone"},
	} {
		inPlace := guarded(tc.node)
		sb := &ipSandbox{say: func(command string) (string, string, int) {
			if command == tc.asked {
				return tc.out, tc.stderr, tc.code
			}
			return inPlace(command)
		}}
		err := CheckGuard(context.Background(), sb, aNode(tc.node), twoLANs(t))
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "node "+tc.node) {
			t.Errorf("%s: %v; want %q in it", name, err, tc.want)
		}
	}
	// A router that's on nothing but its LANs: nobody asked about the lab's own.
	alone := aNode("office-router")
	delete(alone.Addrs, "tailnet")
	if err := CheckGuard(context.Background(), &ipSandbox{say: guarded("office-router")}, alone, twoLANs(t)); err == nil || !strings.Contains(err.Error(), "no address on the lab's own network") {
		t.Errorf("a router without the lab's own network: %v", err)
	}
}

func TestNeighbour(t *testing.T) {
	for own, want := range map[string]string{"172.18.0.4/16": "172.18.0.1", "172.18.0.1/16": "172.18.0.2", "10.0.7.130/25": "10.0.7.129"} {
		if got := neighbour(netip.MustParsePrefix(own)); got.String() != want {
			t.Errorf("%s: %s, want %s", own, got, want)
		}
	}
}

// A rule that the kernel doesn't take stops the lab before the device joins.
func TestGuardNotSet(t *testing.T) {
	inPlace := guarded("laptop")
	for name, broken := range map[string]string{"refused": "ip -batch -", "set, with a way out": "ip route get 10.20.0.253 mark 0x80000"} {
		sb := &ipSandbox{say: func(command string) (string, string, int) {
			if command == broken && command == "ip -batch -" {
				return "", "RTNETLINK answers: Operation not permitted\nCommand failed -:1", 2
			} else if command == broken {
				return "10.20.0.253 dev eth0 src 172.18.0.4\n", "", 0
			}
			return inPlace(command)
		}}
		if err := Guard(context.Background(), sb, aNode("laptop"), twoLANs(t)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestRejected(t *testing.T) {
	for stderr, want := range map[string]bool{
		"RTNETLINK answers: Host is unreachable":    true, // musl
		"RTNETLINK answers: Network unreachable":    true,
		"RTNETLINK answers: No route to host":       true, // glibc
		"RTNETLINK answers: Network is unreachable": true,
		"RTNETLINK answers: Cross-device link":      false,
		"RTNETLINK answers: Invalid argument":       false,
		"":                                          false,
	} {
		if got := (&ipError{stderr: stderr}).rejected(); got != want {
			t.Errorf("%q: %v", stderr, got)
		}
	}
	if fmt.Sprint(&ipError{args: []string{"rule"}, code: 2, stderr: "no"}) != "ip rule exited 2: no" {
		t.Error("the error doesn't say what ran")
	}
}
