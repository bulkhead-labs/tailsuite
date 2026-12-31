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
	})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestPlanLANs(t *testing.T) {
	for name, tc := range map[string]struct {
		lan           model.LAN
		router, spare string // "" for an error
	}{
		"the highest two":              {lan: aLAN("office", "r", "10.20.0.0/24", "printer=10.20.0.15"), router: "10.20.0.254", spare: "10.20.0.253"},
		"not a machine's":              {lan: aLAN("office", "r", "10.20.0.0/24", "a=10.20.0.254", "b=10.20.0.252"), router: "10.20.0.253", spare: "10.20.0.251"},
		"a range that isn't on a byte": {lan: aLAN("office", "r", "10.20.0.64/27"), router: "10.20.0.94", spare: "10.20.0.93"},
		"a wide range":                 {lan: aLAN("office", "r", "10.0.0.0/8"), router: "10.255.255.254", spare: "10.255.255.253"},
		"the smallest there's room in": {lan: aLAN("office", "r", "10.20.0.0/30"), router: "10.20.0.2", spare: "10.20.0.1"},
		"no room beside its machines":  {lan: aLAN("office", "r", "10.20.0.0/29", "a=10.20.0.1", "b=10.20.0.2", "c=10.20.0.3", "d=10.20.0.4", "e=10.20.0.5")},
		"no room in two addresses":     {lan: aLAN("office", "r", "10.20.0.0/31")},
		"no room in one":               {lan: aLAN("office", "r", "10.20.0.0/32")},
	} {
		got, err := PlanLANs([]model.LAN{tc.lan})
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
	if got, err := PlanLANs([]model.LAN{aLAN("lab6", "r", "fd00::/64", "m=fd00::1")}); err != nil || len(got) != 0 {
		t.Errorf("an IPv6 LAN: %+v, %v", got, err)
	}
}

// ipSandbox records what's created in it, and answers `ip` with say.
type ipSandbox struct {
	sandbox.Sandbox
	networks []sandbox.NetworkSpec
	nodes    []sandbox.NodeSpec
	guard    string // what Guard set
	guard6   string // what it set for IPv6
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
		} else if command == "ip -6 -batch -" && !strings.Contains(string(in), "show") {
			s.guard6 = string(in)
			command += " set"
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
	plan, err := PlanLANs([]model.LAN{aLAN("office", "r", "10.20.0.0/24"), aLAN("workshop", "r", "10.20.8.0/24")})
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
	const every = `route add unreachable default table 171
rule add pref 100 iif tailscale0 lookup 171
rule add pref 102 to 172.18.0.0/16 lookup main
`
	const throws = "route replace throw 10.21.0.0/24 metric 4096\nroute replace throw 10.20.0.0/24 metric 4096\nroute replace throw 100.64.0.0/10 metric 4096\n"
	if got := given(guardRules("laptop", plan, nil, onLab)); got != every+throws {
		t.Errorf("laptop:\n%s", got)
	}
	want := `route add 10.20.0.0/24 dev eth7 src 10.20.0.254 table 171
rule add pref 101 to 10.20.0.0/24 lookup 171
` + every + throws
	if got := given(guardRules("office-router", plan, map[string]string{"lan-office": "eth7"}, onLab)); got != want {
		t.Errorf("office-router:\n%s", got)
	}
	// Without a LAN too: a device may advertise a route all the same.
	if got := given(guardRules("laptop", nil, nil, onLab)); got != every+"route replace throw 100.64.0.0/10 metric 4096\n" {
		t.Errorf("without a LAN:\n%s", got)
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

// onLab is where aNode is on the lab's own network.
var onLab = []nodeAddr{{"eth0", netip.MustParsePrefix("172.18.0.4/16")}}

// What the kernels of twoLANs list with the guard in place, as ip prints it,
// among what's there without it.
const (
	throwsListed = `throw 10.20.0.0/24 metric 4096 
throw 10.21.0.0/24 metric 4096 
throw 100.64.0.0/10 metric 4096 
100.100.100.100 dev tailscale0 table 52 
`
	laptopAddrs = `1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
4: tailscale0    inet 100.64.0.2/32 scope global tailscale0\       valid_lft forever preferred_lft forever
5: eth0    inet 172.18.0.4/16 brd 172.18.255.255 scope global eth0\       valid_lft forever preferred_lft forever
`
	routerAddrs = laptopAddrs + `7: eth7    inet 10.20.0.254/24 brd 10.20.0.255 scope global eth7\       valid_lft forever preferred_lft forever
`
	laptopLinks = `1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00 promiscuity 0 allmulti 0 minmtu 0 maxmtu 0 addrgenmode eui64 numtxqueues 1 numrxqueues 1 
4: tailscale0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 1280 qdisc fq_codel state UNKNOWN mode DEFAULT group default qlen 500\    link/none  promiscuity 0 allmulti 0 minmtu 68 maxmtu 65535 \    tun type tun pi off vnet_hdr on persist off addrgenmode random numtxqueues 1 numrxqueues 1 
5: eth0@if6: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default \    link/ether 02:00:00:00:00:04 brd ff:ff:ff:ff:ff:ff link-netnsid 0 promiscuity 0 allmulti 0 minmtu 68 maxmtu 0 \    macvlan mode bridge bcqueuelen 1000 usedbcqueuelen 1000 addrgenmode eui64 numtxqueues 1 numrxqueues 1 
`
	routerLinks = laptopLinks + `7: eth7@if8: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UNKNOWN mode DEFAULT group default \    link/ether 02:00:00:00:00:fe brd ff:ff:ff:ff:ff:ff link-netnsid 0 promiscuity 0 allmulti 0 minmtu 68 maxmtu 0 \    macvlan mode bridge bcqueuelen 1000 usedbcqueuelen 1000 addrgenmode eui64 numtxqueues 1 numrxqueues 1 
`
	laptopRules = `0:	from all lookup local
100:	from all iif tailscale0 lookup 171
102:	from all to 172.18.0.0/16 lookup main
5270:	from all lookup 52
32766:	from all lookup main
`
	routerRules = `0:	from all lookup local
100:	from all iif tailscale0 lookup 171
101:	from all to 10.20.0.0/24 lookup 171
102:	from all to 172.18.0.0/16 lookup main
5270:	from all lookup 52
32766:	from all lookup main
`
	// The kernel's own, for the node's addresses. An older kernel also has each
	// network's first address, as it has here for the lab's.
	ownListed = `local 100.64.0.2 dev tailscale0 table local proto kernel scope host src 100.64.0.2 
local 127.0.0.0/8 dev lo table local proto kernel scope host src 127.0.0.1 
local 127.0.0.1 dev lo table local proto kernel scope host src 127.0.0.1 
broadcast 127.255.255.255 dev lo table local proto kernel scope link src 127.0.0.1 
broadcast 172.18.0.0 dev eth0 table local proto kernel scope link src 172.18.0.4 
local 172.18.0.4 dev eth0 table local proto kernel scope host src 172.18.0.4 
broadcast 172.18.255.255 dev eth0 table local proto kernel scope link src 172.18.0.4 
`
	laptopRoutes = "unreachable default table 171 \n" + throwsListed + ownListed
	routerRoutes = `10.20.0.0/24 dev eth7 table 171 scope link src 10.20.0.254 
unreachable default table 171 
10.20.0.0/24 dev eth7 proto kernel scope link src 10.20.0.254 
local 10.20.0.254 dev eth7 table local proto kernel scope host src 10.20.0.254 
broadcast 10.20.0.255 dev eth7 table local proto kernel scope link src 10.20.0.254 
` + throwsListed + ownListed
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
		case "ip route get 192.0.2.77 from 100.100.100.100 iif tailscale0", "ip route get 172.18.0.1 from 100.100.100.100 iif tailscale0":
			return reject("Host is unreachable")
		case "ip -4 -batch -":
			if router {
				return routerRules + routerRoutes, "", 0
			}
			return laptopRules + laptopRoutes, "", 0
		case "ip route get 10.20.0.253 mark 0x80000":
			if !router {
				return reject("Network unreachable")
			}
		case "ip -o -4 addr show":
			if !router {
				return laptopAddrs, "", 0
			}
			return routerAddrs, "", 0
		case "ip -o -d link show":
			if !router {
				return laptopLinks, "", 0
			}
			return routerLinks, "", 0
		}
		if router {
			switch command {
			case "ip route get 10.20.0.253":
				return "10.20.0.253 dev eth7 table 171 src 10.20.0.254 uid 0 \n    cache \n", "", 0
			case "ip route get 10.20.0.253 from 100.100.100.100 iif tailscale0":
				return "10.20.0.253 from 100.100.100.100 dev eth7 table 171 \n    cache iif tailscale0 \n", "", 0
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
			ifaces["lan-office"] = "eth7"
		}
		var want string
		for _, r := range guardRules(node, plan, ifaces, onLab) {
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
	// In a lab without a LAN, only the lines for one are left out.
	none := &ipSandbox{say: guarded("laptop")}
	if err := errors.Join(Guard(ctx, none, aNode("laptop"), nil), CheckGuard(ctx, none, aNode("laptop"), nil)); err != nil {
		t.Error(err)
	}
	if want := "rule add pref 100 iif tailscale0 lookup 171\n"; !strings.Contains(none.guard, want) || strings.Contains(none.guard, "10.2") {
		t.Errorf("without a LAN, laptop was given:\n%s", none.guard)
	}
}

// Each rule of the guard is missed when it alone isn't there, though every
// question about a packet is answered as before: on a node without a default
// route, a packet for another network goes nowhere either way.
func TestCheckGuardMissesEachRule(t *testing.T) {
	ctx, plan := context.Background(), twoLANs(t)
	for node, ifaces := range map[string]map[string]string{"laptop": {}, "office-router": {"lan-office": "eth7"}} {
		inPlace := guarded(node)
		for _, r := range guardRules(node, plan, ifaces, onLab) {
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

// Nothing goes before a whole guard, though every question about a packet is
// answered as before: they ask about one address in each range.
func TestCheckGuardMissesNothingBeforeIt(t *testing.T) {
	const (
		tcp   = "50: from all to 10.20.0.128/25 iif tailscale0 ipproto tcp dport 443 lookup main"
		first = "0: from all iif tailscale0 lookup main"
		inIt  = "10.20.0.128/25 dev eth0 table 171 scope link"
		toLab = "102: from all to 10.99.0.0/16 lookup main"
		local = "10.99.0.0/16 dev eth0 table local scope link"
	)
	// The node would take these packets itself, and answer a ping in the place of
	// whoever has the address.
	takes := []string{
		"local 10.20.0.0/25 dev lo table local scope host", // a part of a LAN
		"local 10.20.0.15 dev lo table local scope host",   // the printer
		"local 10.99.0.1 dev lo table local scope host",    // past the LANs
		"local 172.18.0.5 dev eth0 table local scope host", // another node
		"local 172.18.0.0/16 dev lo table local scope host",
		"local 127.0.0.0/7 dev lo table local scope host",
		"local default dev lo table local scope host",
		"local 10.20.0.255 dev lo table local scope host", // only ever a broadcast
		"broadcast 10.20.0.15 dev eth0 table local scope link",
		"broadcast 10.20.0.0/25 dev eth0 table local scope link",
	}
	for node, lines := range map[string][]string{"laptop": {tcp, first, inIt, local, toLab}, "office-router": {tcp, first, inIt, local, toLab, "101: from all to 10.99.0.0/16 lookup main"}} {
		if node == "laptop" {
			// The router's own address is the router's alone.
			lines = append(lines, "local 10.20.0.254 dev lo table local scope host")
		}
		for _, line := range slices.Concat(lines, takes) {
			inPlace := guarded(node)
			sb := &ipSandbox{say: func(command string) (string, string, int) {
				out, stderr, code := inPlace(command)
				if command == "ip -4 -batch -" {
					out += line + " \n"
				}
				return out, stderr, code
			}}
			if err := CheckGuard(context.Background(), sb, aNode(node), twoLANs(t)); err == nil || !strings.Contains(err.Error(), "node "+node+": its kernel has \""+line+"\", which goes before the guard") {
				t.Errorf("%s with %q: %v", node, line, err)
			}
		}
	}
	for _, after := range []string{"0: from all lookup local", "5210: from all fwmark 0x80000/0xff0000 lookup main", "default via 172.18.0.1 dev eth0", "10.0.0.0/8 dev tailscale0 table 52", "local 100.64.0.2 dev tailscale0 table local proto kernel scope host src 100.64.0.2"} {
		if goesBefore(after, []nodeAddr{{"tailscale0", netip.MustParsePrefix("100.64.0.2/32")}}) {
			t.Errorf("%q is taken for one that goes before the guard", after)
		}
	}
}

// onBridge is what ip says of links when this one is on a bridge.
func onBridge(links, iface string) string {
	var out strings.Builder
	for line := range strings.Lines(links) {
		if strings.Contains(line, ": "+iface+"@") {
			line = strings.Replace(line, "macvlan mode bridge bcqueuelen 1000 usedbcqueuelen 1000", "veth", 1)
		}
		out.WriteString(line)
	}
	return out.String()
}

// The computer can be on the lab's own network only where that's the way out,
// as on the Tailscale engine. It's never on a LAN.
func TestCheckGuardAndTheComputer(t *testing.T) {
	const out = "ip route get 192.0.2.77 mark 0x80000"
	for name, tc := range map[string]struct{ iface, wayOut, want string }{
		"the lab's own, on macvlan":               {"", "", ""},
		"the lab's own is the way out":            {"eth0", "eth0", ""},
		"the lab's own, without a way out":        {"eth0", "", "its interface eth0 on the lab's own network isn't a macvlan one"},
		"the lab's own, with another way out":     {"eth0", "out0", "its interface eth0 on the lab's own network isn't a macvlan one"},
		"the lab's own, and nobody knows the way": {"eth0", "?", "asking its kernel about 192.0.2.77"},
	} {
		for _, node := range []string{"laptop", "office-router"} {
			inPlace := guarded(node)
			sb := &ipSandbox{say: func(command string) (string, string, int) {
				switch {
				case command == "ip -o -d link show":
					links, _, _ := inPlace(command)
					return onBridge(links, tc.iface), "", 0
				case command == out && tc.wayOut == "":
					return "", "RTNETLINK answers: Network unreachable\n", 2
				case command == out && tc.wayOut == "?":
					return "", "Cannot open netlink socket\n", 1
				case command == out:
					return "192.0.2.77 via 172.18.0.1 dev " + tc.wayOut + " src 172.18.0.4 mark 0x80000 uid 0 \n    cache \n", "", 0
				}
				return inPlace(command)
			}}
			for what, check := range map[string]func(context.Context, sandbox.Sandbox, sandbox.Node, []LAN) error{"Guard": Guard, "CheckGuard": CheckGuard} {
				err := check(context.Background(), sb, aNode(node), twoLANs(t))
				if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), "node "+node+": "+tc.want)) {
					t.Errorf("%s: %s on %s: %v, want %q", name, what, node, err, tc.want)
				}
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
		links = "ip -o -d link show"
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
		"it doesn't forward":              {"office-router", toLAN, "", "RTNETLINK answers: Host is unreachable", 2, "doesn't pass traffic from the tailnet on to the LAN office"},
		"the wrong interface":             {"office-router", toLAN, by("10.20.0.253", "eth0"), "", 0, "on to eth0 by table main, and that's on eth7 by table 171"},
		"not by the guard":                {"office-router", toLAN, by("10.20.0.253", "eth7"), "", 0, "on to eth7 by table main, and that's on eth7 by table 171"},
		"past the LAN":                    {"office-router", past, by("192.0.2.77", "eth0"), "", 0, "past what's behind it, for 192.0.2.77 to eth0"},
		"a device without a LAN, past it": {"laptop", past, by("192.0.2.77", "eth0"), "", 0, "past what's behind it, for 192.0.2.77 to eth0"},
		"to the lab's network":            {"office-router", toLab, by("172.18.0.1", "eth0"), "", 0, "past what's behind it, for 172.18.0.1 to eth0"},
		"not on its LAN":                  {"office-router", addrs, strings.Replace(routerAddrs, "10.20.0.254/", "10.20.0.25/", 1), "", 0, "0 of its interfaces have 10.20.0.254"},
		"on its LAN twice":                {"office-router", addrs, routerAddrs + "9: eth9    inet 10.20.0.254/24 scope global eth9\n", "", 0, "2 of its interfaces have 10.20.0.254"},
		"its LAN on a bridge":             {"office-router", links, onBridge(routerLinks, "eth7"), "", 0, "interface eth7 on the LAN office (10.20.0.0/24) isn't a macvlan one"},
		"only another one is macvlan":     {"office-router", links, strings.Replace(routerLinks, "7: eth7@", "7: eth70@", 1), "", 0, "interface eth7 on the LAN office (10.20.0.0/24) isn't a macvlan one"},
		"a macvlan one of another mode":   {"office-router", links, strings.ReplaceAll(routerLinks, "mode bridge", "mode passthru"), "", 0, "interface eth7 on the LAN office (10.20.0.0/24) isn't a macvlan one"},
		"not on the lab's":                {"office-router", addrs, strings.Replace(routerAddrs, "172.18.0.4/", "172.18.0.40/", 1), "", 0, "0 of its interfaces have 172.18.0.4"},
		"no addresses it can read":        {"office-router", addrs, "", "", 0, "0 of its interfaces have 10.20.0.254"},
		"its own, to the tunnel":          {"office-router", mine, by("10.20.0.253", "tailscale0"), "", 0, "its own traffic for the LAN office (10.20.0.0/24) to tailscale0 by table main"},
		"its own, by luck":                {"office-router", mine, by("10.20.0.253", "eth7"), "", 0, "its own traffic for the LAN office (10.20.0.0/24) to eth7 by table main"},
		"its own, nowhere":                {"office-router", mine, "", "RTNETLINK answers: Network unreachable", 2, "its own traffic for the LAN office (10.20.0.0/24) to nowhere"},
		"another router's LAN":            {"office-router", other, by("10.21.0.253", "eth0"), "", 0, "for the LAN annex (10.21.0.0/24) out of eth0"},
		"a device's own traffic":          {"laptop", other, by("10.21.0.253", "eth0"), "", 0, "for the LAN annex (10.21.0.0/24) out of eth0"},
		"a peer that left":                {"laptop", own, by("100.100.100.100", "eth0"), "", 0, "for the tailnet out of eth0"},
		"no rules listed":                 {"laptop", rules, "", "", 0, "the guard around the lab isn't whole"},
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
