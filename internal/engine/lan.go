package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// LAN is a network behind a subnet router, as a lab builds it (0068): a
// network of its own with the real range, whose machines run the node agent
// alone, and which only the router joins.
type LAN struct {
	model.LAN
	// RouterIP is the router's address on it. The lab chooses it, since nothing
	// depends on it.
	RouterIP netip.Addr
	// Spare is an address that nothing has (sandbox.NetworkSpec.Spare).
	Spare netip.Addr
}

// PlanLANs chooses the lab's own two addresses on each LAN: the highest that
// neither a machine nor this computer has. own is what docker.CheckRanges gives:
// a host on a network with the same range may answer for its address on the
// lab's too. Where own isn't known, that can't be avoided. An IPv6 LAN isn't
// built, since every path to one is REFUSED (0066).
func PlanLANs(lans []model.LAN, own sandbox.HostAddrs) ([]LAN, error) {
	var out []LAN
	var errs []error
	for _, l := range lans {
		if !l.Range.Addr().Is4() {
			continue
		}
		var free []netip.Addr
		for a := lastIPv4(l.Range).Prev(); len(free) < 2 && l.Range.Contains(a) && a != l.Range.Addr(); a = a.Prev() {
			if !(own.Known && slices.Contains(own.Addrs, a)) && !slices.ContainsFunc(l.Machines, func(m model.Machine) bool { return m.IP == a }) {
				free = append(free, a)
			}
		}
		if len(free) < 2 {
			errs = append(errs, fmt.Errorf("lan %s: the lab needs 2 addresses in %s for itself, and its machines and this computer leave %d. Run tailsuite on another computer, such as in CI, or take a machine out of lab.yaml", l.Name, l.Range, len(free)))
			continue
		}
		out = append(out, LAN{LAN: l, RouterIP: free[0], Spare: free[1]})
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return out, nil
}

// lastIPv4 is the last address of an IPv4 range, its broadcast address.
func lastIPv4(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	for bit := p.Bits(); bit < 32; bit++ {
		a[bit/8] |= 0x80 >> (bit % 8)
	}
	return netip.AddrFrom4(a)
}

// LANs are a lab's running LANs.
type LANs struct {
	plan     []LAN
	networks []sandbox.Network // in plan's order
	machines []sandbox.Node
}

// StartLANs creates the LANs' networks, then starts their machines. Start them
// before the lab's own network: Docker picks that one's range around those it
// has. image is the pinned Tailscale image, of which a machine runs nothing.
func StartLANs(ctx context.Context, sb sandbox.Sandbox, plan []LAN, image string, agentBinary []byte) (*LANs, error) {
	l := &LANs{plan: plan}
	for _, lan := range plan {
		n, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: lan.network(), Range: lan.Range, Spare: lan.Spare})
		if err != nil {
			return nil, fmt.Errorf("lan %s: %w", lan.Name, err)
		}
		l.networks = append(l.networks, n)
	}
	for i, lan := range plan {
		for _, m := range lan.Machines {
			n, err := sb.StartNode(ctx, sandbox.NodeSpec{
				Name:       m.Name,
				Role:       sandbox.RoleMachine,
				Image:      image,
				Networks:   []sandbox.Network{l.networks[i]},
				Addrs:      map[string]netip.Addr{lan.network(): m.IP},
				Entrypoint: control.Entrypoint(m.Name),
				Files:      []sandbox.File{control.AgentFile(agentBinary)},
			})
			if err != nil {
				return nil, fmt.Errorf("lan %s: %w", lan.Name, err)
			}
			l.machines = append(l.machines, n)
		}
	}
	return l, nil
}

// network is the name of the LAN's network in the sandbox. The prefix keeps it
// apart from the lab's own network, whatever the LAN is called.
func (l LAN) network() string { return "lan-" + l.Name }

// Machines are the LANs' machines, in the plan's order.
func (l *LANs) Machines() []sandbox.Node { return slices.Clone(l.machines) }

// Join puts a device on the LANs it's the router of, and makes it forward. It
// changes nothing for any other device, so an engine calls it for each.
func (l *LANs) Join(spec sandbox.NodeSpec) sandbox.NodeSpec {
	for i, lan := range l.plan {
		if lan.Router != spec.Name {
			continue
		}
		spec.Forward = true
		spec.Networks = append(slices.Clone(spec.Networks), l.networks[i])
		addrs := map[string]netip.Addr{lan.network(): lan.RouterIP}
		maps.Copy(addrs, spec.Addrs)
		spec.Addrs = addrs
	}
	return spec
}

const (
	// guardTable is the routing table of the guard: what comes from the tailnet
	// goes by it alone.
	guardTable = "171"
	// bypassMark is on every packet that tailscaled itself sends, so that it
	// goes by the main routing table and not into the tunnel (tailscale
	// v1.102.5, LinuxBypassMark).
	bypassMark = "0x80000"
)

var (
	// tailnetRange is where every device's tailnet address is.
	tailnetRange = netip.MustParsePrefix("100.64.0.0/10")
	// fromTailnet stands for any device in a question to a router. A node has a
	// route to it through the tunnel once it has joined, whoever its peers are,
	// and a kernel may refuse a packet from an address it has no route to. It's
	// Tailscale's own service address.
	fromTailnet = netip.MustParseAddr("100.100.100.100")
	// pastEveryLAN is an address no LAN can hold: the marker's (project).
	pastEveryLAN = netip.MustParsePrefix(MarkerSource).Addr()
)

// Guard keeps a device's traffic inside the lab, in a lab with LANs (0068).
// Run it on every device before it joins, and CheckGuard once it has:
//
//   - What a router gets from the tailnet goes to one of its own LANs, or is
//     rejected, also where its route is wider than they are.
//   - What any device sends to a LAN goes through the tunnel or to the router's
//     own LAN, and what it sends to the tailnet goes through the tunnel.
//     Otherwise it's rejected.
//
// Without it, both would go out of the default route that nodes with internet
// have, to whatever real network has these addresses. It's routing rules in
// the device's own network namespace, set with the NET_ADMIN it already has.
func Guard(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, plan []LAN) error {
	if len(plan) == 0 {
		return nil
	}
	ifaces := map[string]string{}
	for _, l := range plan {
		if l.Router != node.Name {
			continue
		}
		iface, err := ifaceOf(ctx, sb, node, l.RouterIP)
		if err != nil {
			return err
		}
		ifaces[l.Name] = iface
	}
	// ip stops at the first line that the kernel doesn't take.
	if _, err := ip(ctx, sb, node, guardRules(node.Name, plan, ifaces), "-batch", "-"); err != nil {
		return fmt.Errorf("node %s: setting the guard around its LANs: %w", node.Name, err)
	}
	return checkOwnTraffic(ctx, sb, node, plan)
}

// guardRules are the guard's lines for `ip -batch`. ifaces are the device's own
// interfaces on the LANs that it's the router of.
func guardRules(device string, plan []LAN, ifaces map[string]string) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	for _, l := range plan {
		if l.Router == device {
			line("route add %s dev %s src %s table %s", l.Range, ifaces[l.Name], l.RouterIP, guardTable)
			// Before the tunnel's routes, for a router that also takes another
			// one's wider route.
			line("rule add pref 101 to %s lookup %s", l.Range, guardTable)
		}
	}
	if len(ifaces) > 0 {
		line("route add unreachable default table %s", guardTable)
		line("rule add pref 100 iif %s lookup %s", TailnetInterface, guardTable)
	}
	// throw ends the search in the main table. Its metric leaves a router's own
	// route to its LAN in place, and first.
	for _, l := range plan {
		line("route replace throw %s metric 4096", l.Range)
	}
	line("route replace throw %s metric 4096", tailnetRange)
	return b.String()
}

// CheckGuard asks a device's kernel whether the guard is in place, and whether
// a router forwards to each of its LANs. It sends nothing. The device has to
// have joined.
func CheckGuard(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, plan []LAN) error {
	if len(plan) == 0 {
		return nil
	}
	router := false
	for _, l := range plan {
		if l.Router != node.Name {
			continue
		}
		router = true
		iface, err := ifaceOf(ctx, sb, node, l.RouterIP)
		if err != nil {
			return err
		}
		switch got, err := wayOut(ctx, sb, node, l.Spare, "from", fromTailnet.String(), "iif", TailnetInterface); {
		case err != nil:
			return err
		case got == "":
			return fmt.Errorf("node %s doesn't pass traffic from the tailnet on to its LAN %s (%s)", node.Name, l.Name, l.Range)
		case got != iface:
			return fmt.Errorf("node %s passes traffic for its LAN %s (%s) on to %s, and the LAN is on %s", node.Name, l.Name, l.Range, got, iface)
		}
	}
	if router {
		switch got, err := wayOut(ctx, sb, node, pastEveryLAN, "from", fromTailnet.String(), "iif", TailnetInterface); {
		case err != nil:
			return err
		case got != "":
			return fmt.Errorf("node %s passes traffic from the tailnet on past its LANs, to %s", node.Name, got)
		}
	}
	return checkOwnTraffic(ctx, sb, node, plan)
}

// checkOwnTraffic asks a device's kernel where its own traffic to the other
// LANs and to the tailnet would go if it didn't go through the tunnel:
// nowhere.
func checkOwnTraffic(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, plan []LAN) error {
	for _, l := range plan {
		if l.Router == node.Name {
			continue
		}
		switch got, err := wayOut(ctx, sb, node, l.Spare, "mark", bypassMark); {
		case err != nil:
			return err
		case got != "":
			return fmt.Errorf("node %s can send traffic for the LAN %s (%s) out of %s, past the tunnel", node.Name, l.Name, l.Range, got)
		}
	}
	switch got, err := wayOut(ctx, sb, node, fromTailnet, "mark", bypassMark); {
	case err != nil:
		return err
	case got != "":
		return fmt.Errorf("node %s can send traffic for the tailnet out of %s, past the tunnel", node.Name, got)
	}
	return nil
}

// ifaceOf finds a node's interface by its address. Docker doesn't number them
// in the order a node joins its networks.
func ifaceOf(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, addr netip.Addr) (string, error) {
	out, err := ip(ctx, sb, node, "", "-o", "-4", "addr", "show", "to", addr.String()+"/32")
	if err != nil {
		return "", fmt.Errorf("node %s: finding its interface with %s: %w", node.Name, addr, err)
	}
	// 7: eth1    inet 10.20.0.254/24 brd …
	lines := strings.Split(strings.TrimSpace(out), "\n")
	f := strings.Fields(lines[0])
	if len(lines) != 1 || len(f) < 4 || f[2] != "inet" || !strings.HasPrefix(f[3], addr.String()+"/") {
		return "", fmt.Errorf("node %s: no single interface has %s: %q", node.Name, addr, out)
	}
	return f[1], nil
}

// wayOut asks a node's kernel which interface a packet for to would leave by,
// and sends nothing. It's "" when the kernel would reject the packet. Any other
// answer is an error, so that a question the kernel couldn't answer never
// passes for a rejection.
func wayOut(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, to netip.Addr, packet ...string) (string, error) {
	out, err := ip(ctx, sb, node, "", append([]string{"route", "get", to.String()}, packet...)...)
	var failed *ipError
	if errors.As(err, &failed) && failed.rejected() {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("node %s: asking its kernel about %s: %w", node.Name, to, err)
	}
	// 10.20.0.15 from 100.64.0.9 dev eth1 table 171 …
	f := strings.Fields(out)
	i := slices.Index(f, "dev")
	if i < 0 || i+1 >= len(f) || f[0] != to.String() {
		return "", fmt.Errorf("node %s: asking its kernel about %s: it answered %q", node.Name, to, out)
	}
	return f[i+1], nil
}

// ip runs iproute2's ip in a node and returns what it printed.
func ip(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, stdin string, args ...string) (string, error) {
	var stdout, stderr strings.Builder
	spec := sandbox.ExecSpec{Cmd: append([]string{"ip"}, args...), Stdout: &stdout, Stderr: &stderr}
	if stdin != "" {
		spec.Stdin = strings.NewReader(stdin)
	}
	code, err := sb.Exec(ctx, node, spec)
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", &ipError{args: args, code: code, stderr: strings.TrimSpace(stderr.String())}
	}
	return stdout.String(), nil
}

type ipError struct {
	args   []string
	code   int
	stderr string
}

func (e *ipError) Error() string {
	return fmt.Sprintf("ip %s exited %d: %s", strings.Join(e.args, " "), e.code, e.stderr)
}

// rejected says whether the kernel answered that it would reject the packet:
// EHOSTUNREACH or ENETUNREACH, in musl's words or in glibc's.
func (e *ipError) rejected() bool {
	why, ok := strings.CutPrefix(e.stderr, "RTNETLINK answers: ")
	return ok && slices.Contains([]string{"Host is unreachable", "Network unreachable", "No route to host", "Network is unreachable"}, why)
}
