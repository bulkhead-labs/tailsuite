package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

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
	// internet makes it the network of the lab's stand-in for the internet, whose
	// router is the exit node (exit.go). Only StandInAt makes one.
	internet bool
}

// PlanLANs chooses the lab's own two addresses on each LAN: the highest that no
// machine has. An IPv6 LAN isn't built, since every path to one is REFUSED
// (0066).
func PlanLANs(lans []model.LAN) ([]LAN, error) {
	var out []LAN
	var errs []error
	for _, l := range lans {
		if !l.Range.Addr().Is4() {
			continue
		}
		var free []netip.Addr
		for a := lastIPv4(l.Range).Prev(); len(free) < 2 && l.Range.Contains(a) && a != l.Range.Addr(); a = a.Prev() {
			if !slices.ContainsFunc(l.Machines, func(m model.Machine) bool { return m.IP == a }) {
				free = append(free, a)
			}
		}
		if len(free) < 2 {
			errs = append(errs, fmt.Errorf("lan %s: the lab needs 2 addresses in %s for itself, and its machines leave %d. Take a machine out of lab.yaml", l.Name, l.Range, len(free)))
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
	standIn  sandbox.Node // the zero Node without an exit node
}

// StartLANs creates the LANs' networks, then starts their machines. Start them
// before the lab's own network: Docker picks that one's range around those it
// has, and the sandbox then keeps the computer off that one too. image is the
// pinned Tailscale image, of which a machine runs nothing.
func StartLANs(ctx context.Context, sb sandbox.Sandbox, plan []LAN, image string, agentBinary []byte) (*LANs, error) {
	l := &LANs{plan: plan}
	for _, lan := range plan {
		n, err := sb.CreateNetwork(ctx, sandbox.NetworkSpec{Name: lan.network(), Range: lan.Range, Spare: lan.Spare})
		if err != nil {
			return nil, lan.failed(err)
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
				return nil, lan.failed(err)
			}
			if lan.internet {
				l.standIn = n
				continue
			}
			l.machines = append(l.machines, n)
		}
	}
	return l, nil
}

// network is the name of the LAN's network in the sandbox. The prefix keeps it
// apart from the lab's own network, and from the stand-in's, whatever the LAN is
// called.
func (l LAN) network() string {
	if l.internet {
		return standInNetwork
	}
	return "lan-" + l.Name
}

// String is what an error calls it.
func (l LAN) String() string {
	if l.internet {
		return fmt.Sprintf("the lab's stand-in for the internet (%s)", l.Range)
	}
	return fmt.Sprintf("the LAN %s (%s)", l.Name, l.Range)
}

// failed says of an error in building it which one it is, as lab.yaml has it.
func (l LAN) failed(err error) error {
	if l.internet {
		return fmt.Errorf("the lab's stand-in for the internet: %w", err)
	}
	return fmt.Errorf("lan %s: %w", l.Name, err)
}

// Machines are the LANs' machines, in the plan's order. The stand-in for the
// internet isn't one of them.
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
		if lan.internet {
			spec.Entrypoint = narrowFirst(lan, spec.Entrypoint)
		}
	}
	return spec
}

const (
	// guardTable is the routing table of the guard: what comes from the tailnet
	// goes by it alone.
	guardTable = "171"
	// guardLastRule is the last of the guard's rules, by its number.
	guardLastRule = 102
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

// Guard keeps a device's traffic inside the lab (0068). A lab with LANs has it,
// and one whose devices have internet (0070). Run it on every device before it
// joins, and CheckGuard once it has:
//
//   - What a device gets from the tailnet goes to a LAN that it's the router of,
//     or is rejected, whatever routes it advertises.
//   - What any device sends to a LAN goes through the tunnel or to the router's
//     own LAN, and what it sends to the tailnet goes through the tunnel.
//     Otherwise it's rejected.
//   - What it sends to the lab's own network goes there, also when a route it
//     takes has that range in it: the lab's name lookups go that way.
//
// The stand-in for the internet is one more LAN here, whose router is the exit
// node. That one gets more: see exit.go.
//
// Without it, the first two would go out of the default route that nodes with
// internet have, to whatever real network has these addresses. It's routing rules
// in the device's own network namespace, set with the NET_ADMIN it already has.
func Guard(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, plan []LAN) error {
	addrs, err := addrsOf(ctx, sb, node)
	if err != nil {
		return err
	}
	ifaces, lab, err := lanIfaces(ctx, sb, node, plan, addrs)
	if err != nil {
		return err
	}
	rules := guardRules(node.Name, plan, ifaces, lab)
	if err := setRules(ctx, sb, node, narrowed(node.Name, plan, addrs)+lines(rules)); err != nil {
		return err
	}
	if _, isExit := standInOf(plan, node.Name); isExit {
		if err := setRules(ctx, sb, node, lines(guardRulesIPv6), "-6"); err != nil {
			return err
		}
		// It has another one now.
		if addrs, err = addrsOf(ctx, sb, node); err != nil {
			return err
		}
	}
	if err := checkRules(ctx, sb, node, rules, addrs); err != nil {
		return err
	}
	if err := checkExitSet(ctx, sb, node, plan, addrs); err != nil {
		return err
	}
	return checkOwnTraffic(ctx, sb, node, plan, ifaces)
}

// setRules gives a node's kernel lines of ip's.
func setRules(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, batch string, family ...string) error {
	// ip stops at the first line that the kernel doesn't take.
	if _, err := ip(ctx, sb, node, batch, append(family, "-batch", "-")...); err != nil {
		return fmt.Errorf("node %s: setting the guard around the lab: %w", node.Name, err)
	}
	return nil
}

// lines are what ip is given to set rules.
func lines(rules []guardRule) string {
	var batch strings.Builder
	for _, r := range rules {
		batch.WriteString(r.set + "\n")
	}
	return batch.String()
}

// A guardRule is one line of the guard: what `ip -batch` is given, and how ip
// lists it once the kernel has it.
type guardRule struct{ set, listed string }

// guardRules are the guard's lines for one device. ifaces are its interfaces on
// the LANs that it's the router of, by the network's name (LAN.network), and lab its
// addresses on the lab's own network.
func guardRules(device string, plan []LAN, ifaces map[string]string, lab []nodeAddr) []guardRule {
	var rules []guardRule
	for _, l := range plan {
		if l.Router == device {
			rules = append(rules, guardRule{
				fmt.Sprintf("route add %s dev %s src %s table %s", l.Range, ifaces[l.network()], l.RouterIP, guardTable),
				fmt.Sprintf("%s dev %s table %s scope link src %s", l.Range, ifaces[l.network()], guardTable, l.RouterIP),
			}, guardRule{
				// Before the tunnel's routes, for a router that also takes another
				// one's wider route.
				fmt.Sprintf("rule add pref 101 to %s lookup %s", l.Range, guardTable),
				fmt.Sprintf("101: from all to %s lookup %s", l.Range, guardTable),
			})
		}
	}
	// On every device, since any may advertise a route, and the computer's setting
	// for passing packets on is a container's too.
	rules = append(rules,
		guardRule{"route add unreachable default table " + guardTable, "unreachable default table " + guardTable},
		guardRule{
			fmt.Sprintf("rule add pref 100 iif %s lookup %s", TailnetInterface, guardTable),
			fmt.Sprintf("100: from all iif %s lookup %s", TailnetInterface, guardTable),
		})
	for _, at := range lab {
		rules = append(rules, guardRule{
			fmt.Sprintf("rule add pref %d to %s lookup main", guardLastRule, at.own.Masked()),
			fmt.Sprintf("%d: from all to %s lookup main", guardLastRule, at.own.Masked()),
		})
	}
	// throw ends the search in the main table. Its metric leaves a router's own
	// route to its LAN in place, and first.
	throw := func(r netip.Prefix) guardRule {
		listed := fmt.Sprintf("throw %s metric 4096", r)
		return guardRule{"route replace " + listed, listed}
	}
	for _, l := range plan {
		rules = append(rules, throw(l.Range))
	}
	return append(rules, throw(tailnetRange))
}

// CheckGuard asks a device's kernel whether the whole guard is in place, and
// whether a router forwards to each of its LANs. It sends nothing. The device
// has to have joined, and to have had Guard. An exit node is asked more: see
// checkExit.
//
// It asks in three ways, since none is enough alone:
//
//   - Whether the device's networks are of the kind that the computer isn't on:
//     a router's LANs, and the lab's own, unless that's the way out. On any
//     other, it could answer in the place of a node that's gone, and what it
//     takes would be past every rule here.
//   - Whether each rule is there, and nothing before it. For what a router
//     passes on, that's the whole answer. Where a packet would go can't tell: on
//     a node without a default route, as in headscale's labs, a packet for
//     another network has nowhere to go with the guard or without it.
//   - Where packets would go, for one address in each range that matters. That
//     shows whether a router forwards, and finds a route that goes before a
//     device's throw.
func CheckGuard(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, plan []LAN) error {
	addrs, err := addrsOf(ctx, sb, node)
	if err != nil {
		return err
	}
	ifaces, lab, err := lanIfaces(ctx, sb, node, plan, addrs)
	if err != nil {
		return err
	}
	if err := checkRules(ctx, sb, node, guardRules(node.Name, plan, ifaces, lab), addrs); err != nil {
		return err
	}
	if err := checkForwarding(ctx, sb, node, plan, ifaces, lab); err != nil {
		return err
	}
	if err := checkExit(ctx, sb, node, plan, addrs); err != nil {
		return err
	}
	return checkOwnTraffic(ctx, sb, node, plan, ifaces)
}

// CheckGuards is CheckGuard for each device of a lab, all at once.
func CheckGuards(ctx context.Context, sb sandbox.Sandbox, nodes []Node, plan []LAN) error {
	errs := make([]error, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Go(func() { errs[i] = CheckGuard(ctx, sb, n.Sandbox, plan) })
	}
	wg.Wait()
	return errors.Join(errs...)
}

// checkRules asks a device's kernel for its rules and routes, and says which of
// the guard's aren't among them, or what goes before them. addrs are the device's
// addresses. A line that ip words in another way counts as missing, so it can't
// pass for one that's there.
func checkRules(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, rules []guardRule, addrs []nodeAddr) error {
	return checkListed(ctx, sb, node, "-4", rules, func(line string) bool { return goesBefore(line, addrs) })
}

// checkListed is checkRules for one family of addresses. first says whether a line
// that isn't the guard's goes before it.
func checkListed(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, family string, rules []guardRule, first func(line string) bool) error {
	out, err := ip(ctx, sb, node, "rule show\nroute show table all\n", family, "-batch", "-")
	if err != nil {
		return fmt.Errorf("node %s: asking its kernel for the guard around the lab: %w", node.Name, err)
	}
	has := map[string]bool{}
	for line := range strings.Lines(out) {
		// Until the device joins, its rule says "iif tailscale0 [detached]".
		has[strings.Join(strings.Fields(strings.Replace(line, "[detached]", "", 1)), " ")] = true
	}
	var missing, before []string
	for _, r := range rules {
		if !has[r.listed] {
			missing = append(missing, fmt.Sprintf("%q", r.listed))
		}
		delete(has, r.listed)
	}
	if len(missing) > 0 {
		return fmt.Errorf("node %s: the guard around the lab isn't whole: its kernel doesn't have %s", node.Name, strings.Join(missing, ", "))
	}
	for line := range has {
		if first(line) {
			before = append(before, fmt.Sprintf("%q", line))
		}
	}
	if len(before) > 0 {
		slices.Sort(before)
		return fmt.Errorf("node %s: its kernel has %s, which goes before the guard around the lab", node.Name, strings.Join(before, ", "))
	}
	return nil
}

// goesBefore says whether a rule or a route that isn't the guard's can decide in
// its place: a rule up to its last one, a route in its table, or one in the
// kernel's first table that isn't there for one of the node's own addresses. The
// kernel answers a ping itself for whatever a "local" route there covers.
func goesBefore(listed string, addrs []nodeAddr) bool {
	// "100: from all …" is a rule. An IPv6 route has colons too, and a space after the
	// last one where its address ends in "::", but never one colon alone before it.
	if pref, _, ok := strings.Cut(listed, ": "); ok && !strings.Contains(pref, ":") {
		n, err := strconv.Atoi(pref)
		return err != nil || n <= guardLastRule && listed != "0: from all lookup local"
	}
	if f := strings.Fields(listed); tableIs(listed, "local") {
		return !ownRoute(f[0], f[1], addrs)
	}
	return tableIs(listed, guardTable)
}

// tableIs says whether a route is in this table. ip names every one but main.
func tableIs(listed, table string) bool {
	f := strings.Fields(listed)
	i := slices.Index(f, "table")
	return i > 0 && i+1 < len(f) && f[i+1] == table
}

// ownRoute says whether a route in the kernel's first table is one that it has
// for a node's own addresses: each address itself, the whole of the loopback's
// network, and the broadcast address of each network. In older kernels, a
// network's first address is one too.
func ownRoute(kind, to string, addrs []nodeAddr) bool {
	return slices.ContainsFunc(addrs, func(a nodeAddr) bool {
		network := a.own.Masked()
		switch kind {
		case "local":
			return to == a.own.Addr().String() || network.Addr().IsLoopback() && to == network.String()
		case "broadcast":
			return to == lastIPv4(network).String() || to == network.Addr().String()
		}
		return false
	})
}

// checkForwarding asks a device's kernel where packets from the tailnet would go:
// for each LAN that it's the router of there, and by the guard's table. For
// anything else nowhere, not even to the lab's own network, which every device has
// a route to.
func checkForwarding(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, plan []LAN, ifaces map[string]string, lab []nodeAddr) error {
	past := append([]netip.Addr{pastEveryLAN}, pastStandIn(plan, node.Name, lab)...)
	for _, at := range lab {
		past = append(past, neighbour(at.own))
	}
	fromTunnel := []string{"from", fromTailnet.String(), "iif", TailnetInterface}
	for _, l := range plan {
		iface, ok := ifaces[l.network()]
		if !ok {
			continue
		}
		switch got, err := wayOut(ctx, sb, node, l.Spare, fromTunnel...); {
		case err != nil:
			return err
		case got == way{}:
			return fmt.Errorf("node %s doesn't pass traffic from the tailnet on to %s", node.Name, l)
		case got != way{iface, guardTable}:
			return fmt.Errorf("node %s passes traffic for %s on to %s, and that's on %s", node.Name, l, got, way{iface, guardTable})
		}
	}
	for _, to := range past {
		switch got, err := wayOut(ctx, sb, node, to, fromTunnel...); {
		case err != nil:
			return err
		case got != way{}:
			return fmt.Errorf("node %s passes traffic from the tailnet on past what's behind it, for %s to %s", node.Name, to, got)
		}
	}
	return nil
}

// checkOwnTraffic asks a device's kernel where its own traffic would go. To a
// LAN that it's the router of: there, and by the guard's table. To the other
// LANs and to the tailnet, if it didn't go through the tunnel: nowhere.
func checkOwnTraffic(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, plan []LAN, ifaces map[string]string) error {
	for _, l := range plan {
		if iface, ok := ifaces[l.network()]; ok {
			switch got, err := wayOut(ctx, sb, node, l.Spare); {
			case err != nil:
				return err
			case got != way{iface, guardTable}:
				return fmt.Errorf("node %s sends its own traffic for %s to %s, and that's on %s", node.Name, l, got, way{iface, guardTable})
			}
			continue
		}
		switch got, err := wayOut(ctx, sb, node, l.Spare, "mark", bypassMark); {
		case err != nil:
			return err
		case got != way{}:
			return fmt.Errorf("node %s can send traffic for %s out of %s, past the tunnel", node.Name, l, got)
		}
	}
	switch got, err := wayOut(ctx, sb, node, fromTailnet, "mark", bypassMark); {
	case err != nil:
		return err
	case got != way{}:
		return fmt.Errorf("node %s can send traffic for the tailnet out of %s, past the tunnel", node.Name, got)
	}
	return nil
}

// lanIfaces finds a device's interfaces by its addresses, addrs: on the LANs that
// it's the router of, by the network's name, and on the lab's own network. (A LAN may
// be called internet, as the stand-in is. Their networks' names always differ.) It
// checks that the computer isn't on any of them, but for the lab's own where that's
// the way out: there it has a route to every node, and Linux doesn't answer in a
// node's place for what it would send back the way it came.
func lanIfaces(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, plan []LAN, addrs []nodeAddr) (map[string]string, []nodeAddr, error) {
	apart, err := macvlans(ctx, sb, node)
	if err != nil {
		return nil, nil, err
	}
	shared := func(at nodeAddr, network string) error {
		return fmt.Errorf("node %s: its interface %s on %s isn't a macvlan one, so the computer that runs the lab may be on that network too, and answer in the place of a node that's gone", node.Name, at.iface, network)
	}
	ifaces := map[string]string{}
	for _, l := range plan {
		if l.Router != node.Name {
			continue
		}
		at, err := find(node, addrs, l.RouterIP)
		if err != nil {
			return nil, nil, err
		}
		if !slices.Contains(apart, at.iface) {
			return nil, nil, shared(at, l.String())
		}
		ifaces[l.network()] = at.iface
	}
	var lab []nodeAddr
	for _, name := range slices.Sorted(maps.Keys(node.Addrs)) {
		if slices.ContainsFunc(plan, func(l LAN) bool { return l.network() == name }) {
			continue
		}
		at, err := find(node, addrs, node.Addrs[name])
		if err != nil {
			return nil, nil, err
		}
		if !slices.Contains(apart, at.iface) {
			switch out, err := wayOut(ctx, sb, node, pastEveryLAN, "mark", bypassMark); {
			case err != nil:
				return nil, nil, err
			case out.dev != at.iface:
				return nil, nil, shared(at, "the lab's own network")
			}
		}
		lab = append(lab, at)
	}
	if len(lab) == 0 {
		return nil, nil, fmt.Errorf("node %s has no address on the lab's own network, so nothing shows whether it passes traffic from the tailnet on to there", node.Name)
	}
	return ifaces, lab, nil
}

// A nodeAddr is an address of a node, with the size of its network, and the
// interface that has it.
type nodeAddr struct {
	iface string
	own   netip.Prefix
}

// macvlans are a node's interfaces on networks that the computer isn't on: what
// a node sends into a macvlan one goes to the network's other nodes, and to
// nothing else. The kind is read from each line, since ip ignores a filter for
// it when it shows addresses.
func macvlans(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node) ([]string, error) {
	out, err := ip(ctx, sb, node, "", "-o", "-d", "link", "show")
	if err != nil {
		return nil, fmt.Errorf("node %s: asking its kernel for its interfaces: %w", node.Name, err)
	}
	var names []string
	for line := range strings.Lines(out) {
		// 7: eth1@if6: <BROADCAST,…> mtu 1500 … macvlan mode bridge …
		if f := strings.Fields(line); len(f) > 1 && strings.Contains(line, " macvlan mode bridge ") {
			name, _, _ := strings.Cut(strings.TrimSuffix(f[1], ":"), "@")
			names = append(names, name)
		}
	}
	return names, nil
}

func addrsOf(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node) ([]nodeAddr, error) {
	out, err := ip(ctx, sb, node, "", "-o", "-4", "addr", "show")
	if err != nil {
		return nil, fmt.Errorf("node %s: asking its kernel for its addresses: %w", node.Name, err)
	}
	var addrs []nodeAddr
	for line := range strings.Lines(out) {
		// 7: eth1    inet 10.20.0.254/24 brd …
		f := strings.Fields(line)
		if len(f) < 4 || f[2] != "inet" {
			continue
		}
		if own, err := netip.ParsePrefix(f[3]); err == nil {
			addrs = append(addrs, nodeAddr{f[1], own})
		}
	}
	return addrs, nil
}

// find finds a node's interface by its address. Docker doesn't number them in
// the order a node joins its networks.
func find(node sandbox.Node, addrs []nodeAddr, addr netip.Addr) (nodeAddr, error) {
	var at []nodeAddr
	for _, a := range addrs {
		if a.own.Addr() == addr {
			at = append(at, a)
		}
	}
	if len(at) != 1 {
		return nodeAddr{}, fmt.Errorf("node %s: %d of its interfaces have %s, not one", node.Name, len(at), addr)
	}
	return at[0], nil
}

// neighbour is another address on the network of own, a node's address there.
func neighbour(own netip.Prefix) netip.Addr {
	a := own.Masked().Addr().Next()
	if a == own.Addr() {
		return a.Next()
	}
	return a
}

// A way is where a kernel would send a packet, and the routing table that says
// so. The zero way is nowhere: the kernel would reject it.
type way struct{ dev, table string }

func (w way) String() string {
	if w == (way{}) {
		return "nowhere"
	}
	return w.dev + " by table " + w.table
}

// wayOut asks a node's kernel where a packet for to would go, and sends nothing.
// Any other answer than a way or a rejection is an error, so that a question the
// kernel couldn't answer never passes for a rejection. And a rejection doesn't
// say what rejects: the guard, or a node that has no route there anyway.
func wayOut(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, to netip.Addr, packet ...string) (way, error) {
	out, err := ip(ctx, sb, node, "", append([]string{"route", "get", to.String()}, packet...)...)
	var failed *ipError
	if errors.As(err, &failed) && failed.rejected() {
		return way{}, nil
	}
	if err != nil {
		return way{}, fmt.Errorf("node %s: asking its kernel about %s: %w", node.Name, to, err)
	}
	// 10.20.0.15 from 100.64.0.9 dev eth1 table 171 …
	f := strings.Fields(out)
	after := func(word string) string {
		if i := slices.Index(f, word); i >= 0 && i+1 < len(f) {
			return f[i+1]
		}
		return ""
	}
	w := way{after("dev"), after("table")}
	if w.dev == "" || f[0] != to.String() {
		return way{}, fmt.Errorf("node %s: asking its kernel about %s: it answered %q", node.Name, to, out)
	}
	// ip names every table but this one.
	if w.table == "" {
		w.table = "main"
	}
	return w, nil
}

// ip runs iproute2's ip in a node and returns what it printed, up to its error if
// it has one.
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
		return stdout.String(), &ipError{args: args, code: code, stderr: strings.TrimSpace(stderr.String())}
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
// EHOSTUNREACH or ENETUNREACH, in musl's words or in glibc's. For a batch, ip adds
// a line that says which command it was.
func (e *ipError) rejected() bool {
	first, _, _ := strings.Cut(e.stderr, "\n")
	why, ok := strings.CutPrefix(first, "RTNETLINK answers: ")
	return ok && slices.Contains([]string{"Host is unreachable", "Network unreachable", "No route to host", "Network is unreachable"}, why)
}
