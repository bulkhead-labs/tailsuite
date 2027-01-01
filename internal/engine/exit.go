package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// The stand-in for the internet, and what an exit node's guard has beside a subnet
// router's (0071). To the guard, the stand-in is a machine on a LAN whose router is
// the exit node (lan.go), so all of that holds for it too.

const (
	// standInNetwork is the name of the stand-in's network in the sandbox.
	standInNetwork = "internet"
	// standInBits is the size of that network.
	standInBits = 28
)

// PlanStandIn chooses a free block of StandInRanges for the stand-in behind an exit
// node: the first that overlaps no LAN of the plan, no route that one of its devices
// advertises or tofu/ turns on, and nothing in taken, the ranges that Docker's
// networks have (docker.Ranges). It creates nothing.
func PlanStandIn(exit string, plan LabPlan, taken []netip.Prefix) (LAN, error) {
	inUse := slices.Clone(taken)
	for _, l := range plan.LANs {
		inUse = append(inUse, l.Range)
	}
	for _, d := range plan.Devices {
		for _, r := range slices.Concat(d.Routes.Advertised, d.Routes.Enabled) {
			// An exit node's own two say nothing about one block.
			if r.Bits() > 0 {
				inUse = append(inUse, r)
			}
		}
	}
	for _, r := range standInRanges {
		for a := r.Addr(); r.Contains(a); a = lastIPv4(netip.PrefixFrom(a, standInBits)).Next() {
			block := netip.PrefixFrom(a, standInBits)
			if !slices.ContainsFunc(inUse, block.Overlaps) {
				return StandInAt(exit, block)
			}
		}
	}
	return LAN{}, fmt.Errorf("the lab needs a free /%d in %s or %s for its stand-in for the internet, and the project's LANs and routes and Docker's networks leave none. Take down another lab, or remove a network that has one", standInBits, standInRanges[0], standInRanges[1])
}

// StandInAt is the stand-in on a block that PlanStandIn chose, such as the one that
// a running lab has. A block outside StandInRanges is an error, so nothing that's
// sent to a stand-in has a real address.
func StandInAt(exit string, block netip.Prefix) (LAN, error) {
	if block.Bits() != standInBits || block != block.Masked() || !slices.ContainsFunc(standInRanges, func(r netip.Prefix) bool { return r.Contains(block.Addr()) }) {
		return LAN{}, fmt.Errorf("the lab's stand-in for the internet can't be on %s: it has to be a /%d in %s or %s, which are reserved for documentation", block, standInBits, standInRanges[0], standInRanges[1])
	}
	if exit == "" {
		return LAN{}, errors.New("the lab's stand-in for the internet has no exit node in front of it")
	}
	lans, err := PlanLANs([]model.LAN{{
		Name: model.Internet, Range: block, Router: exit,
		Machines: []model.Machine{{Name: model.Internet, IP: block.Addr().Next().Next()}},
	}})
	if err != nil {
		return LAN{}, err
	}
	lans[0].internet = true
	return lans[0], nil
}

// Networks are the LANs of a lab with this plan, as PlanLANs has them, and after
// them the network of its stand-in for the internet.
func (p LabPlan) Networks() ([]LAN, error) {
	lans, err := PlanLANs(p.LANs)
	if err != nil || p.Internet == nil {
		return lans, err
	}
	// Made anew, so that no plan has one that StandInAt wouldn't make.
	in, err := StandInAt(p.Internet.Router, p.Internet.Range)
	if err != nil {
		return nil, err
	}
	return append(lans, in), nil
}

// ExitNodeOn says whether the lab's exit node is on: tofu/ lists 0.0.0.0/0 for it.
func (p LabPlan) ExitNodeOn() bool {
	return p.Internet != nil && slices.ContainsFunc(p.Devices, func(d PlanDevice) bool {
		return d.Name == p.Internet.Router && slices.Contains(d.Routes.Enabled, model.ExitRoute)
	})
}

// StandInNode finds the plan's stand-in for the internet among a lab's nodes, and
// false when the plan has none. One that isn't there, or that has another address
// than the plan's, is an error.
func StandInNode(plan []LAN, nodes []sandbox.Node) (LANNode, bool, error) {
	i := slices.IndexFunc(plan, func(l LAN) bool { return l.internet })
	if i < 0 {
		return LANNode{}, false, nil
	}
	in, ip := plan[i], plan[i].Machines[0].IP
	k := slices.IndexFunc(nodes, func(n sandbox.Node) bool { return n.Name == model.Internet && n.Role == sandbox.RoleMachine })
	if k < 0 {
		return LANNode{}, false, fmt.Errorf("the lab has no stand-in for the internet, and the plan has one at %s", ip)
	}
	if got := nodes[k].Addrs[standInNetwork]; got != ip {
		return LANNode{}, false, fmt.Errorf("the lab's stand-in for the internet is at %s, and the plan has it at %s", got, ip)
	}
	return LANNode{Name: model.Internet, IPv4: ip, Range: in.Range, Router: in.Router, RouterIP: in.RouterIP, Sandbox: nodes[k]}, true, nil
}

// A span is the addresses from first to last, both included.
type span struct{ first, last netip.Addr }

func spanOf(first, last string) span {
	return span{netip.MustParseAddr(first), netip.MustParseAddr(last)}
}

var (
	// everyIPv4 and everyIPv6 are the two /0s.
	everyIPv4 = spanOf("0.0.0.0", "255.255.255.255")
	everyIPv6 = spanOf("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
	// publicSpans are headscale 0.29.6's autogroup:internet (util.TheInternet): every
	// IPv4 address and 2000::/3, less the private ranges, Tailscale's own and the
	// link-local one.
	publicSpans = []span{
		spanOf("0.0.0.0", "9.255.255.255"), spanOf("11.0.0.0", "100.63.255.255"), spanOf("100.128.0.0", "169.253.255.255"),
		spanOf("169.255.0.0", "172.15.255.255"), spanOf("172.32.0.0", "192.167.255.255"), spanOf("192.169.0.0", "255.255.255.255"),
		spanOf("2000::", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
	}
)

// spansOf reads a filter's address, prefix, range or "*", and says whether it could.
func spansOf(s string) ([]span, bool) {
	if s == "*" {
		return []span{everyIPv4, everyIPv6}, true
	}
	if lo, hi, ok := strings.Cut(s, "-"); ok {
		first, err1 := netip.ParseAddr(lo)
		last, err2 := netip.ParseAddr(hi)
		return []span{{first, last}}, err1 == nil && err2 == nil && first.BitLen() == last.BitLen() && !last.Less(first)
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		last := p.Masked().Addr().AsSlice()
		for bit := p.Bits(); bit < len(last)*8; bit++ {
			last[bit/8] |= 0x80 >> (bit % 8)
		}
		end, _ := netip.AddrFromSlice(last)
		return []span{{p.Masked().Addr(), end}}, true
	}
	a, err := netip.ParseAddr(s)
	return []span{{a, a}}, err == nil
}

// covered says whether the spans, taken together, have every address of s.
func (s span) covered(by []span) bool {
	for at := s.first; ; {
		var end netip.Addr
		for _, b := range by {
			if b.first.Compare(at) <= 0 && at.Compare(b.last) <= 0 && (!end.IsValid() || end.Less(b.last)) {
				end = b.last
			}
		}
		if !end.IsValid() {
			return false
		}
		if end.Compare(s.last) >= 0 {
			return true
		}
		at = end.Next()
	}
}

// toInternet says whether a rule is one for the internet as a whole, as headscale
// 0.29.6 decides it (matcher.DestsIsTheInternet): its destinations, taken together and
// whatever their ports, have either /0 or all of publicSpans. Like SrcAdmits, it takes
// a destination that it can't read for a yes.
func (r FilterRule) toInternet() bool {
	var to []span
	for _, d := range r.DstPorts {
		s, ok := spansOf(d.IP)
		if !ok {
			return true
		}
		to = append(to, s...)
	}
	return everyIPv4.covered(to) || everyIPv6.covered(to) ||
		!slices.ContainsFunc(publicSpans, func(s span) bool { return !s.covered(to) })
}

// letsIn says whether a filter, the router's, may let a device in to the machine, so
// that the lab has to give it the way there. For the stand-in that takes a rule for
// the internet as a whole. headscale gives nobody an exit node for a rule that has
// only some of it, such as every public IPv4 address and no IPv6 one, though the
// stand-in's may be among them. Waiting for that would never end, and a path that such
// a rule touches is REFUSED (0071).
func (s Served) letsIn(f Filter, from netip.Addr) bool {
	if s.Route != model.ExitRoute {
		return f.Admits(from, 0, 0, s.IPv4)
	}
	return slices.ContainsFunc(f.Rules, func(r FilterRule) bool {
		return Filter{Rules: []FilterRule{r}}.Admits(from, 0, 0, s.IPv4) && r.toInternet()
	})
}

const (
	standInMarkerNote = "tailsuite's readiness marker for the lab's stand-in for the internet: from an address no node holds, so it allows nothing"
	// reversedMarkerNote labels a marker of WithReversedMarkers.
	reversedMarkerNote = "tailsuite's sign that the route to this machine is on: from the machine's own address, which no device holds, to its router, so it allows nothing"
)

// WithReversedMarkers adds a marker the other way round for each machine: from its
// address to its router's, on the machines' marker port. headscale lists a route in
// a router's own network map only where the router itself has to do with a rule for
// it, and this is one. An exit node that's a router too needs that as its sign: its
// filter holds the machine's marker also with the LAN's route off (0071).
func WithReversedMarkers(src []byte, port uint16, machines []Served, router netip.Addr) ([]byte, []PatchOp, error) {
	if len(machines) == 0 {
		return src, nil, nil
	}
	f, err := policy.Parse(src)
	if err != nil {
		return nil, nil, err
	}
	grants, ok := f.FilePointer("/grants")
	if !ok {
		return nil, nil, errors.New("the policy has no marker yet")
	}
	var ops []PatchOp
	for _, m := range machines {
		op, err := grantOf(grants, m.IPv4.String(), router.String(), port, reversedMarkerNote)
		if err != nil {
			return nil, nil, err
		}
		ops = append(ops, op)
	}
	out, err := ApplyPatch(src, ops)
	return out, ops, err
}

// StandIn is the running stand-in for the internet, and false when the plan has none.
func (l *LANs) StandIn() (sandbox.Node, bool) { return l.standIn, l.standIn.Name != "" }

// standInOf is the stand-in that a device is the exit node of.
func standInOf(plan []LAN, device string) (LAN, bool) {
	i := slices.IndexFunc(plan, func(l LAN) bool { return l.internet && l.Router == device })
	if i < 0 {
		return LAN{}, false
	}
	return plan[i], true
}

// narrowFirst is an exit node's command, which makes its address on the stand-in's
// network a /32 before it starts anything. Tailscale's client doesn't forward to a
// network that its device is on, so with the address as Docker gives it, nobody would
// get through. And tailscaled takes a change of an address for a change of network, and
// closes its connections about a second later. Where that change came right before the
// device joined, the client registered a second time with a key that was spent, and
// never joined.
func narrowFirst(in LAN, command []string) []string {
	if len(command) == 0 {
		return command
	}
	const script = `i=$(ip -o -4 addr show to "$1" | awk '{print $2}') && ip addr del "$1/$2" dev "$i" && ip addr add "$1/32" dev "$i" && shift 2 && exec "$@"`
	return append([]string{"sh", "-c", script, "sh", in.RouterIP.String(), strconv.Itoa(in.Range.Bits())}, command...)
}

const (
	// narrowBound is how long an exit node's container has for narrowFirst, which took
	// less than 0.1 s, and narrowPoll how often Guard looks.
	narrowBound = 15 * time.Second
	narrowPoll  = 50 * time.Millisecond
)

// narrowed are a device's addresses, for an exit node once narrowFirst is done with
// them. A container counts as started before its command has done anything, and what
// the guard sets on an interface goes when its address does.
func narrowed(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, plan []LAN) ([]nodeAddr, error) {
	in, ok := standInOf(plan, node.Name)
	if !ok {
		return addrsOf(ctx, sb, node)
	}
	ctx, cancel := context.WithTimeout(ctx, narrowBound)
	defer cancel()
	for has := "none"; ; {
		addrs, err := addrsOf(ctx, sb, node)
		if err != nil {
			return nil, err
		}
		// Between its two steps there's no such address.
		if at, err := find(node, addrs, in.RouterIP); err == nil {
			if at.own.IsSingleIP() {
				return addrs, nil
			}
			has = at.own.String()
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("node %s: its container didn't make its address on %s a /32, and it has %s: %w", node.Name, in, has, ctx.Err())
		case <-time.After(narrowPoll):
		}
	}
}

var (
	// guardRulesIPv6 are for an exit node alone: it offers ::/0 too, and there's no
	// stand-in for that. What it gets over IPv6 to pass on is rejected.
	guardRulesIPv6 = []guardRule{
		{"route add unreachable default table " + guardTable, "unreachable default dev lo table " + guardTable + " metric 1024 pref medium"},
		{
			fmt.Sprintf("rule add pref 100 iif %s lookup %s", TailnetInterface, guardTable),
			fmt.Sprintf("100: from all iif %s lookup %s", TailnetInterface, guardTable),
		},
	}
	// fromTailnetIPv6 is fromTailnet's other address.
	fromTailnetIPv6 = netip.MustParseAddr("fd7a:115c:a1e0::53")
	// anyIPv6 stands for the internet over IPv6. It's reserved for documentation
	// (RFC 3849).
	anyIPv6 = netip.MustParseAddr("2001:db8::1")
)

// pastStandIn are public addresses that an exit node must not pass anything on to: in
// each of the ranges that the stand-in could be in, the first and the last one that's
// on none of the device's own networks. Its own LANs may be in those ranges too, and
// it does pass traffic on to them. lab is where it's on the lab's own network, which
// checkForwarding asks about itself. Where a range has no such address,
// pastEveryLAN is still one.
func pastStandIn(plan []LAN, device string, lab []nodeAddr) []netip.Addr {
	if _, ok := standInOf(plan, device); !ok {
		return nil
	}
	var own []netip.Prefix
	for _, l := range plan {
		if l.Router == device {
			own = append(own, l.Range)
		}
	}
	for _, at := range lab {
		own = append(own, at.own.Masked())
	}
	past := func(a netip.Addr) bool {
		return !slices.ContainsFunc(own, func(r netip.Prefix) bool { return r.Contains(a) })
	}
	var out []netip.Addr
	for _, r := range standInRanges {
		first, last := r.Addr().Next(), lastIPv4(r).Prev()
		for first.Less(last) && !past(first) {
			first = first.Next()
		}
		for first.Less(last) && !past(last) {
			last = last.Prev()
		}
		if past(first) {
			out = append(out, first)
		}
		if first != last {
			out = append(out, last)
		}
	}
	return out
}

// checkExitSet checks the parts of the guard that only an exit node has, which can
// be asked for before it joins: its address, and its rules for IPv6.
func checkExitSet(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, plan []LAN, addrs []nodeAddr) error {
	in, ok := standInOf(plan, node.Name)
	if !ok {
		return nil
	}
	at, err := find(node, addrs, in.RouterIP)
	if err != nil {
		return err
	}
	if !at.own.IsSingleIP() {
		return fmt.Errorf("node %s: its address on %s is %s, not a /32. Tailscale's client doesn't forward to a network that it's on, so nobody would get through", node.Name, in, at.own)
	}
	return checkListed(ctx, sb, node, "-6", guardRulesIPv6, goesBeforeIPv6)
}

// goesBeforeIPv6 is goesBefore for IPv6. The kernel's first table isn't looked at:
// what a route there covers stays in the node, and nothing over IPv6 is probed.
func goesBeforeIPv6(listed string) bool {
	return !tableIs(listed, "local") && goesBefore(listed, nil)
}

// checkExit is checkExitSet for an exit node that has joined, and asks its kernel
// whether it would pass anything on over IPv6. checkForwarding has the rest: that it
// passes traffic on to the stand-in, and not to the addresses of pastStandIn.
func checkExit(ctx context.Context, sb sandbox.Sandbox, node sandbox.Node, plan []LAN, addrs []nodeAddr) error {
	if _, ok := standInOf(plan, node.Name); !ok {
		return nil
	}
	if err := checkExitSet(ctx, sb, node, plan, addrs); err != nil {
		return err
	}
	switch got, err := wayOut(ctx, sb, node, anyIPv6, "from", fromTailnetIPv6.String(), "iif", TailnetInterface); {
	case err != nil:
		return err
	case got != way{}:
		return fmt.Errorf("node %s passes traffic from the tailnet on over IPv6, for %s to %s", node.Name, anyIPv6, got)
	}
	return nil
}
