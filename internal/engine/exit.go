package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/bulkhead-labs/tailsuite/internal/model"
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

// narrowed are the lines that make an exit node's address on the stand-in's network
// a /32. Tailscale's client doesn't forward to a network that its device is on, so
// with the address as Docker gives it, nobody would get through. They come before
// the guard's own, since a route goes with the address it has.
func narrowed(device string, plan []LAN, addrs []nodeAddr) string {
	in, ok := standInOf(plan, device)
	if !ok {
		return ""
	}
	var out string
	for _, a := range addrs {
		if a.own.Addr() == in.RouterIP && !a.own.IsSingleIP() {
			out += fmt.Sprintf("addr del %s dev %s\naddr add %s/32 dev %s\n", a.own, a.iface, in.RouterIP, a.iface)
		}
	}
	return out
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
