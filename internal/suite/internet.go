package suite

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// The internet, behind an exit node (decision 0071): who names it, which device
// pairs with it, and what a path to it needs. It's one destination, model.Internet,
// and no source. It's there only for a project with an exit node, so that no other
// project's tests change. The matrix and the baseline don't have it yet (#173, #146).

// CauseOwnExit is the cause code of a test whose only source is an exit node
// itself, which can't use another one.
const CauseOwnExit = "own-exit"

const autogroupInternet = "autogroup:internet"

// isInternet says whether the end of a path is the internet. No device or machine has
// its name in a project with an exit node.
func (r *Resolver) isInternet(to string) bool {
	return to == model.Internet && r.hasExitNode()
}

// hasExitNode is asked for every rule that's read, so it copies nothing.
func (r *Resolver) hasExitNode() bool {
	return slices.ContainsFunc(r.t.Devices, func(d model.Device) bool { return d.ExitNode })
}

// exitNodesOn are the ones that are on.
func exitNodesOn(t model.Tailnet) []string {
	var out []string
	for _, d := range t.Devices {
		if d.ExitNodeOn() {
			out = append(out, d.Name)
		}
	}
	return out
}

// ExitNode is the exit node that every path to the internet goes by: the one that's on
// or, when none is, the first there is. Two that are on are both in on, and then nothing
// says which a device uses. It's "" for a project without one.
func ExitNode(t model.Tailnet) (name string, on []string) {
	if on = exitNodesOn(t); len(on) > 0 {
		return on[0], on
	}
	if i := slices.IndexFunc(t.Devices, func(d model.Device) bool { return d.ExitNode }); i >= 0 {
		name = t.Devices[i].Name
	}
	return name, nil
}

// NamingInternet says whether a rule's destination names the internet, in a project
// where something leads there.
func (r *Resolver) NamingInternet(id string) Naming {
	if !r.hasExitNode() {
		return NamesNot
	}
	return r.namesInternet(id, AsDestination).Naming
}

// JoinsInternet lists the devices that a rule's source and destination join with the
// internet, or may join, as JoinsMachines does for a machine. An exit node isn't one
// of them.
func (r *Resolver) JoinsInternet(src, dst string) []Joined {
	to := r.NamingInternet(dst)
	if to == NamesNot {
		return nil
	}
	var out []Joined
	for i, from := range r.Naming(src, AsSource) {
		if d := r.t.Devices[i]; from != NamesNot && !d.ExitNode {
			out = append(out, Joined{Pair: Pair{From: d.Name, To: model.Internet}, Sure: from == Names && to == Names})
		}
	}
	return out
}

// namesInternet is names for the internet, as namesMachine is for a machine.
func (r *Resolver) namesInternet(id string, side Side) reading {
	return r.namesBehind(id, side, surely(true), addressOnInternet)
}

// notInternet are the ranges that hold no address of the internet, as Tailscale
// defines autogroup:internet: 0.0.0.0/0 and 2000::/3, less the private ranges, its
// own and the link-local one
// (https://tailscale.com/docs/reference/targets-and-selectors, read 2026-12-31).
// It leaves out no other IPv4 range, so loopback and what's reserved for
// documentation aren't here: a rule for one makes exit nodes available. An IPv6
// range outside 2000::/3 that isn't here can't be told.
var notInternet = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	tailnetV4, netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("::1/128"),
}

// addressOnInternet reads an address, a prefix or a range of a rule against the
// internet. It never names all of it for sure. The lab has one address in its
// place, and whether a rule for some addresses has that one says nothing of the
// policy.
func addressOnInternet(a string) reading {
	const instead = "Name autogroup:internet"
	first, last := netip.Addr{}, netip.Addr{}
	if p, ok := asPrefix(a); ok {
		first, last = p.Addr(), lastAddr(p)
	} else if first, last, ok = policy.FirstLast(a); !ok || last.Less(first) {
		return cantTell("it isn't an address or a prefix tailsuite can read. Write one, or name autogroup:internet")
	}
	switch {
	case strings.Contains(a, "%"):
		return zoned()
	case slices.ContainsFunc(notInternet, func(n netip.Prefix) bool { return n.Contains(first) && n.Contains(last) }):
		return surely(false)
	case first.Is4() && first.IsUnspecified() && last == lastAddr(model.ExitRoute):
		return cantTell("headscale rejects a policy with a grant to every address, though not with an ACL to it, and nobody has tried either on Tailscale's. Tailscale's docs say that it lets its sources use an exit node. " + instead)
	}
	return cantTell("it has only some of the internet's addresses, and the lab has one address in place of them all. " + instead)
}

// internet says whether the match has the internet.
func (m Match) internet() reading {
	if m.UnclearInternet != "" {
		return reading{Naming: MayName, why: m.UnclearInternet}
	}
	return surely(m.Internet)
}

// onlyInternet says whether a test's to is the internet and nothing else.
func (m Match) onlyInternet() bool {
	return m.Internet && len(m.Devices)+len(m.Unclear)+len(m.Machines)+len(m.UnclearMachines) == 0
}

// resolveInternet adds the internet to a match, when a test's destination names it
// or may. An address on one of the lab's LANs is the LAN's, also when it's a public
// one.
func (r *Resolver) resolveInternet(m *Match, id string, side Side) {
	if side == AsSource || !r.hasExitNode() {
		return
	}
	if p, ok := asPrefix(r.addressOf(id)); ok && slices.ContainsFunc(r.t.LANs, func(l model.LAN) bool {
		return l.Range.Bits() <= p.Bits() && l.Range.Contains(p.Addr())
	}) {
		return
	}
	switch in := r.namesInternet(id, side); in.Naming {
	case Names:
		m.Internet = true
	case MayName:
		m.UnclearInternet = in.why
	}
}

// theInternet resolves what a suite's test calls the internet. The policy doesn't
// know that name, so the policy's own tests never get here with it. Where nothing
// leads to the internet, a host that the policy calls that is still the host.
func (r *Resolver) theInternet(id string, side Side) (Match, error) {
	exits := r.hasExitNode()
	if r.t.Policy != nil && id == model.Internet {
		switch a, isHost := r.t.Policy.Policy.Hosts[id]; {
		case isHost && !exits:
			return r.matching(id, side)
		case isHost:
			return Match{}, &ResolveError{Identity: id, Kind: ResolveConflict, Reason: fmt.Sprintf("is both the internet and a host (%s) in the policy. Write %s for the internet, or the host's address", a, autogroupInternet)}
		}
	}
	if side == AsSource {
		return Match{}, &ResolveError{Identity: id, Kind: ResolveUnbuildable, Reason: "is only ever a destination: the lab sends nothing from there"}
	}
	if !exits {
		return Match{}, &ResolveError{Identity: id, Kind: ResolveUnbuildable, Reason: "is behind an exit node, and lab.yaml has none. Write `exit_node: true` under the device that is one"}
	}
	return Match{Internet: true, id: id}, nil
}

// InternetPairs expands a test's from and to into pairs of a device and the
// internet, as MachinePairs does for a machine. An exit node, on or not, can't use
// another one, and what it sends there itself never meets the tailnet. ownExit is
// the reason when one was left out for that.
func (r *Resolver) InternetPairs(from, to Match) (out []Joined, ownExit string) {
	dst := to.internet()
	if dst.Naming == NamesNot {
		return nil, ""
	}
	for _, d := range r.t.Devices {
		src := from.of(d.Name)
		switch {
		case src.Naming == NamesNot:
			continue
		case d.ExitNode:
			ownExit = d.Name + " is an exit node, so what it sends to the internet never goes through the tailnet"
			continue
		}
		j := Joined{Pair: Pair{From: d.Name, To: model.Internet}, Sure: src.Naming == Names && dst.Naming == Names}
		switch {
		case src.Naming == MayName:
			j.Why = whether("the test's from is "+quoteOdd(from.id), d.Name, src.why)
		case dst.Naming == MayName:
			j.Why = whether("the test's to is "+quoteOdd(to.id), model.Internet, dst.why)
		}
		out = append(out, j)
	}
	return out, ownExit
}

// throughExit is through for the internet: by the exit node that's on, or when none
// is, by the first there is, with the line for tofu/ that would turn it on.
func (r *Resolver) throughExit() (by *Through, noRoute string) {
	name, on := ExitNode(r.t)
	if len(on) > 0 {
		return &Through{Router: name, Internet: true, Route: model.ExitRoute.String()}, ""
	}
	d, _ := r.t.Device(name)
	list := []string{`"0.0.0.0/0"`, `"::/0"`}
	for _, p := range d.Routes.Enabled {
		if p.Bits() > 0 {
			list = append(list, fmt.Sprintf("%q", p))
		}
	}
	noRoute = fmt.Sprintf("%s is an exit node, and tofu/ doesn't turn on %s for it, so nobody reaches the internet through it. Give %s `routes = [%s]` in tofu/tailnet.auto.tfvars",
		d.Name, model.ExitRoute, d.Name, strings.Join(list, ", "))
	who, why := r.ApprovesExit(d)
	return &Through{Router: d.Name, Internet: true}, noRoute + approversSay(d, who, why)
}

// ApprovesExit says whether the policy's autoApprovers can turn a device on as an
// exit node by themselves. why is the reason when that can't be told.
func (r *Resolver) ApprovesExit(d model.Device) (who Naming, why string) {
	if r.t.Policy == nil {
		return NamesNot, ""
	}
	if r.misread("autoApprovers") {
		return MayName, unreadApprovers
	}
	if r.t.Policy.IsNull("/autoApprovers/exitNode") {
		return MayName, "exitNode is null, where its approvers belong"
	}
	out := surely(false)
	for _, id := range r.t.Policy.Policy.AutoApprovers.ExitNode {
		switch in := r.approver(id, d); {
		case in.Naming == Names:
			return Names, ""
		case in.Naming == MayName && out.Naming == NamesNot:
			out = cantTell("exitNode has %s: %s", quoteOdd(id), in.why)
		}
	}
	return out.Naming, out.why
}

// internetNeeds is what a path to the internet needs, whatever the rules say. The
// table's note says what building it waits for.
func (pl *Planner) internetNeeds() map[engine.Capability]string {
	name, on := ExitNode(pl.t)
	behind := "the exit node " + name
	if len(on) > 1 {
		behind = "the exit nodes " + strings.Join(on, " and ")
	}
	note := ""
	if i := slices.IndexFunc(pl.caps, func(row engine.Entry) bool { return row.Capability == engine.ExitNodes }); i >= 0 {
		note = " (" + pl.caps[i].Note + ")"
	}
	out := map[engine.Capability]string{engine.ExitNodes: fmt.Sprintf("the internet is behind %s%s", behind, note)}
	if len(on) > 1 {
		out[engine.OverlappingRoutes] = fmt.Sprintf("%s are each an exit node that's on, a device uses one at a time, and nothing says which", strings.Join(on, " and "))
	}
	return out
}

// internetProbe is what a path to the internet is probed with, for the first of the
// test's protocols that there's a probe for. The lab's stand-in listens for what
// the tests ask, so no line in lab.yaml says what's there.
func internetProbe(t Test) string {
	for _, proto := range t.Protocols {
		switch {
		case proto == "tcp" && t.Probe != "":
			return t.Probe
		case proto == "tcp", proto == "udp", proto == "icmp":
			return proto
		}
	}
	return ""
}
