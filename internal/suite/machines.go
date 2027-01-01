package suite

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// Machines behind subnet routers (decision 0066): who names one, which device
// pairs with one, and what a path to one needs. The matrix and the baseline
// don't have them yet (#173, #146), so each is asked for by name here, and
// Naming, Joins and Pairs stay about devices alone.

// Why a test of a machine isn't run, as cause codes in the results.
const (
	// CauseOwnLAN: the only source is the router of the machine's own LAN.
	CauseOwnLAN = "own-lan"
	// CauseRouteNotEnabled: tofu/ doesn't turn on the route to the machine.
	CauseRouteNotEnabled = "route-not-enabled"
	// ResolveLANSource is the kind of a ResolveError for a test from a machine,
	// ResolveNoHost for one to an address on a LAN that no host has, and
	// ResolveLANConflict for a name that a machine and a host both have.
	ResolveLANSource   = "lan-source"
	ResolveNoHost      = "no-host"
	ResolveLANConflict = "lan-conflict"
)

// Through is how a path gets to a machine behind a subnet router, or to the
// internet.
type Through struct {
	// Router is the subnet router, or the exit node when Internet is set.
	Router string `json:"router"`
	LAN    string `json:"lan,omitempty"`
	// Internet says that the path leads to the internet, by an exit node (0071).
	Internet bool `json:"internet,omitempty"`
	// Route is the router's narrowest route that's on and holds the machine's
	// address, or "" when none is. An exit node's is 0.0.0.0/0.
	Route string `json:"route,omitempty"`
}

// notAPerson is a device no login, group or role names: only people have those.
var notAPerson = model.Device{Tags: []string{"tag:"}}

// namesMachine is names for a machine behind a subnet router, and as closed a
// list. A machine can't be read as a device: it has no tags and no user, so
// autogroup:member would seem to name it.
func (r *Resolver) namesMachine(id string, side Side, m model.Machine) reading {
	internet := surely(false)
	if !m.IP.IsPrivate() {
		internet = cantTell("its address isn't a private one. Tailscale's docs say that autogroup:internet has every public address, and no lab has shown whether a rule for it opens a subnet route to one. Name the LAN's range")
	}
	return r.namesBehind(id, side, internet, func(a string) reading { return addressHolds(a, m.IP) })
}

// namesBehind reads a name against what's behind a device: a machine, or the
// internet. internet is what autogroup:internet says of it, and address reads an
// address, a prefix or a range.
func (r *Resolver) namesBehind(id string, side Side, internet reading, address func(string) reading) reading {
	var pol policy.Policy
	if r.t.Policy != nil {
		pol = r.t.Policy.Policy
	}
	if _, ok := pol.Hosts[id]; ok && !policy.PlainHost(id) {
		return oddHost()
	}
	switch policy.KindOf(id, pol.Hosts) {
	case policy.Wildcard:
		// Any destination, as the policy file page has it. The page on selectors
		// has only the tailnet's addresses and the subnet routes, and doesn't
		// mention exit nodes: #249 has to try that (0071).
		return surely(true)
	case policy.Host:
		return r.namesHost(id, address)
	case policy.Address:
		return address(id)
	case policy.Tag:
		if policy.PlainTag(id) {
			return surely(false) // a router's tag covers its own addresses alone
		}
	case policy.User:
		if policy.DomainLogins(id) {
			return surely(false)
		}
		return r.namesUser(id, notAPerson)
	case policy.Group:
		if _, ok := pol.Groups[id]; !ok && policy.SyncedGroup(id) {
			return surely(false)
		}
		return r.inGroup(id, notAPerson)
	case policy.Autogroup:
		switch {
		case id == "autogroup:member", id == "autogroup:tagged", roleOf[id] != "", id == autogroupSelf && side == AsDestination:
			return surely(false)
		case id == autogroupInternet && side == AsDestination:
			return internet
		}
	}
	if id == "" {
		return emptyEntry()
	}
	return unknownForm()
}

// addressHolds reads an address, a prefix or a range of a rule against a
// machine's address.
func addressHolds(a string, ip netip.Addr) reading {
	p, ok := asPrefix(a)
	if !ok {
		first, last, ok := policy.FirstLast(a)
		if !ok || last.Less(first) {
			return cantTell("it isn't an address or a prefix tailsuite can read. Write one, such as 10.20.0.15 or 10.20.0.0/24")
		}
		if rangeOverlaps(first, last, netip.PrefixFrom(ip, ip.BitLen())) || rangeOverlaps(first, last, mappedV4) {
			return firstLastRange("10.20.0.0/24")
		}
		return surely(false)
	}
	switch {
	case strings.Contains(a, "%"):
		return zoned()
	case p.Overlaps(mappedV4) && p.Bits() >= mappedV4.Bits():
		return cantTell("it's an IPv4 address written as an IPv6 one, and Tailscale's docs don't say what that names. Write the IPv4 address")
	case !p.Contains(ip):
		return surely(false) // an IPv6 range holds no IPv4 address, and the other way round
	}
	if written, err := netip.ParsePrefix(a); err == nil && written != p {
		return notItsFirst(p)
	}
	return surely(true)
}

// NamingMachines says, for each machine of the lab's LANs in turn, whether a
// rule's destination names it.
func (r *Resolver) NamingMachines(id string) []Naming {
	var out []Naming
	for _, l := range r.t.LANs {
		for _, m := range l.Machines {
			out = append(out, r.namesMachine(id, AsDestination, m).Naming)
		}
	}
	return out
}

// JoinsMachines lists the devices and the machines a rule's source and
// destination join, or may join, as Joins does for two devices. A router is
// never paired with a machine on its own LAN, which it reaches without the
// tailnet.
func (r *Resolver) JoinsMachines(src, dst string) []Joined {
	from := r.Naming(src, AsSource)
	var out []Joined
	for i, d := range r.t.Devices {
		for _, l := range r.t.LANs {
			if from[i] == NamesNot || l.Router == d.Name {
				continue
			}
			for _, m := range l.Machines {
				if to := r.namesMachine(dst, AsDestination, m).Naming; to != NamesNot {
					out = append(out, Joined{Pair: Pair{From: d.Name, To: m.Name}, Sure: from[i] == Names && to == Names})
				}
			}
		}
	}
	return out
}

// resolveMachines adds to a match the machines a test's destination names, or
// may name. A machine is never a source: the lab sends nothing from one.
func (r *Resolver) resolveMachines(m *Match, id string, side Side) {
	if side == AsSource {
		return
	}
	for _, l := range r.t.LANs {
		for _, on := range l.Machines {
			switch in := r.namesMachine(id, side, on); in.Naming {
			case Names:
				m.Machines = append(m.Machines, on.Name)
			case MayName:
				m.UnclearMachines = append(m.UnclearMachines, Unclear{Device: on.Name, Why: in.why})
			}
		}
	}
}

// aMachine resolves a machine's own name.
func (r *Resolver) aMachine(id string, side Side, hosts map[string]string) (Match, error) {
	m, lan, _ := r.t.Machine(id)
	if a, isHost := hosts[id]; isHost && !isAddress(a, m.IP) {
		return Match{}, &ResolveError{Identity: id, Kind: ResolveLANConflict, Reason: fmt.Sprintf("is both a machine on the LAN %s and a host (%s) whose address isn't the machine's", lan.Name, a)}
	}
	if side == AsSource {
		return Match{}, &ResolveError{Identity: id, Kind: ResolveLANSource, Reason: fmt.Sprintf("is behind %s, and the lab sends nothing from there", lan.Router)}
	}
	return Match{Machines: []string{id}, id: id}, nil
}

// resolveFor is Resolve for one side of a test. The policy's own tests are
// written in the policy's words.
func (r *Resolver) resolveFor(t Test, id string, side Side) (Match, error) {
	if t.Source == SourcePolicy {
		return r.resolveAsWritten(id, side)
	}
	return r.Resolve(id, side)
}

// resolveAsWritten is Resolve for a name the policy file has, in a rule or in a
// test of its own. There a host is the policy's host, whatever a LAN calls its
// machines, so describing a LAN never takes a device out of a rule or a test. A
// host that's nothing in the lab is still said to share a machine's name. And
// "internet" is whatever the policy makes of it: only a suite's test calls the
// internet that.
func (r *Resolver) resolveAsWritten(id string, side Side) (Match, error) {
	if _, isDevice := r.t.Device(id); id == model.Internet && !isDevice {
		if _, _, isMachine := r.t.Machine(id); !isMachine {
			return r.matching(id, side)
		}
	}
	if _, _, ok := r.t.Machine(id); ok && r.t.Policy != nil {
		if _, isHost := r.t.Policy.Policy.Hosts[id]; isHost {
			m, err := r.matching(id, side)
			var re *ResolveError
			if err == nil || errors.As(err, &re) && re.Kind != ResolveNoDevice && re.Kind != ResolveNoHost {
				return m, err
			}
		}
	}
	return r.Resolve(id, side)
}

// oneMachine says whether a test's to is one machine itself: its name, or its
// own address, given as it is or as a host. "*" and a range aren't, whatever is
// in them.
func (r *Resolver) oneMachine(to Match) bool {
	if len(to.Machines) != 1 || len(to.Devices) > 0 {
		return false
	}
	m, _, _ := r.t.Machine(to.Machines[0])
	return to.id == m.Name || isAddress(r.addressOf(to.id), m.IP)
}

// addressOf is the address a host stands for, and any other name as it is.
func (r *Resolver) addressOf(id string) string {
	if r.t.Policy != nil {
		if a, ok := r.t.Policy.Policy.Hosts[id]; ok {
			return a
		}
	}
	return id
}

func devicesOf(unclear []Unclear) []string {
	var out []string
	for _, u := range unclear {
		out = append(out, u.Device)
	}
	return out
}

// isAddress says whether a host in the policy is exactly one address.
func isAddress(host string, ip netip.Addr) bool {
	p, ok := asPrefix(host)
	return ok && p == netip.PrefixFrom(ip, ip.BitLen())
}

// noDevice is why an identity that names no device names nothing on that side
// of a test: it's a machine as a source, an address of a LAN that no host has,
// or nothing in the lab.
func (r *Resolver) noDevice(id string, side Side) *ResolveError {
	a := r.addressOf(id)
	if side == AsSource {
		for _, l := range r.t.LANs {
			for _, m := range l.Machines {
				in := r.namesMachine(id, side, m).Naming
				if in == NamesNot {
					continue
				}
				who := "has " + m.Name + " in it"
				switch {
				case in == MayName:
					who = "may name " + m.Name
				case isAddress(a, m.IP):
					who = "is " + m.Name
				}
				return &ResolveError{Identity: id, Kind: ResolveLANSource, Reason: fmt.Sprintf("%s, behind %s, and the lab sends nothing from there", who, l.Router)}
			}
		}
	}
	if p, ok := asPrefix(a); ok {
		for _, l := range r.t.LANs {
			if l.Range.Bits() <= p.Bits() && l.Range.Contains(p.Addr()) {
				none := "no host has it"
				if !p.IsSingleIP() {
					none = "no host is in that range"
				}
				return &ResolveError{Identity: id, Kind: ResolveNoHost, Reason: fmt.Sprintf("is on the LAN %s, and %s; add one under lans.%s.hosts", l.Name, none, l.Name)}
			}
		}
	}
	return &ResolveError{Identity: id, Kind: ResolveNoDevice, Reason: "matches no device in the lab"}
}

// MachinePairs expands a test's from and to into pairs of a device and a
// machine, as Pairs does for two devices. ownLAN is the reason when it left out
// a router for being the machine's own.
func (r *Resolver) MachinePairs(from, to Match) (out []Joined, ownLAN string) {
	for _, d := range r.t.Devices {
		src := from.of(d.Name)
		for _, l := range r.t.LANs {
			for _, m := range l.Machines {
				dst := matched(to.Machines, to.UnclearMachines, m.Name)
				if src.Naming == NamesNot || dst.Naming == NamesNot {
					continue
				}
				if l.Router == d.Name {
					ownLAN = fmt.Sprintf("%s is the router of the LAN %s, so what it sends to %s never goes through the tailnet", d.Name, l.Name, m.Name)
					continue
				}
				j := Joined{Pair: Pair{From: d.Name, To: m.Name}, Sure: src.Naming == Names && dst.Naming == Names}
				switch {
				case src.Naming == MayName:
					j.Why = whether("the test's from is "+quoteOdd(from.id), d.Name, src.why)
				case dst.Naming == MayName:
					j.Why = whether("the test's to is "+quoteOdd(to.id), m.Name, dst.why)
				}
				out = append(out, j)
			}
		}
	}
	return out, ownLAN
}

// through is how a pair gets to its destination, or nil for a device. noRoute
// is why nothing can get there, when the router's route isn't on: that says
// nothing about the policy, so no test of the path is proven, whatever it
// expects.
func (r *Resolver) through(to string) (by *Through, noRoute string) {
	if r.isInternet(to) {
		return r.throughExit()
	}
	m, lan, ok := r.t.Machine(to)
	if !ok {
		return nil, ""
	}
	by = &Through{Router: lan.Router, LAN: lan.Name}
	routes := func(advertised bool) []model.RouteTo {
		return slices.DeleteFunc(r.t.RoutesTo(m.IP, advertised), func(t model.RouteTo) bool { return t.Device != lan.Router })
	}
	if on := routes(false); len(on) > 0 {
		by.Route = on[0].Route.String()
		return by, ""
	}
	off := routes(true)
	router, isDevice := r.t.Device(lan.Router)
	if !isDevice || len(off) == 0 { // a project with this doesn't load
		return by, fmt.Sprintf("%s advertises no route to %s, so nobody reaches it through that router", lan.Router, to)
	}
	route := off[0].Route
	list := []string{fmt.Sprintf("%q", route)}
	for _, p := range router.Routes.Enabled {
		list = append(list, fmt.Sprintf("%q", p))
	}
	noRoute = fmt.Sprintf("%s advertises %s, and tofu/ doesn't turn it on, so nobody reaches %s through it. Give %s `routes = [%s]` in tofu/tailnet.auto.tfvars",
		router.Name, route, to, router.Name, strings.Join(list, ", "))
	if other := r.t.RoutesTo(m.IP, false); len(other) > 0 { // all of them other devices'
		noRoute += fmt.Sprintf(". In production %s may still lead there, by its route %s, which is on", other[0].Device, other[0].Route)
	}
	who, why := r.Approves(router, route)
	return by, noRoute + approversSay(router, who, why)
}

// approversSay ends the reason that a route isn't on, with what the policy's
// autoApprovers may have done about it in production.
func approversSay(d model.Device, who Naming, why string) string {
	switch {
	case who == MayName:
		return fmt.Sprintf(". tailsuite can't tell whether the policy's autoApprovers name %s: %s", d.Name, why)
	case who == Names && len(d.Routes.Enabled) > 0:
		return ". The policy's autoApprovers may have turned it on in production; OpenTofu turns it off again unless it's listed"
	case who == Names: // the module leaves a device with no list alone
		return ". The policy's autoApprovers may have turned it on in production, and the lab goes by tofu/ alone"
	}
	return ""
}

// unreadApprovers is why nobody can say whom the policy's autoApprovers name.
const unreadApprovers = "the section has a key written twice, or one tailsuite doesn't know"

// Approves says whether the policy's autoApprovers can turn a route on for a
// device by themselves: whether one names the device, for that range or a wider
// one. why is the reason when that can't be told.
func (r *Resolver) Approves(d model.Device, route netip.Prefix) (who Naming, why string) {
	in, _ := r.approves(d, route)
	return in.Naming, in.why
}

// approverAt is an approver's place in autoApprovers.routes: the range as it's
// written there, and the approver's place in that range's list.
type approverAt struct {
	routes string
	i      int
}

// approves is Approves, with the approver that names the device when one does.
func (r *Resolver) approves(d model.Device, route netip.Prefix) (reading, approverAt) {
	if r.t.Policy == nil {
		return surely(false), approverAt{}
	}
	if r.misread("autoApprovers") {
		return cantTell(unreadApprovers), approverAt{}
	}
	out := surely(false)
	unclear := func(because reading) {
		if out.Naming == NamesNot {
			out = because
		}
	}
	approvers := r.t.Policy.Policy.AutoApprovers.Routes
	for _, at := range slices.Sorted(maps.Keys(approvers)) {
		p, why := approvedRange(at)
		switch {
		case p.IsValid() && (!p.Contains(route.Addr()) || p.Bits() > route.Bits()):
			continue // Tailscale approves the listed range, or a part of it
		case why != "":
			unclear(cantTell("%s %s", quoteOdd(at), why))
			continue
		case approvers[at] == nil:
			unclear(cantTell("%s has null where its approvers belong", at))
			continue
		}
		for i, id := range approvers[at] {
			switch in := r.approver(id, d); in.Naming {
			case Names:
				return in, approverAt{routes: at, i: i}
			case MayName:
				unclear(cantTell("%s has %s: %s", at, quoteOdd(id), in.why))
			}
		}
	}
	return out, approverAt{}
}

// approvedRange reads a range in autoApprovers.routes. Tailscale's docs give only
// prefixes there. why is what's wrong with another form, as the rest of a sentence
// that begins with it, and p is then what it seems to mean, if anything.
func approvedRange(at string) (p netip.Prefix, why string) {
	p, ok := asPrefix(at)
	written, err := netip.ParsePrefix(at)
	_, _, firstLast := policy.FirstLast(at)
	switch {
	case firstLast:
		return netip.Prefix{}, "is a range by its first and last address, and Tailscale's docs give only prefixes there. Write one, such as 10.20.0.0/24"
	case !ok || strings.Contains(at, "%"):
		return netip.Prefix{}, "isn't an address range. Write one, such as 10.20.0.0/24"
	case p.Overlaps(mappedV4) && p.Bits() >= mappedV4.Bits():
		return netip.Prefix{}, "is an IPv4 range written as an IPv6 one. Write the IPv4 range"
	case err != nil:
		return p, fmt.Sprintf("is an address without a prefix length, and Tailscale's docs give only prefixes there. Write %s", p)
	case written != p:
		return p, fmt.Sprintf("doesn't begin with its range's first address. Write %s, or the range you mean", p)
	}
	return p, ""
}

// approver reads one approver: a login, a group, an autogroup or a tag, each as
// a rule's source is read. The docs give no other form (#187).
func (r *Resolver) approver(id string, d model.Device) reading {
	ok := id == ""
	switch policy.KindOf(id, r.t.Policy.Policy.Hosts) {
	case policy.User:
		ok = r.t.OneLogin(id) || policy.OneWayLogin(id) || policy.DomainLogins(id)
	case policy.Group:
		ok = true
	case policy.Tag:
		ok = policy.PlainTag(id)
	case policy.Autogroup:
		ok = policy.PeopleOrDevices(id)
	}
	if ok {
		return r.names(id, AsSource, d)
	}
	return cantTell("Tailscale's docs give an approver as a login, a group, an autogroup or a tag, and it can't be read as any of them. Write one of those")
}

// reader is how a rule's entries are read against one of the lab's devices, or
// a machine behind one, or the internet. ok is false for any other name.
func (r *Resolver) reader(name string) (read func(id string, side Side) reading, ok bool) {
	if d, ok := r.t.Device(name); ok {
		return func(id string, side Side) reading { return r.names(id, side, d) }, true
	}
	if m, _, ok := r.t.Machine(name); ok {
		return func(id string, side Side) reading { return r.namesMachine(id, side, m) }, true
	}
	if r.isInternet(name) {
		return r.namesInternet, true
	}
	return nil, false
}

// machineNeeds is what a path to a destination needs for being behind a subnet
// router or an exit node, whatever the rules say: an engine that can't build that
// would block every path to it, and prove a deny that the policy never made.
func (pl *Planner) machineNeeds(to string) map[engine.Capability]string {
	if pl.r.isInternet(to) {
		return pl.internetNeeds()
	}
	m, lan, ok := pl.t.Machine(to)
	if !ok {
		return nil
	}
	out := map[engine.Capability]string{engine.SubnetRoutes: fmt.Sprintf("%s is behind the subnet router %s", to, lan.Router)}
	if !m.IP.Is4() {
		out[engine.IPv6Routes] = fmt.Sprintf("%s has an IPv6 address, %s", to, m.IP)
	}
	var routers []string
	for _, t := range pl.t.RoutesTo(m.IP, false) {
		if !slices.Contains(routers, t.Device) {
			routers = append(routers, t.Device)
		}
	}
	if len(routers) > 1 {
		slices.Sort(routers)
		out[engine.OverlappingRoutes] = fmt.Sprintf("%s each have a route to %s that's on", strings.Join(routers, " and "), to)
	}
	return out
}
