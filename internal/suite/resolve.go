package suite

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// roleOf maps each role autogroup to the lab.yaml role it means.
var roleOf = map[string]string{
	"autogroup:owner":         "owner",
	"autogroup:admin":         "admin",
	"autogroup:it-admin":      "it-admin",
	"autogroup:network-admin": "network-admin",
	"autogroup:billing-admin": "billing-admin",
	"autogroup:auditor":       "auditor",
}

// Resolver turns a test's from and to into lab devices, and machines behind
// them. Only NewResolver makes one: without its look-alikes, a name that can't
// be told would read as exact.
type Resolver struct {
	t model.Tailnet
	// The policy's hosts and groups, by what their names look like.
	hosts, groups lookalikes
}

// NewResolver resolves against a model, whose policy mustn't change after.
func NewResolver(t model.Tailnet) *Resolver {
	r := &Resolver{t: t}
	if t.Policy != nil {
		r.hosts, r.groups = findLookalikes(t.Policy.Policy.Hosts), findLookalikes(t.Policy.Policy.Groups)
	}
	return r
}

// A Match is the devices an identity names. Self is set for
// autogroup:self, which a destination may name: each source then pairs
// only with its own user's devices.
type Match struct {
	Devices []string
	Self    bool
	// Unclear are the devices it may name, when tailsuite can't tell (0056).
	Unclear []Unclear
	// Machines and UnclearMachines are the same for the machines behind subnet
	// routers, which only a destination names (0066).
	Machines        []string
	UnclearMachines []Unclear
	// Internet says it names the internet, behind an exit node, and
	// UnclearInternet, unless it's "", why that can't be told (0071).
	Internet        bool
	UnclearInternet string

	id string
}

// Unclear is a device an identity may name, and why that can't be told.
type Unclear struct{ Device, Why string }

// of says whether the match has a device.
func (m Match) of(device string) reading { return matched(m.Devices, m.Unclear, device) }

func matched(sure []string, unclear []Unclear, name string) reading {
	if slices.Contains(sure, name) {
		return surely(true)
	}
	if i := slices.IndexFunc(unclear, func(u Unclear) bool { return u.Device == name }); i >= 0 {
		return reading{Naming: MayName, why: unclear[i].Why}
	}
	return surely(false)
}

// Kinds of ResolveError, for the page's plain words: the Reason stays the
// runner's own text.
const (
	ResolveConflict        = "conflict" // a device and a host with one name
	ResolveNotAGroup       = "not-a-group"
	ResolveUnbuildable     = "unbuildable"
	ResolveUnknownIdentity = "unknown-identity"
	ResolveNoDevice        = "no-device"
	// ResolveUnclear is an identity that names no device for sure, and may
	// name one.
	ResolveUnclear = "unclear"
)

// ResolveError says why an identity names no lab device.
type ResolveError struct {
	Identity string
	Kind     string
	Reason   string
}

func (e *ResolveError) Error() string { return e.Identity + ": " + e.Reason }

// Resolve returns the lab devices an identity names: a device by name, or
// every device the identity matches (0015), as a rule on that side would name
// them. A destination names the machines behind subnet routers too (0066), and the
// internet (0071). What it may name, when tailsuite can't tell, is in the match's
// Unclear, UnclearMachines or UnclearInternet, so nothing is quietly narrower than
// what it names (0056).
func (r *Resolver) Resolve(id string, side Side) (Match, error) {
	t := r.t
	var hosts map[string]string
	if t.Policy != nil {
		hosts = t.Policy.Policy.Hosts
	}
	if d, ok := t.Device(id); ok {
		if a, isHost := hosts[id]; isHost && a != d.IPv4 {
			return Match{}, &ResolveError{Identity: id, Kind: ResolveConflict, Reason: fmt.Sprintf("is both a device and a host (%s) whose address isn't the device's", a)}
		}
		return Match{Devices: []string{d.Name}, id: id}, nil
	}
	if _, _, ok := t.Machine(id); ok {
		return r.aMachine(id, side, hosts)
	}
	if id == model.Internet {
		return r.theInternet(id, side)
	}
	return r.matching(id, side)
}

// matching is Resolve for what isn't a name lab.yaml gives: whatever the
// identity matches as an entry of a rule.
func (r *Resolver) matching(id string, side Side) (Match, error) {
	t := r.t
	var hosts map[string]string
	var groups map[string][]string
	if t.Policy != nil {
		hosts, groups = t.Policy.Policy.Hosts, t.Policy.Policy.Groups
	}
	switch policy.KindOf(id, hosts) {
	case policy.Group:
		if _, ok := groups[id]; !ok {
			return Match{}, &ResolveError{Identity: id, Kind: ResolveNotAGroup, Reason: "isn't a group in the policy"}
		}
	case policy.Autogroup:
		if id == autogroupInternet {
			return r.theInternet(id, side)
		}
		// Another one isn't known, so it can't be said to name no device.
		if slices.Contains([]string{"autogroup:shared", "autogroup:danger-all"}, id) {
			return Match{}, &ResolveError{Identity: id, Kind: ResolveUnbuildable, Reason: "names no device the lab can build"}
		}
	case policy.IPSet, policy.Other:
		kind := ResolveUnknownIdentity
		if strings.HasPrefix(id, "ipset:") {
			kind = ResolveUnbuildable
		}
		return Match{}, &ResolveError{Identity: id, Kind: kind, Reason: "isn't a device in lab.yaml, or an identity the policy uses"}
	}
	m := Match{Self: id == "autogroup:self", id: id}
	for _, d := range t.Devices {
		switch in := r.names(id, side, d); in.Naming {
		case Names:
			m.Devices = append(m.Devices, d.Name)
		case MayName:
			m.Unclear = append(m.Unclear, Unclear{Device: d.Name, Why: in.why})
		}
	}
	r.resolveMachines(&m, id, side)
	r.resolveInternet(&m, id, side)
	if len(m.Devices)+len(m.Machines) > 0 || m.Internet {
		return m, nil
	}
	unclear := slices.Concat(m.Unclear, m.UnclearMachines)
	if m.UnclearInternet != "" {
		unclear = append(unclear, Unclear{Device: model.Internet, Why: m.UnclearInternet})
	}
	if len(unclear) > 0 {
		what := "names no device for sure"
		if len(m.Unclear) == 0 && len(m.UnclearMachines) > 0 {
			what = "names no machine for sure"
		}
		return Match{}, &ResolveError{Identity: id, Kind: ResolveUnclear, Reason: whether(what, unclear[0].Device, unclear[0].Why)}
	}
	return Match{}, r.noDevice(id, side)
}

func asPrefix(s string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	return netip.Prefix{}, false
}

// Pair is one source device and one destination device.
type Pair struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Pairs expands a test's from and to into device pairs. One that isn't Sure
// says why: it's planned as REFUSED, and never left out. A device is never
// paired with itself: its traffic to itself never meets a filter.
func (r *Resolver) Pairs(from, to Match) []Joined {
	var out []Joined
	for _, a := range r.t.Devices {
		for _, b := range r.t.Devices {
			src, dst := from.of(a.Name), to.of(b.Name)
			if a.Name == b.Name || src.Naming == NamesNot || dst.Naming == NamesNot {
				continue
			}
			j := Joined{Pair: Pair{From: a.Name, To: b.Name}, Sure: src.Naming == Names && dst.Naming == Names}
			switch {
			case src.Naming == MayName:
				j.Why = whether("the test's from is "+quoteOdd(from.id), a.Name, src.why)
			case dst.Naming == MayName:
				j.Why = whether("the test's to is "+quoteOdd(to.id), b.Name, dst.why)
			}
			if to.Self {
				same := sameUser(a, b)
				if same.Naming == NamesNot {
					continue
				}
				if j.Sure && same.Naming == MayName {
					j.Sure, j.Why = false, whether("the test's to is autogroup:self", b.Name, fmt.Sprintf("its user is %s, and %s's is %s. %s", b.User, a.Name, a.User, capFirst(same.why)))
				}
			}
			out = append(out, j)
		}
	}
	return out
}
