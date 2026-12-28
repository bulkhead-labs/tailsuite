package suite

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// Naming is whether one entry of a policy rule names a device.
type Naming int

// The zero value claims nothing. Only an entry in a form that names reads
// exactly is ever Names or NamesNot (decision 0054).
const (
	MayName Naming = iota
	Names
	NamesNot
)

// The spellings of a tag and a login that are read exactly. A login with a
// colon or a star, such as user:*@example.com, isn't one person's.
var (
	exactTag   = regexp.MustCompile(`^tag:[A-Za-z0-9][A-Za-z0-9-]*$`)
	exactLogin = regexp.MustCompile(`^[^@:*\s]+@[^@:*\s]+$`)
)

// mappedV4 is where IPv6 writes IPv4 addresses.
var mappedV4 = netip.MustParsePrefix("::ffff:0:0/96")

// Side is where in a rule an entry is: some name devices only on one side.
type Side int

// The two sides.
const (
	AsSource Side = iota
	AsDestination
)

// Joined is two devices a rule's source and destination join. Sure is false
// when an entry only may name one of them.
type Joined struct {
	Pair
	Sure bool
}

// Joins lists the device pairs a rule's source and destination join, or may
// join. A pair that's missing is certainly not joined. A device is never
// paired with itself.
func (r *Resolver) Joins(src, dst string) []Joined {
	from, to := r.Naming(src, AsSource), r.Naming(dst, AsDestination)
	var out []Joined
	for i, a := range r.t.Devices {
		for j, b := range r.t.Devices {
			if i == j || from[i] == NamesNot || to[j] == NamesNot {
				continue
			}
			sure := from[i] == Names && to[j] == Names
			if dst == "autogroup:self" {
				same := NamesNot
				if len(a.Tags) == 0 {
					same = sameLogin(a.User, b.User)
				}
				if same == NamesNot {
					continue
				}
				sure = sure && same == Names
			}
			out = append(out, Joined{Pair{From: a.Name, To: b.Name}, sure})
		}
	}
	return out
}

// Naming says, for each of the lab's devices in turn, whether a rule's entry
// names it.
func (r *Resolver) Naming(id string, side Side) []Naming {
	out := make([]Naming, len(r.t.Devices))
	for i, d := range r.t.Devices {
		out[i] = r.names(id, side, d)
	}
	return out
}

// names is the closed list of forms read exactly. Whatever isn't here may
// name any device: add a form only with what makes it exact. autogroup:self
// is every user's device here, and Joins keeps it to one user's.
func (r *Resolver) names(id string, side Side, d model.Device) Naming {
	is := func(yes bool) Naming {
		if yes {
			return Names
		}
		return NamesNot
	}
	tagged := len(d.Tags) > 0
	var pol policy.Policy
	if r.t.Policy != nil {
		pol = r.t.Policy.Policy
	}
	switch policy.KindOf(id, pol.Hosts) {
	case policy.Wildcard:
		return Names
	case policy.Tag:
		switch {
		case !exactTag.MatchString(id):
		case slices.Contains(d.Tags, id):
			return Names
		case !slices.ContainsFunc(d.Tags, func(t string) bool { return strings.EqualFold(t, id) }):
			return NamesNot
		}
	case policy.User:
		if !exactLogin.MatchString(id) {
			return MayName
		}
		if tagged {
			return NamesNot
		}
		return sameLogin(id, d.User)
	case policy.Group:
		return r.inGroup(id, d)
	case policy.Autogroup:
		switch {
		case id == "autogroup:danger-all" && side == AsSource:
			return Names
		case id == "autogroup:member", id == "autogroup:self" && side == AsDestination:
			return is(!tagged)
		case id == "autogroup:tagged":
			return is(tagged)
		case id == "autogroup:internet" && side == AsDestination:
			return NamesNot // the internet holds no lab device
		case roleOf[id] != "":
			if tagged {
				return NamesNot
			}
			return r.holdsRole(d.User, id)
		}
	case policy.Host:
		// A host with a lab device's name, whose address isn't known to be that
		// device's, is ambiguous, as it is for Resolve.
		if same, ok := r.t.Device(id); !r.misread("hosts") && (!ok || same.IPv4 == pol.Hosts[id]) {
			return namesAddress(pol.Hosts[id], d)
		}
	case policy.Address:
		return namesAddress(id, d)
	}
	return MayName
}

// sameLogin says whether two logins are one person's. Two that differ only in
// case may be.
func sameLogin(a, b string) Naming {
	switch {
	case a == b:
		return Names
	case strings.EqualFold(a, b):
		return MayName
	}
	return NamesNot
}

// inGroup reads a group whose members are all plain logins. Another member
// that isn't one could be anybody, but doesn't hide the ones that are.
func (r *Resolver) inGroup(id string, d model.Device) Naming {
	if r.t.Policy == nil || r.misread("groups") {
		return MayName
	}
	members, ok := r.t.Policy.Policy.Groups[id]
	if !ok || members == nil { // not defined, or null
		return MayName
	}
	out := NamesNot
	for _, m := range members {
		in := MayName
		if exactLogin.MatchString(m) {
			in = NamesNot
			if len(d.Tags) == 0 {
				in = sameLogin(m, d.User)
			}
		}
		if in == Names {
			return Names
		}
		if in == MayName {
			out = MayName
		}
	}
	return out
}

// holdsRole reads a role autogroup from the roles lab.yaml lists. Tailscale's
// docs don't say whether autogroup:admin has the owner in it (0025).
func (r *Resolver) holdsRole(login, id string) Naming {
	for _, u := range r.t.Users {
		if u.Login != login || len(u.Roles) == 0 {
			continue
		}
		switch {
		case slices.Contains(u.Roles, roleOf[id]):
			return Names
		case id == "autogroup:admin" && slices.Contains(u.Roles, "owner"):
			return MayName
		}
		return NamesNot
	}
	return MayName
}

// namesAddress reads one address or prefix against a device's pinned IPv4
// address. Any address in the tailnet's range may be a device whose own isn't
// pinned, and no device's IPv6 address is known. A range written lo-hi is only
// read when it's wholly outside the tailnet's.
func namesAddress(a string, d model.Device) Naming {
	p, ok := asPrefix(a)
	if !ok {
		lo, hi, _ := strings.Cut(a, "-")
		l, err1 := netip.ParseAddr(lo)
		h, err2 := netip.ParseAddr(hi)
		if err1 != nil || err2 != nil || l.BitLen() != h.BitLen() || h.Less(l) {
			return MayName
		}
		for _, tailnet := range []netip.Prefix{tailnetV4, tailnetV6, mappedV4} {
			if rangeOverlaps(l, h, tailnet) {
				return MayName
			}
		}
		return NamesNot
	}
	if !p.Overlaps(tailnetV4) {
		if p.Overlaps(tailnetV6) || p.Overlaps(mappedV4) {
			return MayName
		}
		return NamesNot
	}
	own, err := netip.ParseAddr(d.IPv4)
	switch {
	case err != nil:
		return MayName
	case p.Contains(own):
		return Names
	}
	return NamesNot
}

// misread says whether a section of the policy has a key tailsuite doesn't
// know, or one written twice, so what it defines isn't settled.
func (r *Resolver) misread(section string) bool {
	return slices.ContainsFunc(r.t.Policy.Unknown, func(u policy.UnknownKey) bool {
		first, _, _ := strings.Cut(strings.TrimPrefix(u.Pointer, "/"), "/")
		return strings.EqualFold(first, section)
	})
}
