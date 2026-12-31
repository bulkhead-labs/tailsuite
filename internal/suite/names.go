package suite

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// Naming is whether one entry of a policy rule names a device.
type Naming int

// The zero value claims nothing. Only an entry in a form that names reads
// exactly is ever Names or NamesNot (decision 0056).
const (
	MayName Naming = iota
	Names
	NamesNot
)

// autogroupSelf, as a destination, is the source's own devices.
const autogroupSelf = "autogroup:self"

// mappedV4 is where IPv6 writes IPv4 addresses.
var mappedV4 = netip.MustParsePrefix("::ffff:0:0/96")

// Side is where in a rule an entry is: some name devices only on one side.
type Side int

// The two sides.
const (
	AsSource Side = iota
	AsDestination
)

// Joined is two devices a source and a destination join. Sure is false when
// an entry only may name one of them.
type Joined struct {
	Pair
	Sure bool
	// Why is what can't be told, for a test's pair that isn't Sure. Joins
	// doesn't give it.
	Why string
}

// reading is what an entry says of one device. why, set only for MayName, is
// the reason it can't be told and what to write instead, as the rest of a
// sentence that says so.
type reading struct {
	Naming
	why string
}

func surely(yes bool) reading {
	if yes {
		return reading{Naming: Names}
	}
	return reading{Naming: NamesNot}
}

func cantTell(format string, args ...any) reading {
	return reading{Naming: MayName, why: fmt.Sprintf(format, args...)}
}

// unknownForm is a reading of a name that has no meaning tailsuite knows.
func unknownForm() reading {
	return cantTell("it isn't a form tailsuite can read, or a name the policy defines. Name the devices by tag, user, group or address")
}

func oddHost() reading {
	return cantTell("the policy's hosts define a host with that name, and it could be read as something else. Rename the host")
}

func emptyEntry() reading {
	return cantTell("the entry is empty or null, and Tailscale's docs give that no meaning. Name the devices, or remove it")
}

func zoned() reading {
	return cantTell("it has an IPv6 zone, which no address in a policy has. Write the address without it")
}

func firstLastRange(instead string) reading {
	return cantTell("Tailscale's docs take a first-last range only in an IP set. Write a prefix, such as %s", instead)
}

func notItsFirst(p netip.Prefix) reading {
	return cantTell("its address isn't the first of its range, so it could mean the one address or all of %s. Write the one you mean", p)
}

// whether is the sentence a MayName is refused with: what names the device,
// and why it can't be told.
func whether(what, device, why string) string {
	return fmt.Sprintf("%s, and tailsuite can't tell whether that's %s: %s", what, device, why)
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
			if dst == autogroupSelf {
				same := sameUser(a, b)
				if same.Naming == NamesNot {
					continue
				}
				sure = sure && same.Naming == Names
			}
			out = append(out, Joined{Pair: Pair{From: a.Name, To: b.Name}, Sure: sure})
		}
	}
	return out
}

// Naming says, for each of the lab's devices in turn, whether a rule's entry
// names it.
func (r *Resolver) Naming(id string, side Side) []Naming {
	out := make([]Naming, len(r.t.Devices))
	for i, d := range r.t.Devices {
		out[i] = r.names(id, side, d).Naming
	}
	return out
}

// names is the closed list of forms read exactly (decision 0056). The page,
// the planner, the tests and the baseline all read with it. Whatever isn't
// here may name any device: add a form only with what makes it exact.
// autogroup:self is every user's device here, and Joins, Pairs and
// Planner.destination keep it to one user's.
func (r *Resolver) names(id string, side Side, d model.Device) reading {
	tagged := len(d.Tags) > 0
	var pol policy.Policy
	if r.t.Policy != nil {
		pol = r.t.Policy.Policy
	}
	if _, ok := pol.Hosts[id]; ok && !policy.PlainHost(id) {
		return oddHost()
	}
	switch policy.KindOf(id, pol.Hosts) {
	case policy.Wildcard:
		return surely(true)
	case policy.Tag:
		if !policy.PlainTag(id) {
			return unknownForm()
		}
		if slices.Contains(d.Tags, id) {
			return surely(true)
		}
		if i := slices.IndexFunc(d.Tags, func(t string) bool { return strings.EqualFold(t, id) }); i >= 0 {
			return tagCase(d.Tags[i])
		}
		return surely(false)
	case policy.User:
		return r.namesUser(id, d)
	case policy.Group:
		return r.inGroup(id, d)
	case policy.Autogroup:
		switch {
		case id == "autogroup:danger-all" && side == AsSource:
			return surely(true)
		case id == "autogroup:member", id == autogroupSelf && side == AsDestination:
			return surely(!tagged)
		case id == "autogroup:tagged":
			return surely(tagged)
		case id == "autogroup:internet" && side == AsDestination:
			return surely(false) // the internet holds no lab device
		case roleOf[id] != "":
			if tagged {
				return surely(false)
			}
			return r.holdsRole(d.User, id)
		}
	case policy.Host:
		return r.namesHost(id, func(a string) reading { return r.namesAddress(a, d) })
	case policy.Address:
		return r.namesAddress(id, d)
	}
	if id == "" {
		return emptyEntry()
	}
	return unknownForm()
}

// namesHost reads a host the policy defines, by the address it stands for.
func (r *Resolver) namesHost(id string, read func(address string) reading) reading {
	hosts := r.t.Policy.Policy.Hosts
	// A host with a lab device's name, whose address isn't known to be the same,
	// is ambiguous, as it is for Resolve. One with a machine's name isn't: the
	// policy has never heard of the machine, and describing it changes no rule.
	if same, ok := r.t.Device(id); ok && same.IPv4 != hosts[id] {
		return cantTell("the policy's hosts and lab.yaml both have %s, and lab.yaml doesn't give it the same address. Rename one, or give the device that ip:", id)
	}
	if r.misread("hosts") {
		return cantTell("the policy's hosts section has a key written twice, or one tailsuite doesn't know")
	}
	if other, ok := r.hosts.of(id); ok {
		return alsoDefined(other)
	}
	a := read(hosts[id])
	if a.Naming == MayName {
		a.why = fmt.Sprintf("the policy's hosts say it's %q, and %s", hosts[id], a.why)
	}
	return a
}

// capFirst starts a sentence.
func capFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// tagCase is a tag that differs only in case from one lab.yaml or tofu/ has.
// Tailscale's docs say it "ignores tag name case"
// (https://tailscale.com/docs/features/tags, read 2026-12-31), and headscale isn't
// Tailscale.
func tagCase(have string) reading {
	return cantTell("it differs only in case from %s. Tailscale's docs say that Tailscale ignores the case of a tag, and no lab has shown that headscale does. Spell both the same way", have)
}

// onlyCase is a login that differs only in case from one lab.yaml has.
func onlyCase(have string) reading {
	return cantTell("it differs only in case from %s, and Tailscale's docs don't say whether Tailscale tells them apart. Spell both the same way", have)
}

// lookalikes are the names a section defines, in order, by what they have in
// common when they differ only in case, or in the spaces around them.
type lookalikes map[string][]string

func findLookalikes[V any](defined map[string]V) lookalikes {
	out := lookalikes{}
	for _, k := range slices.Sorted(maps.Keys(defined)) {
		out[folded(k)] = append(out[folded(k)], k)
	}
	return out
}

// of finds another name the section defines that looks like id.
func (l lookalikes) of(id string) (string, bool) {
	for _, k := range l[folded(id)] {
		if k != id {
			return k, true
		}
	}
	return "", false
}

// folded is the same for two names exactly when strings.EqualFold says they're
// equal without the spaces around them. strings.ToLower isn't: some letters
// have more than two cases.
func folded(name string) string {
	return strings.Map(func(c rune) rune {
		least := c
		for f := unicode.SimpleFold(c); f != c; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		return least
	}, strings.TrimSpace(name))
}

func alsoDefined(other string) reading {
	return cantTell("the policy also defines %q, which differs only in case or spaces, and Tailscale's docs don't say whether Tailscale tells them apart. Rename one", other)
}

// namesUser reads a login. A device with tags is nobody's, whoever added it.
// One that lab.yaml would take is never said not to be a login.
func (r *Resolver) namesUser(id string, d model.Device) reading {
	switch {
	case policy.DomainLogins(id):
		return cantTell("Tailscale reads it as the tailnet's members in that domain, and lab.yaml doesn't say who they are. Name the people, or a group of them")
	case r.t.OneLogin(id):
		if len(d.Tags) > 0 {
			return surely(false)
		}
		return sameLogin(id, d.User)
	case policy.OneWayLogin(id):
		return cantTell("it has a character that no login in Tailscale's docs has, and lab.yaml has no such user. If it's one person's login, list it under users: in lab.yaml")
	case policy.LoginShaped(id):
		return cantTell("part of it could be read as something other than a login, as a * or a port could. Name the devices by tag or address, or write another login")
	}
	return cantTell("it isn't a login as Tailscale's docs write one, such as alice@example.com, alice@github or alice@passkey. Write the login in full")
}

// sameLogin says whether a login is a user's in lab.yaml. Two that differ
// only in case may be one person's.
func sameLogin(id, user string) reading {
	if id != user && strings.EqualFold(id, user) {
		return onlyCase(user)
	}
	return surely(id == user)
}

// sameUser says whether autogroup:self lets the first device reach the
// second: both are one user's, and the first has no tags. That the second has
// none is for the caller to have read.
func sameUser(a, b model.Device) reading {
	if len(a.Tags) > 0 {
		return surely(false)
	}
	same := sameLogin(a.User, b.User)
	if same.Naming == MayName {
		same.why = fmt.Sprintf("its user is %s, and %s's is %s. %s", b.User, a.Name, a.User, capFirst(same.why))
	}
	return same
}

// inGroup reads a group. Each member should be one person's login: another
// that isn't one could be anybody, but doesn't hide the ones that are.
func (r *Resolver) inGroup(id string, d model.Device) reading {
	var members []string
	ok := false
	if r.t.Policy != nil {
		members, ok = r.t.Policy.Policy.Groups[id]
	}
	_, elsewhere := policy.ExternalName(id)
	switch {
	case !ok && policy.SyncedGroup(id):
		return cantTell("it's a group in an identity provider, and neither the policy nor lab.yaml says who is in it. Name the people, or a group the policy defines")
	case elsewhere:
		return cantTell("it's a group in another tailnet, and lab.yaml describes only this one. Name people or devices of this tailnet")
	case strings.Contains(id, "@"):
		return cantTell("its name has an @ in it, so it could be read as a login. Rename the group")
	case !ok || members == nil: // null
		return cantTell("the policy doesn't define it, so tailsuite can't tell who is in it. Define it in groups, or name the people")
	case !policy.PlainGroup(id):
		return cantTell("its name has a character, such as a space, that tailsuite can't be sure Tailscale reads the same way. Rename the group with letters, digits, dots, hyphens and underscores")
	case r.misread("groups"):
		return cantTell("the policy's groups section has a key written twice, or one tailsuite doesn't know")
	}
	if other, ok := r.groups.of(id); ok {
		return alsoDefined(other)
	}
	out := surely(false)
	for _, m := range members {
		in := unknownForm()
		switch {
		case m == "":
			in = cantTell("the entry is empty or null, and Tailscale's docs give that no meaning. Name the person, or remove it")
		case policy.KindOf(m, nil) == policy.User:
			in = r.namesUser(m, d)
		}
		if in.Naming == Names {
			return in
		}
		if in.Naming == MayName && out.Naming == NamesNot {
			out = cantTell("%s has the member %q: %s", id, m, in.why)
		}
	}
	return out
}

// holdsRole reads a role autogroup from the roles lab.yaml lists. Tailscale's
// docs don't say whether autogroup:admin has the owner in it (0025).
func (r *Resolver) holdsRole(login, id string) reading {
	for _, u := range r.t.Users {
		if u.Login != login || len(u.Roles) == 0 {
			continue
		}
		if id == "autogroup:admin" && slices.Contains(u.Roles, "owner") && !slices.Contains(u.Roles, "admin") {
			return cantTell("lab.yaml gives %s the owner role, and Tailscale's docs don't say whether autogroup:admin has the owner in it. Name the person or a group instead", login)
		}
		return surely(slices.Contains(u.Roles, roleOf[id]))
	}
	return cantTell("lab.yaml lists no roles for %s. List them under users:", login)
}

// namesAddress reads one address or prefix against a device. Every device has
// an IPv4 address in the tailnet's range, so a prefix that covers the range
// names them all, and another that meets it may name any whose own isn't
// pinned. No device's IPv6 address is known, and no probe is IPv6. A range
// written first-last is only read when it's wholly outside the tailnet's.
func (r *Resolver) namesAddress(a string, d model.Device) reading {
	const ipv6 = "the lab's probes are IPv4, so they can't show what an IPv6 address in the tailnet opens. Name the devices by tag, user or IPv4 address"
	p, ok := asPrefix(a)
	if !ok {
		l, h, ok := policy.FirstLast(a)
		if !ok || h.Less(l) {
			return cantTell("it isn't an address or a prefix tailsuite can read. Write one, such as 100.64.0.10 or 100.64.0.0/24")
		}
		for _, tailnet := range []netip.Prefix{tailnetV4, tailnetV6, mappedV4} {
			if rangeOverlaps(l, h, tailnet) {
				return firstLastRange("100.64.0.0/24")
			}
		}
		return surely(false)
	}
	switch {
	case strings.Contains(a, "%"):
		return zoned()
	case p.Overlaps(tailnetV6) || p.Overlaps(mappedV4):
		return cantTell(ipv6)
	case !p.Overlaps(tailnetV4):
		return surely(false)
	}
	if written, err := netip.ParsePrefix(a); err == nil && written != p {
		return notItsFirst(p)
	}
	if p.Bits() <= tailnetV4.Bits() {
		return surely(true)
	}
	if own, err := netip.ParseAddr(d.IPv4); err == nil {
		return surely(p.Contains(own))
	}
	if p.IsSingleIP() && slices.ContainsFunc(r.t.Devices, func(o model.Device) bool { return o.IPv4 == p.Addr().String() }) {
		return surely(false) // it's another device's
	}
	return cantTell("lab.yaml gives %s no ip:, so its address could be one of these. Give it its ip:, or name it by its tag or user", d.Name)
}

// misread says whether a section of the policy has a key tailsuite doesn't
// know, or one written twice, so what it defines isn't settled.
func (r *Resolver) misread(section string) bool {
	return slices.ContainsFunc(r.t.Policy.Unknown, func(u policy.UnknownKey) bool {
		first, _, _ := strings.Cut(strings.TrimPrefix(u.Pointer, "/"), "/")
		return strings.EqualFold(first, section)
	})
}
