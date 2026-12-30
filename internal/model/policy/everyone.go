package policy

import (
	"regexp"
	"slices"
	"strings"
)

// everyone is whether one side of a rule names every device: with *, or with
// autogroup:danger-all as a source. Another way to cover them all, such as an
// address range, isn't looked for (decisions 0050 and 0053).
type everyone int

// The zero value claims nothing. Only forms Tailscale's docs give are ever
// said not to be every device (decision 0063).
const (
	mayBeEveryone everyone = iota
	isEveryone
	notEveryone
)

// The names below are in a form the docs give for one side of a rule or both,
// and none is every device. They're from the policy file and "Targets and
// selectors" pages, checked 2026-12-29:
// https://tailscale.com/docs/reference/syntax/policy-file
// https://tailscale.com/docs/reference/targets-and-selectors
//
// The docs give autogroup:danger-all and autogroup:shared as sources only, and
// autogroup:internet and autogroup:self as destinations only.
// autogroup:members is the older name of autogroup:member, which "will
// continue to work". autogroup:nonroot is for SSH logins alone.
var (
	eitherSideAutogroups = []string{
		"autogroup:member", "autogroup:members", "autogroup:tagged", "autogroup:owner", "autogroup:admin",
		"autogroup:it-admin", "autogroup:network-admin", "autogroup:billing-admin", "autogroup:auditor",
	}
	sourceAutogroups      = append([]string{"autogroup:shared"}, eitherSideAutogroups...)
	destinationAutogroups = append([]string{"autogroup:internet", "autogroup:self"}, eitherSideAutogroups...)

	// svc:web-server is a Tailscale Service, and appc:example-app an app
	// connector (https://tailscale.com/docs/features/app-connectors/magicip-mode),
	// by the name of its app: one in the docs is "github app".
	destinationOnly = regexp.MustCompile(`^(svc:[A-Za-z0-9][A-Za-z0-9._-]*|appc:[A-Za-z0-9]([A-Za-z0-9._ -]*[A-Za-z0-9])?)$`)

	domainLogins = regexp.MustCompile(`^user:\*@[^@:*\s]+$`)

	// A synced group's name "can include spaces, but not the @ symbol"
	// (https://tailscale.com/docs/integrations/identity/okta/okta-scim).
	syncedGroup = regexp.MustCompile(`^group:[^@*/\s]([^@*]*[^@*\s])?@[\p{L}\p{N}-]+(\.[\p{L}\p{N}-]+)*$`)

	// group://partner/eng and tag://partner/ci are another tailnet's, by its name
	// in externalTailnets, and sources only
	// (https://tailscale.com/docs/features/declarative-node-sharing).
	external = regexp.MustCompile(`^(?:group|tag)://([^@:/*\s]+)/[^@:/*\s]+$`)
)

// DomainLogins says whether a name is every member in one domain, as the docs
// write it: user:*@example.com.
func DomainLogins(v string) bool { return domainLogins.MatchString(v) }

// PeopleOrDevices says whether a name is an autogroup that the docs give for some
// of the tailnet's own users or devices, on either side of a rule.
func PeopleOrDevices(v string) bool { return slices.Contains(eitherSideAutogroups, v) }

// SyncedGroup says whether a name is a group's in an identity provider, as the
// docs write it: group:security-team@example.com. The policy never says who is
// in it.
func SyncedGroup(v string) bool { return syncedGroup.MatchString(v) }

// ExternalName gives the tailnet of a group or a tag that's another tailnet's:
// partner, for group://partner/eng.
func ExternalName(v string) (tailnet string, ok bool) {
	if m := external.FindStringSubmatch(v); m != nil {
		return m[1], true
	}
	return "", false
}

// everySource reads a rule's sources, which are nil when it gives none.
// autogroup:danger-all is "all devices, even those outside your tailnet".
func (f *File) everySource(src []string) everyone {
	return f.everyone(src, []string{"*", "autogroup:danger-all"}, func(v string) bool {
		tailnet, isExternal := ExternalName(v)
		_, known := f.Policy.ExternalTailnets[tailnet]
		_, ours := f.Policy.Groups[v] // then it's whoever the policy says, as documented reads
		return slices.Contains(sourceAutogroups, v) || isExternal && known && !ours || addressAndPort(v)
	})
}

// everyDestination reads a rule's destinations, without an ACL's ports. They're
// nil when it gives none.
func (f *File) everyDestination(dst []string) everyone {
	return f.everyone(dst, []string{"*"}, func(v string) bool {
		return slices.Contains(destinationAutogroups, v) || destinationOnly.MatchString(v)
	})
}

// everyone reads one side of a rule, where the names in all are every device.
// Any entry the docs give no form for may be: headscale 0.29.6 reads " *" as *.
// oneSide says whether a name is in one of the forms the docs give for that
// side alone. A name in hosts is only ever that host's.
func (f *File) everyone(entries, all []string, oneSide func(string) bool) everyone {
	out := notEveryone
	if entries == nil {
		out = mayBeEveryone
	}
	for _, v := range entries {
		_, host := f.Policy.Hosts[v]
		switch {
		case !host && slices.Contains(all, v):
			return isEveryone
		case !f.documented(v) && (host || !oneSide(v)):
			out = mayBeEveryone
		}
	}
	return out
}

// documented says whether a name is in a form the docs give for both sides of
// a rule, and so is all it stands for: a host's address, a group's members or
// an IP set's entries. Then it can't be every device. Whom it does name is for
// suite.Resolver to say.
func (f *File) documented(v string) bool {
	// The docs write a host both ways: example-host-1 and host:example-host-1.
	name, prefixed := strings.CutPrefix(v, "host:")
	if a, ok := f.Policy.Hosts[name]; ok || prefixed {
		return ok && hostName(name) && plainAddress(a)
	}
	if strings.Contains(v, "*") {
		return DomainLogins(v)
	}
	switch KindOf(v, nil) {
	case User:
		return OneWayLogin(v)
	case Tag:
		return PlainTag(v)
	case Address:
		return plainAddress(v)
	case Group:
		documented, defined := f.groups[v]
		return documented || !defined && SyncedGroup(v)
	case IPSet:
		return f.ipsets[v]
	}
	return false // an autogroup not listed above, or a name nothing defines
}

// readNames reads what each group and each IP set stands for, once, however many
// rules and sets name it.
func (f *File) readNames() {
	f.groups, f.ipsets = map[string]bool{}, map[string]bool{}
	for name, members := range f.Policy.Groups {
		// "Each group member is specified by their full email address."
		f.groups[name] = members != nil && !slices.ContainsFunc(members, func(m string) bool { return !OneWayLogin(m) })
	}
	for name := range f.Policy.IPSets {
		f.readIPSet(name)
	}
}

// readIPSet says whether an IP set is defined, with every entry in a form the
// docs give, last validated 2025-10-29 and checked 2026-12-29: add, remove or
// neither, then an address, a prefix, a first-last range, host:name,
// autogroup:internet or another IP set, which can't have this one in it. The
// selectors page allows a user too, and the IP sets page doesn't. One login isn't
// every device whichever holds.
// https://tailscale.com/docs/features/tailnet-policy-file/ip-sets
func (f *File) readIPSet(name string) bool {
	if documented, read := f.ipsets[name]; read {
		return documented
	}
	f.ipsets[name] = false // so that a set with itself in it isn't
	entries := f.Policy.IPSets[name]
	f.ipsets[name] = entries != nil && !slices.ContainsFunc(entries, func(e string) bool {
		target, add := strings.CutPrefix(e, "add ")
		if !add {
			target = strings.TrimPrefix(e, "remove ")
		}
		switch {
		case strings.HasPrefix(target, "ipset:"):
			return !f.readIPSet(target)
		case strings.HasPrefix(target, "host:"):
			return !f.documented(target)
		case KindOf(target, nil) == User:
			return !OneWayLogin(target)
		}
		return target != "autogroup:internet" && (!isAddress(target) || strings.Contains(target, "%"))
	})
	return f.ipsets[name]
}

// plainAddress says whether a rule's or a host's address is in a form the docs
// give: one address, or a prefix. A first-last range is for IP sets alone, and
// no address in a policy has an IPv6 zone.
func plainAddress(v string) bool { return isAddress(v) && !strings.ContainsAny(v, "-%") }

// hostName says whether a name in hosts can be only that host's. The docs rule
// out an @ and nothing else, but text with a * or a colon, or with a space
// around it, may be read as something else that's in the policy.
func hostName(v string) bool {
	return v != "" && KindOf(v, nil) == Other && !strings.ContainsAny(v, "*:") && strings.TrimSpace(v) == v
}

// addressAndPort says whether a name is [1:2:3::4]:80, which is how the policy
// file page writes an IPv6 address among an ACL's sources too.
func addressAndPort(v string) bool {
	host, port := CutPorts(v)
	_, ok := readNumber(port, maxPort)
	return ok && strings.HasPrefix(v, "[") && plainAddress(host)
}

// either is a rule's field or its older spelling, src or users, and nil when
// the rule has neither. An empty list is nobody, which isn't the same.
func either(list, older []string) []string {
	if list == nil && older == nil {
		return nil
	}
	return append(append([]string{}, list...), older...)
}

// inBothSpellings says whether an ACL gives its sources as src and users, or
// its destinations as dst and ports. The docs don't say which counts then, and
// both engines refuse it.
func (r ACL) inBothSpellings() bool {
	return r.Src != nil && r.Users != nil || r.Dst != nil && r.Ports != nil
}

// hostsOf are an ACL's destinations without their ports.
func hostsOf(dst []string) []string {
	if dst == nil {
		return nil
	}
	out := make([]string, len(dst))
	for i, d := range dst {
		out[i], _ = CutPorts(d)
	}
	return out
}
