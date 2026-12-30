package policy

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// WildcardRule is an accept rule with * or autogroup:danger-all as a source
// (decision 0053), or one that may be: a null, or a part in no form the docs
// give, makes it unreadable. It's what the file says: a condition can still
// narrow it, and whether every device gets through is for traffic to show.
type WildcardRule struct {
	// Rule is its pointer in the file's own spelling, such as /grants/0. It's
	// "" for a file with neither an acls nor a grants section, which Tailscale
	// reads as one rule that allows everything.
	Rule string
	// Opens is what the rule allows, one entry for each destination and range
	// of ports.
	Opens []Opening
	// Cause is why part of the rule couldn't be read, or "": CausePorts, whose
	// Opens has the rest, or CauseNull or CauseForm, when the rule may not be
	// one of these at all.
	Cause string
}

// Opening is a range of ports a rule opens on a destination.
type Opening struct {
	// Dst is the destination as the file names it, without its ports.
	Dst string
	// Protocol is tcp, udp, or another; "" is TCP and UDP both.
	Protocol    string
	First, Last int
}

// WildcardRules lists those rules, in the order the page lists them. A rule
// that covers every device another way, such as by an address range, isn't
// one. A cause means the file can't be vouched
// for, so no list says anything: an unknown key, a key written twice, or a
// null section.
func (f *File) WildcardRules() (rules []WildcardRule, cause string) {
	if cause := f.unreadable("/acls", "/grants"); cause != "" {
		return nil, cause
	}
	_, hasACLs := f.FilePointer("/acls")
	_, hasGrants := f.FilePointer("/grants")
	if !hasACLs && !hasGrants {
		return []WildcardRule{{Opens: []Opening{{Dst: "*", Last: maxPort}}}}, ""
	}
	// A source nobody can read may stand for every device, so the rule is a
	// candidate, and never a clean one. read says whether the rest of the rule
	// has what it needs.
	add := func(at string, from everyone, read bool, r WildcardRule) {
		switch {
		case f.RuleHasNull(at):
			r.Cause = CauseNull
		case from == notEveryone:
			return
		case from != isEveryone || !read:
			r.Cause = CauseForm
		}
		r.Rule = at
		if own, ok := f.FilePointer(at); ok {
			r.Rule = own
		}
		rules = append(rules, r)
	}
	for i, g := range f.Policy.Grants {
		var r WildcardRule
		for _, e := range g.IP {
			p, ok := GrantPorts(e)
			if !ok {
				r.Cause = CausePorts
				continue
			}
			for _, d := range g.Dst {
				r.Opens = append(r.Opens, opening(d, p))
			}
		}
		add("/grants/"+strconv.Itoa(i), f.everySource(g.Src), g.Dst != nil && (g.IP != nil || len(g.App) > 0), r)
	}
	for i, a := range f.Policy.ACLs {
		var r WildcardRule
		protocol, known := f.ACLProtocol(i)
		dst := either(a.Dst, a.Ports)
		for _, d := range dst {
			if !known {
				r.Cause = CausePorts
				break
			}
			host, ports := CutPorts(d)
			if _, ok := ACLPorts(protocol, ports); !ok {
				r.Cause = CausePorts
			}
			// One at a time, so that a port that can't be read doesn't hide
			// what the others open: traffic can still show it.
			for one := range strings.SplitSeq(ports, ",") {
				ps, _ := ACLPorts(protocol, one)
				for _, p := range ps {
					r.Opens = append(r.Opens, opening(host, p))
				}
			}
		}
		add("/acls/"+strconv.Itoa(i), f.everySource(either(a.Src, a.Users)), a.Action == accept && dst != nil && !a.inBothSpellings(), r)
	}
	return rules, ""
}

// opening is what GrantPorts or ACLPorts read, on one destination.
func opening(dst string, p Ports) Opening {
	o := Opening{Dst: dst, First: p.First, Last: p.Last}
	if len(p.Protocols) == 1 {
		o.Protocol = p.Protocols[0]
	}
	return o
}

// RuleHasNull says whether the grant or ACL at a pointer such as /grants/0
// has a null where its action, source, destination, protocol, ports or app
// capabilities belong. What it opens then can't be told, and to whom. A null
// inside a capability is the app's own to read.
func (f *File) RuleHasNull(at string) bool {
	return f.hasNull(at, "action", "src", "users", "dst", "ports", "proto", "ip", "app")
}

// FunnelEntries lists the nodeAttrs entries that let a device turn on
// Funnel, as pointers in the file's own spelling. Whether a device has it on
// is set on the device, and no policy file says. An entry counts only when it
// has funnel, and a target in a form the docs give. A cause means nobody can
// tell: the file can't be vouched for, as in WildcardRules, or no entry counts
// and one could, but for an attribute or a target that's missing or in no such
// form (CauseForm). One with an empty list of targets is for nobody.
func (f *File) FunnelEntries() (entries []string, cause string) {
	if cause := f.unreadable("/nodeAttrs"); cause != "" {
		return nil, cause
	}
	unclear := ""
	for i, a := range f.Policy.NodeAttrs {
		at := "/nodeAttrs/" + strconv.Itoa(i)
		if f.hasNull(at, "attr", "target") {
			return nil, CauseNull
		}
		funnel := slices.Contains(a.Attr, "funnel")
		switch {
		case a.Target != nil && len(a.Target) == 0:
		case funnel && slices.ContainsFunc(a.Target, f.targets):
			if own, ok := f.FilePointer(at); ok {
				at = own
			}
			entries = append(entries, at)
		case funnel || slices.ContainsFunc(a.Attr, mayBeFunnel):
			unclear = CauseForm
		}
	}
	if len(entries) > 0 {
		return entries, ""
	}
	return nil, unclear
}

// targets says whether a nodeAttrs target is in a form the docs give for one: *,
// or a name that both sides of a rule take, but for an IP set and every login in
// a domain. The selectors page says no to a user as well, and the policy file
// page names users as targets and shows one.
func (f *File) targets(v string) bool {
	return KindOf(v, nil) != IPSet && !DomainLogins(v) && f.everyone([]string{v}, []string{"*"}, func(v string) bool { return slices.Contains(eitherSideAutogroups, v) }) != mayBeEveryone
}

// attribute is a node attribute as Tailscale's docs write every one of theirs:
// randomize-client-port, drive:share, nextdns:abc123 or
// controld:abc123?priority=1 (every page of the docs, checked 2026-12-29).
var attribute = regexp.MustCompile(`^[a-z][a-z0-9-]*(:[!-~]+)?$`)

// mayBeFunnel says whether an attribute that isn't funnel could be read as it:
// it's in no form the docs give, or it has the word in it.
func mayBeFunnel(attr string) bool {
	return !attribute.MatchString(attr) || strings.Contains(strings.ToLower(attr), "funnel")
}

// unreadable is why the file, or one of the sections named, can't be vouched
// for, or "".
func (f *File) unreadable(sections ...string) string {
	if f == nil {
		return CauseNoPolicy
	}
	if len(f.Unknown) > 0 {
		if strings.HasPrefix(f.Unknown[0].Reason, DuplicateKey) {
			return CauseDuplicateKey
		}
		return CauseUnknownKey
	}
	if slices.ContainsFunc(sections, f.IsNull) {
		return CauseNull
	}
	return ""
}

// hasNull says whether a rule, one of its fields, or an entry of one is
// null: what it means there isn't documented.
func (f *File) hasNull(at string, fields ...string) bool {
	if f.IsNull(at) {
		return true
	}
	for _, field := range fields {
		if f.IsNull(at + "/" + field) {
			return true
		}
		for i := 0; ; i++ {
			entry := at + "/" + field + "/" + strconv.Itoa(i)
			if _, ok := f.FilePointer(entry); !ok {
				break
			}
			if f.IsNull(entry) {
				return true
			}
		}
	}
	return false
}
