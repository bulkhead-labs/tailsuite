package policy

import (
	"slices"
	"strconv"
	"strings"
)

// WildcardRule is an accept rule with * or autogroup:danger-all as a source
// (decision 0053), or one a null makes unreadable. It's what the file says: a
// condition can still narrow it, and whether every device gets through is for
// traffic to show.
type WildcardRule struct {
	// Rule is its pointer in the file's own spelling, such as /grants/0. It's
	// "" for a file with neither an acls nor a grants section, which Tailscale
	// reads as one rule that allows everything.
	Rule string
	// Opens is what the rule allows, one entry for each destination and range
	// of ports.
	Opens []Opening
	// Cause is why part of the rule couldn't be read, CausePorts or
	// CauseNull, or "". Opens has the rest.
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
	// A null where a rule's source belongs may stand for every device, so the
	// rule is a candidate, and never a clean one.
	add := func(at string, sources []string, r WildcardRule) {
		if f.RuleHasNull(at) {
			r.Cause = CauseNull
		} else if !fromEveryone(sources) {
			return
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
		add("/grants/"+strconv.Itoa(i), g.Src, r)
	}
	for i, a := range f.Policy.ACLs {
		if !f.MayAccept(i) {
			continue
		}
		var r WildcardRule
		for _, d := range slices.Concat(a.Dst, a.Ports) {
			host, ports := CutPorts(d)
			if _, ok := ACLPorts(a.Proto, ports); !ok {
				r.Cause = CausePorts
			}
			// One at a time, so that a port that can't be read doesn't hide
			// what the others open: traffic can still show it.
			for one := range strings.SplitSeq(ports, ",") {
				ps, _ := ACLPorts(a.Proto, one)
				for _, p := range ps {
					r.Opens = append(r.Opens, opening(host, p))
				}
			}
		}
		add("/acls/"+strconv.Itoa(i), slices.Concat(a.Src, a.Users), r)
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

// MayAccept says whether the ACL at an index accepts, or has a null where
// that would be said, so nobody can tell.
func (f *File) MayAccept(i int) bool {
	at := "/acls/" + strconv.Itoa(i)
	return f.Policy.ACLs[i].Action == "accept" || f.IsNull(at) || f.IsNull(at+"/action")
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
// is set on the device, and no policy file says. A cause means the file
// can't be vouched for, as in WildcardRules.
func (f *File) FunnelEntries() (entries []string, cause string) {
	if cause := f.unreadable("/nodeAttrs"); cause != "" {
		return nil, cause
	}
	for i, a := range f.Policy.NodeAttrs {
		at := "/nodeAttrs/" + strconv.Itoa(i)
		if f.hasNull(at, "attr", "target") {
			return nil, CauseNull
		}
		if !slices.Contains(a.Attr, "funnel") {
			continue
		}
		if own, ok := f.FilePointer(at); ok {
			at = own
		}
		entries = append(entries, at)
	}
	return entries, ""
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
