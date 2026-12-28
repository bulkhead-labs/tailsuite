package policy

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
)

// AllowAll is whether a policy file lets every device reach every other on
// every port, as one rule or the lack of any says it (decision 0050). It
// reads the file, not traffic: what a lab proves is the matrix's to say.
type AllowAll struct {
	State AllowAllState `json:"state"`
	// Rule is the rule the answer is about, as a pointer such as /grants/0:
	// the first that opens everything, or the one that can't be settled. It's
	// in the file's own spelling, /ACLs/0 if that's how the file has it.
	Rule string `json:"rule,omitempty"`
	// Cause is why it's found with no rule (CauseNoSection), or why it's
	// unclear.
	Cause string `json:"cause,omitempty"`
}

// AllowAllState is the answer.
type AllowAllState string

// The three answers.
const (
	// AllowAllFound: one rule goes from every device to every device on every
	// TCP and UDP port, with no condition on it. Or the file has neither an
	// acls nor a grants section, which Tailscale reads the same way.
	AllowAllFound AllowAllState = "found"
	// AllowAllNotFound: no rule does. It never means the policy isn't
	// allow-all, because several rules can add up to that.
	AllowAllNotFound AllowAllState = "not-found"
	// AllowAllUnclear: tailsuite can't tell, for the cause given.
	AllowAllUnclear AllowAllState = "unclear"
)

// Causes an AllowAll gives.
const (
	CauseNoSection      = "no-section"
	CausePosture        = "posture"         // the rule's own srcPosture
	CauseDefaultPosture = "default-posture" // a defaultSrcPosture it falls back to
	CauseVia            = "via"
	CausePorts          = "ports" // a port of the rule's that can't be read
	CauseUnknownKey     = "unknown-key"
	CauseDuplicateKey   = "duplicate-key"
	CauseNull           = "null" // a null where a list belongs
	CauseNoPolicy       = "no-policy"
)

// AllowAll reads whether the policy is allow-all. It's found only in a form
// Tailscale's own docs call that. A condition on the rule, or anything in the
// file tailsuite can't read, is unclear: a wrong "allow-all" is as false a
// claim as a wrong "locked down".
//
// Rules aren't added up. That would be judging the policy on paper, which
// tailsuite leaves to traffic (0001).
func (f *File) AllowAll() AllowAll {
	unclear := func(rule, cause string) AllowAll {
		return AllowAll{State: AllowAllUnclear, Rule: rule, Cause: cause}
	}
	if f == nil {
		return unclear("", CauseNoPolicy)
	}
	if len(f.Unknown) > 0 {
		if strings.HasPrefix(f.Unknown[0].Reason, DuplicateKey) {
			return unclear("", CauseDuplicateKey)
		}
		return unclear("", CauseUnknownKey)
	}
	if f.IsNull("/acls") || f.IsNull("/grants") {
		return unclear("", CauseNull)
	}
	_, hasACLs := f.FilePointer("/acls")
	_, hasGrants := f.FilePointer("/grants")
	if !hasACLs && !hasGrants {
		// Neither section, not just no acls: a file with grants alone allows
		// what they say. An empty section is one, and denies (0021).
		if cause := f.condition("", nil, nil); cause != "" {
			return unclear("", cause)
		}
		return AllowAll{State: AllowAllFound, Cause: CauseNoSection}
	}

	// In the order the page lists the rules. A rule that settles it wins over
	// an earlier one that doesn't.
	answer := AllowAll{State: AllowAllNotFound}
	settled := func(rule string, all, readable bool, cause string) bool {
		if own, ok := f.FilePointer(rule); ok {
			rule = own
		}
		switch {
		case !readable:
			cause = CausePorts
		case !all:
			return false
		case cause == "":
			answer = AllowAll{State: AllowAllFound, Rule: rule}
			return true
		}
		if answer.State == AllowAllNotFound {
			answer = unclear(rule, cause)
		}
		return false
	}
	for i, g := range f.Policy.Grants {
		if !fromEveryone(g.Src) || !slices.Contains(g.Dst, "*") {
			continue
		}
		at := "/grants/" + strconv.Itoa(i)
		all, readable := grantOpensAll(g.IP)
		if settled(at, all, readable, f.condition(at, g.SrcPosture, g.Via)) {
			return answer
		}
	}
	for i, a := range f.Policy.ACLs {
		if a.Action != "accept" || !fromEveryone(append(slices.Clone(a.Src), a.Users...)) {
			continue
		}
		at := "/acls/" + strconv.Itoa(i)
		all, readable := aclOpensAll(a.Proto, append(slices.Clone(a.Dst), a.Ports...))
		if settled(at, all, readable, f.condition(at, a.SrcPosture, nil)) {
			return answer
		}
	}
	return answer
}

// fromEveryone says whether a rule's sources include every device.
// autogroup:danger-all does: "all devices, even those outside your tailnet".
func fromEveryone(src []string) bool {
	return slices.Contains(src, "*") || slices.Contains(src, "autogroup:danger-all")
}

// condition is what limits a rule that would otherwise open everything, as a
// cause, or "". An empty srcPosture turns defaultSrcPosture off, and an empty
// via is the same as none. A null is neither, so it's a cause of its own.
func (f *File) condition(at string, posture, via []string) string {
	switch {
	case at != "" && (f.IsNull(at+"/srcPosture") || f.IsNull(at+"/via")):
		return CauseNull
	case len(posture) > 0:
		return CausePosture
	case posture == nil && f.IsNull("/defaultSrcPosture"):
		return CauseNull
	case posture == nil && len(f.Policy.DefaultSrcPosture) > 0:
		return CauseDefaultPosture
	case len(via) > 0:
		return CauseVia
	}
	return ""
}

// opened are the TCP and UDP ports a rule opens.
type opened struct{ tcp, udp []portRange }

type portRange struct{ first, last int }

// add takes in ports of a protocol. No protocol means TCP and UDP both.
func (o *opened) add(protocol string, r portRange) {
	if protocol == "" || protocol == "tcp" {
		o.tcp = append(o.tcp, r)
	}
	if protocol == "" || protocol == "udp" {
		o.udp = append(o.udp, r)
	}
}

func (o opened) all() bool { return coversAll(o.tcp) && coversAll(o.udp) }

// coversAll says whether ranges together hold every port, 1 to 65535.
func coversAll(rs []portRange) bool {
	rs = slices.SortedFunc(slices.Values(rs), func(a, b portRange) int { return cmp.Compare(a.first, b.first) })
	next := 1
	for _, r := range rs {
		if r.first > next {
			return false
		}
		next = max(next, r.last+1)
	}
	return next > maxPort
}

// grantOpensAll reads a grant's ip list: *, a port or range, or either after
// a protocol. readable is false when an entry is anything else.
func grantOpensAll(ip []string) (all, readable bool) {
	var o opened
	for _, e := range ip {
		protocol, ports, ok := strings.Cut(e, ":")
		if !ok {
			protocol, ports = "", e
		} else if protocol, ok = protocolName(protocol); !ok || protocol == "" {
			return false, false
		}
		r, ok := readPorts(ports)
		if !ok {
			return false, false
		}
		o.add(protocol, r)
	}
	return o.all(), true
}

// aclOpensAll reads an ACL's destinations, host:ports, that name every
// device. An ACL's ports can be a list, with commas.
func aclOpensAll(proto string, dst []string) (all, readable bool) {
	protocol, ok := protocolName(proto)
	var o opened
	for _, d := range dst {
		host, ports := "", ""
		if i := strings.LastIndexByte(d, ':'); i >= 0 {
			host, ports = d[:i], d[i+1:]
		} else {
			host = d
		}
		if host != "*" {
			continue
		}
		if !ok {
			return false, false
		}
		for p := range strings.SplitSeq(ports, ",") {
			r, ok := readPorts(p)
			if !ok {
				return false, false
			}
			o.add(protocol, r)
		}
	}
	return o.all(), true
}

const maxPort = 65535

// readPorts reads *, a port, or a range such as 80-90.
func readPorts(s string) (portRange, bool) {
	if s == "*" {
		return portRange{0, maxPort}, true
	}
	lo, hi, isRange := strings.Cut(s, "-")
	if !isRange {
		hi = lo
	}
	first, err1 := strconv.ParseUint(lo, 10, 16)
	last, err2 := strconv.ParseUint(hi, 10, 16)
	if err1 != nil || err2 != nil || first > last {
		return portRange{}, false
	}
	return portRange{int(first), int(last)}, true
}

// ProtocolName is a rule's protocol as the planner reads it: tcp, udp,
// another protocol Tailscale's docs name, or "" when the rule gives none.
// A protocol can also be its IANA number, 1 to 255, returned as written;
// ok is false when it isn't one the planner can read.
func ProtocolName(p string) (string, bool) { return protocolName(p) }

// protocolName is tcp, udp, another protocol Tailscale's docs name, or ""
// when the rule gives none. A protocol can also be its IANA number, 1 to 255.
func protocolName(p string) (string, bool) {
	switch p {
	case "", "tcp", "udp", "icmp", "igmp", "ipv4", "ip-in-ip", "egp", "igp", "gre", "esp", "ah", "sctp":
		return p, true
	case "6":
		return "tcp", true
	case "17":
		return "udp", true
	}
	n, err := strconv.ParseUint(p, 10, 8)
	return p, err == nil && n > 0
}
