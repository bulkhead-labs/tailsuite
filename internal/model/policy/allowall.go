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
	CauseNull           = "null" // a null where a value belongs
	CauseNoPolicy       = "no-policy"
	CauseForm           = "form" // a part that's missing, or in no form Tailscale's docs give (0063)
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
	if cause := f.unreadable("/acls", "/grants"); cause != "" {
		return unclear("", cause)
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
		at := "/grants/" + strconv.Itoa(i)
		from, to := f.everySource(g.Src), f.everyDestination(g.Dst)
		if from == notEveryone || to == notEveryone {
			continue
		}
		all, readable := grantOpensAll(g.IP)
		cause := f.condition(at, g.SrcPosture, g.Via)
		switch {
		case f.RuleHasNull(at):
			all, readable, cause = true, true, CauseNull
		case g.IP == nil && len(g.App) == 0:
			all, cause = true, CauseForm // nothing says what it opens
		case from != isEveryone || to != isEveryone:
			cause = CauseForm
		}
		if settled(at, all, readable, cause) {
			return answer
		}
	}
	for i, a := range f.Policy.ACLs {
		at := "/acls/" + strconv.Itoa(i)
		dst := either(a.Dst, a.Ports)
		from, to := f.everySource(either(a.Src, a.Users)), f.everyDestination(hostsOf(dst))
		if from == notEveryone || to == notEveryone {
			continue
		}
		all, sure, readable := f.aclOpensAll(i, dst)
		cause := f.condition(at, a.SrcPosture, nil)
		switch {
		case f.RuleHasNull(at):
			all, readable, cause = true, true, CauseNull
		case a.Action != accept || a.inBothSpellings() || from != isEveryone || !sure:
			cause = CauseForm
		}
		if settled(at, all, readable, cause) {
			return answer
		}
	}
	return answer
}

// condition is what limits a rule that would otherwise open everything, as a
// cause, or "". An empty srcPosture turns defaultSrcPosture off. A null one is
// neither that nor none, so it's a cause of its own. Leaving via out is the same
// as "[] or null" (https://tailscale.com/docs/reference/syntax/grants).
func (f *File) condition(at string, posture, via []string) string {
	switch {
	case at != "" && f.IsNull(at+"/srcPosture"):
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

type portRange struct{ first, last int }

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

// grantOpensAll reads a grant's ip list. readable is false when an entry
// can't be read.
func grantOpensAll(ip []string) (all, readable bool) {
	var opened []Ports
	for _, e := range ip {
		p, ok := GrantPorts(e)
		if !ok {
			return false, false
		}
		opened = append(opened, p)
	}
	return opensAll(opened), true
}

// aclOpensAll reads the ports of the destinations, host:ports, that name every
// device, or may, in the ACL at an index. Each has ports of its own, so sure
// says that those that do name every device open every port between them. When
// it takes one that only may, all is true and sure isn't: nobody can read a
// policy as allow-all from that (0063). One with no destination at all could
// open anything.
func (f *File) aclOpensAll(i int, dst []string) (all, sure, readable bool) {
	if dst == nil {
		return true, false, true
	}
	protocol, known := f.ACLProtocol(i)
	var surely, maybe []Ports
	readable = true
	for _, d := range dst {
		host, ports := CutPorts(d)
		to := f.everyDestination([]string{host})
		if to == notEveryone {
			continue
		}
		ps, ok := ACLPorts(protocol, ports)
		switch {
		case known && ok && to == isEveryone:
			surely = append(surely, ps...)
		case known && ok:
			maybe = append(maybe, ps...)
		case to == isEveryone:
			return false, false, false
		default:
			readable = false
		}
	}
	if opensAll(surely) {
		return true, true, true
	}
	return opensAll(slices.Concat(surely, maybe)), false, readable
}

const maxPort = 65535

// readPorts reads *, a port from 1, or a range such as 80-90, each number as
// the docs write one: with no sign, space or leading zero.
func readPorts(s string) (portRange, bool) {
	if s == "*" {
		return portRange{0, maxPort}, true
	}
	lo, hi, isRange := strings.Cut(s, "-")
	if !isRange {
		hi = lo
	}
	first, ok1 := readNumber(lo, maxPort)
	last, ok2 := readNumber(hi, maxPort)
	if !ok1 || !ok2 || first > last {
		return portRange{}, false
	}
	return portRange{first, last}, true
}

// readNumber reads a number from 1 to most, with nothing before its first
// digit, a zero included.
func readNumber(s string, most int) (int, bool) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > most || strconv.Itoa(n) != s {
		return 0, false
	}
	return n, true
}

// protocolNumbers are the protocols Tailscale's docs name, by IANA number.
var protocolNumbers = map[string]string{
	"1": "icmp", "2": "igmp", "4": "ip-in-ip", "6": "tcp", "8": "egp", "9": "igp",
	"17": "udp", "47": "gre", "50": "esp", "51": "ah", "132": "sctp",
}

// ProtocolName is tcp, udp, another protocol Tailscale's docs name, or ""
// when the rule gives none. A protocol can also be its IANA number, 1 to 255:
// one the docs name is given by that name, and any other as its number. ok is
// false for anything else, "TCP" and "06" included: the docs' names are
// lowercase, and their numbers have no leading zero.
func ProtocolName(p string) (name string, ok bool) {
	switch p {
	case "", "tcp", "udp", "icmp", "igmp", "ip-in-ip", "egp", "igp", "gre", "esp", "ah", "sctp":
		return p, true
	case "ipv4":
		return "ip-in-ip", true // the docs' other name for it, which reads as IP version 4
	}
	if _, ok := readNumber(p, 255); !ok {
		return "", false
	}
	if name, ok := protocolNumbers[p]; ok {
		return name, true
	}
	return p, true
}
