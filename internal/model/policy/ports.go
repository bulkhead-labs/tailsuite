package policy

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Ports are ports a rule opens. It's the one reading of a rule's protocols
// and ports: AllowAll and WildcardRules use it, the page is given it, and a
// lab starts only on what it can read, so nothing reads them a second way
// (decisions 0054, 0055).
type Ports struct {
	// Protocols are by name, or by number when the docs name none. A rule
	// that gives none opens TCP and UDP, so both are here.
	Protocols   []string
	First, Last int
	// Spec is the same in one spelling: "tcp:80", "80-90" when the rule
	// gives no protocol, "*" for every port.
	Spec string
}

func newPorts(protocol string, r portRange) Ports {
	spec := strconv.Itoa(r.first)
	switch {
	case r.first == 0 && r.last == maxPort:
		spec = "*"
	case r.first != r.last:
		spec += "-" + strconv.Itoa(r.last)
	}
	p := Ports{Protocols: []string{"tcp", "udp"}, First: r.first, Last: r.last, Spec: spec}
	if protocol != "" {
		p.Protocols, p.Spec = []string{protocol}, protocol+":"+spec
	}
	return p
}

// GrantPorts reads one entry of a grant's ip list: *, a port or range, or
// either after a protocol. ok is false when it's anything else, a spelling
// some engine takes included (decision 0055).
func GrantPorts(entry string) (p Ports, ok bool) {
	p, why := readGrant(entry)
	return p, why == ""
}

// ACLPorts reads an ACL's protocol with the ports of one destination, which
// can be a list, with commas. ok is false when either can't be read.
func ACLPorts(proto, ports string) (ps []Ports, ok bool) {
	protocol, ok := ProtocolName(proto)
	if !ok {
		return nil, false
	}
	ps, why := readACL(protocol, ports)
	return ps, why == ""
}

// ACLProtocol is the protocol of the ACL at an index, by name, or "" when it
// gives none. ok is false when it gives one that can't be read, "" and null
// included: neither is the same as leaving it out (decision 0055).
func (f *File) ACLProtocol(i int) (name string, ok bool) {
	proto := f.Policy.ACLs[i].Proto
	if _, given := f.FilePointer("/acls/" + strconv.Itoa(i) + "/proto"); given && proto == "" {
		return "", false
	}
	return ProtocolName(proto)
}

// accept is the one action Tailscale's docs give an ACL: "the only possible
// action is accept" (policy file page, checked 2026-12-29).
const accept = "accept"

// How to write what the docs give a form for.
const (
	portForms     = "a port is a number from 1 to 65535, a range is two of them such as 80-90, and every port is *"
	protocolForms = "a protocol is tcp, udp, icmp, igmp, ipv4, ip-in-ip, egp, igp, gre, esp, ah, sctp, or a number from 1 to 255"
	portlessForm  = "only TCP, UDP and SCTP take ports, and any other protocol takes only *"
)

// readGrant is GrantPorts, with why an entry can't be read.
func readGrant(entry string) (p Ports, why string) {
	protocol, ports, has := strings.Cut(entry, ":")
	if !has {
		protocol, ports = "", entry
	} else {
		var ok bool
		if protocol, ok = ProtocolName(protocol); !ok || protocol == "" {
			return Ports{}, protocolForms
		}
	}
	if strings.Contains(ports, ",") {
		return Ports{}, "a grant takes no list with commas: give each port or range an entry of its own"
	}
	r, ok := readPorts(ports)
	if !ok {
		return Ports{}, portForms
	}
	if !takesPorts(protocol) && ports != "*" {
		return Ports{}, portlessForm
	}
	return newPorts(protocol, r), ""
}

// readACL reads the ports of an ACL's destination, for a protocol as
// ProtocolName gives it, with why they can't be read.
func readACL(protocol, ports string) (ps []Ports, why string) {
	for p := range strings.SplitSeq(ports, ",") {
		r, ok := readPorts(p)
		if !ok {
			return nil, portForms
		}
		if p == "*" && ports != "*" {
			return nil, "* is every port, so it goes alone"
		}
		if !takesPorts(protocol) && p != "*" {
			return nil, portlessForm
		}
		ps = append(ps, newPorts(protocol, r))
	}
	return ps, ""
}

// takesPorts says whether a rule for a protocol, as ProtocolName gives it,
// can name ports: "Only TCP, UDP, and SCTP traffic support specifying ports."
func takesPorts(protocol string) bool {
	return slices.Contains([]string{"", "tcp", "udp", "sctp"}, protocol)
}

// UnreadableForm is a rule's action, protocol or port that isn't in a form
// Tailscale's docs give (decisions 0055 and 0063), or a part of an ssh rule that
// Tailscale wouldn't save the policy with (0065) or that takes a name of
// tailsuite's own.
type UnreadableForm struct {
	// Pointer is where it is, in the file's own spelling.
	Pointer string
	// Reason says what's there and what the docs give instead.
	Reason string
	// SSH says it's in an ssh rule.
	SSH bool
}

// UnreadableForms lists them for every grant, ACL and ssh rule. An engine may
// take one all the same, and then a lab would answer for a policy Tailscale may
// read another way, or not at all.
func (f *File) UnreadableForms() []UnreadableForm {
	var out []UnreadableForm
	ssh := false
	add := func(canonical, reason string) {
		own, ok := f.FilePointer(canonical)
		if !ok {
			own = canonical
		}
		out = append(out, UnreadableForm{Pointer: own, Reason: reason, SSH: ssh})
	}
	const null = " is null, which the docs give no meaning; write a value, or leave it out"
	for i, g := range f.Policy.Grants {
		at := "/grants/" + strconv.Itoa(i)
		switch {
		case f.IsNull(at + "/ip"):
			add(at+"/ip", "the grant's ip"+null)
			continue
		case len(g.IP) == 0 && len(g.App) == 0:
			add(at, "the grant has neither ip nor app, and needs one of them")
		}
		for j, e := range g.IP {
			entry := at + "/ip/" + strconv.Itoa(j)
			if f.IsNull(entry) {
				add(entry, "an entry of the grant's ip"+null)
			} else if e == "*:*" {
				add(entry, `the grant's ip has "*:*", which Tailscale's docs show in one example, and give no meaning; write "*" for every port and protocol`)
			} else if _, why := readGrant(e); why != "" {
				add(entry, "the grant's ip has "+strconv.Quote(e)+", which isn't a form Tailscale's docs give: "+why)
			}
		}
	}
	for i, a := range f.Policy.ACLs {
		at := "/acls/" + strconv.Itoa(i)
		_, hasAction := f.FilePointer(at + "/action")
		switch {
		case f.IsNull(at): // it has no form to read, and the pairs it could be about are REFUSED (0056)
		case !hasAction:
			add(at, "the ACL has no action, and needs one: accept, the only one Tailscale's docs give")
		case f.IsNull(at + "/action"):
			add(at+"/action", "the ACL's action is null, which the docs give no meaning; the only one they give is accept")
		case a.Action != accept:
			add(at+"/action", "the ACL's action is "+strconv.Quote(a.Action)+", and the only one Tailscale's docs give is accept")
		}
		_, given := f.FilePointer(at + "/proto")
		protocol, known := ProtocolName(a.Proto)
		switch {
		case f.IsNull(at + "/proto"):
			add(at+"/proto", "the ACL's proto"+null)
		case given && a.Proto == "":
			add(at+"/proto", "the ACL's proto is empty; name a protocol, or leave it out for TCP and UDP")
		case !known:
			add(at+"/proto", "the ACL's proto is "+strconv.Quote(a.Proto)+", which isn't a form Tailscale's docs give: "+protocolForms)
			protocol = "" // its ports are still read, as far as they can be
		}
		for _, list := range []struct {
			field string
			dst   []string
		}{{"dst", a.Dst}, {"ports", a.Ports}} {
			if f.IsNull(at + "/" + list.field) {
				add(at+"/"+list.field, "the ACL's "+list.field+null)
				continue
			}
			for j, d := range list.dst {
				entry := at + "/" + list.field + "/" + strconv.Itoa(j)
				_, ports := CutPorts(d)
				if f.IsNull(entry) {
					add(entry, "an entry of the ACL's "+list.field+null)
				} else if ports == "" {
					add(entry, "the ACL's destination "+strconv.Quote(d)+" gives no ports: write it with them, as in tag:db:5432 or tag:db:*")
				} else if _, why := readACL(protocol, ports); why != "" {
					add(entry, "the ports of the ACL's destination "+strconv.Quote(d)+" aren't in a form Tailscale's docs give: "+why)
				}
			}
		}
	}
	ssh = true
	f.unreadableSSH(add)
	return out
}

// CutPorts splits an ACL's destination, host:ports, at its last colon, so an
// IPv6 address keeps its own, and loses the brackets it's written in. Anything
// else keeps its brackets, since the docs put none there and headscale 0.29.6
// rejects them. ports is "" when there are none.
func CutPorts(dst string) (host, ports string) {
	i := strings.LastIndexByte(dst, ':')
	if i < 0 {
		return dst, ""
	}
	host, ports = dst[:i], dst[i+1:]
	if in, ok := strings.CutPrefix(host, "["); ok {
		in, ok = strings.CutSuffix(in, "]")
		if a, err := netip.ParseAddr(in); ok && err == nil && a.Is6() {
			host = in
		}
	}
	return host, ports
}

// opensAll says whether ports together open every TCP and UDP port.
func opensAll(ps []Ports) bool {
	of := func(protocol string) []portRange {
		var rs []portRange
		for _, p := range ps {
			if slices.Contains(p.Protocols, protocol) {
				rs = append(rs, portRange{p.First, p.Last})
			}
		}
		return rs
	}
	return coversAll(of("tcp")) && coversAll(of("udp"))
}

// Condition is what limits the rule at a pointer such as /grants/0, beyond
// its source, destination and ports: one of the causes AllowAll gives, or "".
func (f *File) Condition(at string) string {
	section, n, _ := strings.Cut(strings.TrimPrefix(at, "/"), "/")
	i, err := strconv.Atoi(n)
	if err != nil || i < 0 {
		return ""
	}
	switch {
	case section == "grants" && i < len(f.Policy.Grants):
		return f.condition(at, f.Policy.Grants[i].SrcPosture, f.Policy.Grants[i].Via)
	case section == "acls" && i < len(f.Policy.ACLs):
		return f.condition(at, f.Policy.ACLs[i].SrcPosture, nil)
	}
	return ""
}
