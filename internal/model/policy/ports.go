package policy

import (
	"slices"
	"strconv"
	"strings"
)

// Ports are ports a rule opens. It's the one reading of a rule's protocols
// and ports: AllowAll and WildcardRules use it, and the page is given it, so
// nothing reads them a second way (decision 0054).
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
// either after a protocol. ok is false when it's anything else.
func GrantPorts(entry string) (p Ports, ok bool) {
	protocol, ports, has := strings.Cut(entry, ":")
	if !has {
		protocol, ports = "", entry
	} else if protocol, ok = ProtocolName(protocol); !ok || protocol == "" {
		return Ports{}, false
	}
	r, ok := readPorts(ports)
	if !ok {
		return Ports{}, false
	}
	return newPorts(protocol, r), true
}

// ACLPorts reads an ACL's protocol with the ports of one destination, which
// can be a list, with commas. ok is false when either can't be read.
func ACLPorts(proto, ports string) (ps []Ports, ok bool) {
	protocol, ok := ProtocolName(proto)
	if !ok {
		return nil, false
	}
	for p := range strings.SplitSeq(ports, ",") {
		r, ok := readPorts(p)
		if !ok {
			return nil, false
		}
		ps = append(ps, newPorts(protocol, r))
	}
	return ps, true
}

// CutPorts splits an ACL's destination, host:ports, at its last colon, so an
// IPv6 address keeps its own, and loses the brackets it's written in. ports
// is "" when there are none.
func CutPorts(dst string) (host, ports string) {
	i := strings.LastIndexByte(dst, ':')
	if i < 0 {
		return dst, ""
	}
	host, ports = dst[:i], dst[i+1:]
	if in, ok := strings.CutPrefix(host, "["); ok {
		if in, ok = strings.CutSuffix(in, "]"); ok && isAddress(in) {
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
