// Package portforms holds every port and protocol form Tailscale's docs give
// for grants and ACLs, what each opens, and the check that proves it with
// real traffic (decision 0055). Only tests use it, those of both engines, so
// the two are held to the same table.
package portforms

import (
	"cmp"
	"encoding/json"
	"net/netip"
	"slices"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
)

// Opens is what a rule opens: for each IP protocol number, its ports.
type Opens map[int][]engine.PortRange

// Case is one form, in one rule.
type Case struct {
	// Row is its row in decision 0055, such as G5 or A6.
	Row string
	// IP is a grant's ip list. Without one, the rule is an ACL, unless App.
	IP []string
	// Proto and Ports are an ACL's.
	Proto, Ports string
	// Legacy writes the ACL with users and ports, not src and dst.
	Legacy bool
	// App makes it a grant of an app capability alone, with no ip. No rule
	// lets a ping through then, so it's checked in the filter only.
	App bool
	// Opens is what the docs say it opens.
	Opens Opens
}

// Name is what the case is about, on one line.
func (c Case) Name() string {
	switch {
	case c.App:
		return c.Row + " app alone"
	case c.IP != nil:
		b, _ := json.Marshal(c.IP) // strings never fail
		return c.Row + " grant " + string(b)
	}
	name := c.Row + " ACL host:" + c.Ports
	if c.Proto != "" {
		name += " proto " + c.Proto
	}
	if c.Legacy {
		name += ", legacy names"
	}
	return name
}

// The ports every case is probed on, over TCP and UDP: below, at the start
// of, inside, at the end of and above the range 8080-8090, the first and last
// ports there are, and 47, which on its own is a port and not GRE.
var Ports = []uint16{1, 47, 8079, 8080, 8085, 8090, 8091, 65535}

const (
	icmp = 1
	tcp  = 6
	udp  = 17
	sctp = 132
)

// over is the same ports for each protocol.
func over(protocols []int, ports ...engine.PortRange) Opens {
	o := Opens{}
	for _, p := range protocols {
		o[p] = ports
	}
	return o
}

// Cases lists every form.
func Cases() []Case {
	every := engine.PortRange{First: 0, Last: 65535}
	one := func(p uint16) engine.PortRange { return engine.PortRange{First: p, Last: p} }
	r := engine.PortRange{First: 8080, Last: 8090}
	// What a rule with no protocol opens: TCP, UDP, and ICMP for IPv4 and 6.
	none := []int{icmp, tcp, udp, 58}
	only := func(p int) []int { return []int{p} }

	cases := []Case{
		{Row: "G1", IP: []string{"*"}, Opens: over(none, every)},
		{Row: "G2", IP: []string{"8080"}, Opens: over(none, one(8080))},
		{Row: "G2", IP: []string{"47"}, Opens: over(none, one(47))},
		{Row: "G3", IP: []string{"8080-8090"}, Opens: over(none, r)},
		{Row: "G3", IP: []string{"1-65535"}, Opens: over(none, engine.PortRange{First: 1, Last: 65535})},
		{Row: "G4", IP: []string{"tcp:*"}, Opens: over(only(tcp), every)},
		{Row: "G4", IP: []string{"udp:*"}, Opens: over(only(udp), every)},
		{Row: "G4", IP: []string{"icmp:*"}, Opens: over(only(icmp), every)},
		{Row: "G4", IP: []string{"sctp:*"}, Opens: over(only(sctp), every)},
		{Row: "G5", IP: []string{"tcp:8080"}, Opens: over(only(tcp), one(8080))},
		{Row: "G5", IP: []string{"udp:8080"}, Opens: over(only(udp), one(8080))},
		{Row: "G5", IP: []string{"sctp:8080"}, Opens: over(only(sctp), one(8080))},
		{Row: "G6", IP: []string{"tcp:8080-8090"}, Opens: over(only(tcp), r)},
		{Row: "G6", IP: []string{"udp:8080-8090"}, Opens: over(only(udp), r)},
		{Row: "G6", IP: []string{"sctp:8080-8090"}, Opens: over(only(sctp), r)},
		{Row: "G7", IP: []string{"6:8080"}, Opens: over(only(tcp), one(8080))},
		{Row: "G7", IP: []string{"17:8080-8090"}, Opens: over(only(udp), r)},
		{Row: "G7", IP: []string{"1:*"}, Opens: over(only(icmp), every)},
		{Row: "G7", IP: []string{"47:*"}, Opens: over(only(47), every)},
		{Row: "G7", IP: []string{"132:8080"}, Opens: over(only(sctp), one(8080))},
		{Row: "G7", IP: []string{"16:*"}, Opens: over(only(16), every)},
		{Row: "G7", IP: []string{"255:*"}, Opens: over(only(255), every)},
		{Row: "G8", IP: []string{"tcp:8080", "udp:8085", "8090"}, Opens: Opens{
			icmp: {one(8090)}, 58: {one(8090)}, tcp: {one(8080), one(8090)}, udp: {one(8085), one(8090)},
		}},
		{Row: "G9", App: true, Opens: Opens{}},

		{Row: "A1", Ports: "*", Opens: over(none, every)},
		{Row: "A1", Ports: "*", Legacy: true, Opens: over(none, every)},
		{Row: "A2", Proto: "tcp", Ports: "*", Opens: over(only(tcp), every)},
		{Row: "A2", Proto: "udp", Ports: "*", Opens: over(only(udp), every)},
		{Row: "A2", Proto: "icmp", Ports: "*", Opens: over(only(icmp), every)},
		{Row: "A2", Proto: "sctp", Ports: "*", Opens: over(only(sctp), every)},
		{Row: "A2", Proto: "tcp", Ports: "8080,8090", Opens: over(only(tcp), one(8080), one(8090))},
		{Row: "A2", Proto: "udp", Ports: "8080-8090", Opens: over(only(udp), r)},
		{Row: "A2", Proto: "sctp", Ports: "8080", Opens: over(only(sctp), one(8080))},
		{Row: "A3", Proto: "6", Ports: "8080", Opens: over(only(tcp), one(8080))},
		{Row: "A3", Proto: "17", Ports: "8080", Opens: over(only(udp), one(8080))},
		{Row: "A3", Proto: "1", Ports: "*", Opens: over(only(icmp), every)},
		{Row: "A3", Proto: "47", Ports: "*", Opens: over(only(47), every)},
		{Row: "A3", Proto: "132", Ports: "8080-8090", Opens: over(only(sctp), r)},
		{Row: "A3", Proto: "16", Ports: "*", Opens: over(only(16), every)},
		{Row: "A3", Proto: "255", Ports: "*", Opens: over(only(255), every)},
		{Row: "A5", Ports: "8080", Opens: over(none, one(8080))},
		{Row: "A6", Ports: "8080,8090", Opens: over(none, one(8080), one(8090))},
		{Row: "A6", Ports: "47,8080-8090", Opens: over(none, one(47), r)},
		{Row: "A7", Ports: "8080-8090", Opens: over(none, r)},
		{Row: "A9", Proto: "tcp", Ports: "8080,8090", Legacy: true, Opens: over(only(tcp), one(8080), one(8090))},
	}
	// The protocols with no ports, by each name the docs give.
	for _, p := range []struct {
		name   string
		number int
	}{{"igmp", 2}, {"ipv4", 4}, {"ip-in-ip", 4}, {"egp", 8}, {"igp", 9}, {"gre", 47}, {"esp", 50}, {"ah", 51}} {
		cases = append(cases,
			Case{Row: "G4", IP: []string{p.name + ":*"}, Opens: over(only(p.number), every)},
			Case{Row: "A2", Proto: p.name, Ports: "*", Opens: over(only(p.number), every)})
	}
	return cases
}

// BadRule is a rule in no form the docs give, which tailsuite refuses.
type BadRule struct {
	// Section is grants or acls, and Fields the rule's JSON without its
	// action, source and, in a grant, its destination.
	Section, Fields string
	// At is where in the rule the refusal points: "/ip/0", or "" for the
	// rule itself.
	At string
}

// BadRules lists them. Each is the only one in its policy.
func BadRules() []BadRule {
	var out []BadRule
	for _, ip := range []string{
		"80,443", "tcp:80,443", "*,80", "0", "tcp:0", "0-90", "0-65535", "80-", "-80", "80--90", "90-80", "80-90-100",
		"65536", "80-65536", "+80", " 80", "080", "", ":80", "*:80", "tcp:", "tcp", "icmp", "http", "tcp:http", "quic:*",
		"TCP:80", "06:80", "0:*", "256:*", "fc:*", "dccp:*", "ipv6-icmp:*",
		"icmp:80", "gre:80", "47:80", "16:1-65535", "tcp:80:90",
	} {
		b, _ := json.Marshal(ip) // a string never fails
		out = append(out, BadRule{"grants", `"ip": [` + string(b) + `]`, "/ip/0"})
	}
	out = append(out,
		BadRule{"grants", `"ip": ["80", "tcp:80,443"]`, "/ip/1"},
		BadRule{"grants", `"ip": []`, ""},
		BadRule{"grants", `"app": {}`, ""},
		BadRule{"grants", `"ip": null`, "/ip"},
		BadRule{"grants", `"ip": ["80", null]`, "/ip/1"},
	)
	for _, ports := range []string{
		"0", "0-90", "0-65535", "80--90", "80-", "-80", "90-80", "65536", "+80", "080", "80,", ",80", "80, 443", "*,80", "80,*", "http", "",
	} {
		out = append(out, BadRule{"acls", `"dst": ["` + Tag(Target) + ":" + ports + `"]`, "/dst/0"})
	}
	for _, proto := range []string{"", "TCP", "06", "0", "256", "*", "quic", "fc", "ipv6-icmp"} {
		out = append(out, BadRule{"acls", `"proto": "` + proto + `", "dst": ["` + Tag(Target) + `:*"]`, "/proto"})
	}
	return append(out,
		BadRule{"acls", `"proto": null, "dst": ["` + Tag(Target) + `:*"]`, "/proto"},
		BadRule{"acls", `"proto": "icmp", "dst": ["` + Tag(Target) + `:80"]`, "/dst/0"},
		BadRule{"acls", `"proto": "gre", "dst": ["` + Tag(Target) + `:*", "` + Tag(Target) + `:1-65535"]`, "/dst/1"},
		BadRule{"acls", `"dst": ["` + Tag(Target) + `"]`, "/dst/0"},
		BadRule{"acls", `"dst": ["*"]`, "/dst/0"},
		BadRule{"acls", `"dst": [null]`, "/dst/0"},
		BadRule{"acls", `"dst": null`, "/dst"},
		BadRule{"acls", `"ports": ["` + Tag(Target) + `:0"]`, "/ports/0"},
	)
}

// Policy is a policy whose only rule is the bad one.
func (b BadRule) Policy() []byte {
	rule := `{"src": ["` + Tag(Sources[0]) + `"], `
	if b.Section == "acls" {
		rule += `"action": "accept", `
	} else {
		rule += `"dst": ["` + Tag(Target) + `"], `
	}
	return []byte(`{"tagOwners": ` + tagOwners() + `, "` + b.Section + `": [` + rule + b.Fields + `}]}`)
}

// The lab's devices: a round tries one case for each source, all to the one
// target. Control is let in everywhere by a rule of its own.
const (
	Target  = "target"
	Control = "control"
)

// Sources are the devices the cases' rules are for.
var Sources = []string{"one", "two", "three", "four"}

// Devices lists them all. Each has one tag, Tag.
func Devices() []string { return append(slices.Clone(Sources), Target, Control) }

// Tag is a device's tag.
func Tag(device string) string { return "tag:" + device }

func tagOwners() string {
	owners := map[string][]string{}
	for _, d := range Devices() {
		owners[Tag(d)] = []string{}
	}
	b, _ := json.Marshal(owners) // strings never fail
	return string(b)
}

// Rounds splits the cases into rounds, one case for each source.
func Rounds(cases []Case) [][]Case { return slices.Collect(slices.Chunk(cases, len(Sources))) }

// Policy is a round's policy: each case's rule, from its own source to the
// target, and control's.
func Policy(round []Case) []byte {
	type object = map[string]any
	grants := []object{{"src": []string{Tag(Control)}, "dst": []string{"*"}, "ip": []string{"*"}}}
	acls := []object{}
	for i, c := range round {
		src, dst := []string{Tag(Sources[i])}, Tag(Target)
		switch {
		case c.App:
			grants = append(grants, object{"src": src, "dst": []string{dst}, "app": object{"example.com/cap/portforms": []object{{}}}})
		case c.IP != nil:
			grants = append(grants, object{"src": src, "dst": []string{dst}, "ip": c.IP})
		default:
			from, to := "src", "dst"
			if c.Legacy {
				from, to = "users", "ports"
			}
			rule := object{"action": "accept", from: src, to: []string{dst + ":" + c.Ports}}
			if c.Proto != "" {
				rule["proto"] = c.Proto
			}
			acls = append(acls, rule)
		}
	}
	b, _ := json.Marshal(object{"tagOwners": json.RawMessage(tagOwners()), "grants": grants, "acls": acls}) // it holds nothing that fails
	return b
}

// Compiled is what a node's compiled filter opens from one address to
// another, for each protocol, with ranges that touch joined up: how an engine
// splits a rule doesn't matter. A rule that names no protocol is for TCP, UDP
// and ICMP, which is how the client reads it.
func Compiled(f engine.Filter, from, to netip.Addr) Opens {
	out := Opens{}
	for _, r := range f.Rules {
		if !r.SrcAdmits(from) {
			continue
		}
		protocols := r.IPProto
		if len(protocols) == 0 {
			protocols = []int{icmp, tcp, udp, 58}
		}
		for _, d := range r.DstPorts {
			if !(engine.FilterRule{SrcIPs: []string{d.IP}}).SrcAdmits(to) {
				continue
			}
			for _, p := range protocols {
				out[p] = append(out[p], d.Ports)
			}
		}
	}
	return out.joined()
}

// joined is the same, each protocol's ranges sorted and joined up. Port 0
// says nothing for a protocol with ports, where nothing can use it, nor for a
// ping, which the client matches by address alone. For any other protocol it
// does: the client lets one in only by a rule for every port, 0 included.
func (o Opens) joined() Opens {
	out := Opens{}
	for p, rs := range o {
		rs = slices.Clone(rs)
		if slices.Contains([]int{icmp, tcp, udp, 58, sctp}, p) {
			for i := range rs {
				rs[i].First = max(rs[i].First, 1)
			}
		}
		rs = slices.SortedFunc(slices.Values(rs), func(a, b engine.PortRange) int { return cmp.Compare(a.First, b.First) })
		for _, r := range rs {
			last := len(out[p]) - 1
			if last >= 0 && int(r.First) <= int(out[p][last].Last)+1 {
				out[p][last].Last = max(out[p][last].Last, r.Last)
				continue
			}
			out[p] = append(out[p], r)
		}
	}
	return out
}

// Equal says whether two open the same.
func (o Opens) Equal(other Opens) bool {
	a, b := o.joined(), other.joined()
	if len(a) != len(b) {
		return false
	}
	for p, rs := range a {
		if !slices.Equal(rs, b[p]) {
			return false
		}
	}
	return true
}

// Has says whether it opens a port over a protocol.
func (o Opens) Has(protocol int, port uint16) bool {
	return slices.ContainsFunc(o[protocol], func(r engine.PortRange) bool { return r.First <= port && port <= r.Last })
}
