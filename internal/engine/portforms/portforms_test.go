package portforms

import (
	"net/netip"
	"slices"
	"strconv"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

var numbers = map[string]int{"icmp": 1, "igmp": 2, "ip-in-ip": 4, "tcp": 6, "egp": 8, "igp": 9, "udp": 17, "gre": 47, "esp": 50, "ah": 51, "sctp": 132}

func parse(t *testing.T, src []byte) *policy.File {
	t.Helper()
	f, err := policy.Parse(src)
	if err != nil {
		t.Fatalf("%v\n%s", err, src)
	}
	if len(f.Unknown) != 0 {
		t.Fatalf("unknown keys %v in\n%s", f.Unknown, src)
	}
	return f
}

// The one reader takes every form, and reads it as the table does. The table
// is written out by hand, so the two don't share a mistake.
func TestTheReaderAgreesWithTheTable(t *testing.T) {
	rows := map[string]bool{}
	for _, c := range Cases() {
		rows[c.Row] = true
		f := parse(t, Policy([]Case{c}))
		if bad := f.UnreadableForms(); len(bad) != 0 {
			t.Errorf("%s: unreadable: %v", c.Name(), bad)
		}
		var read []policy.Ports
		for _, e := range c.IP {
			p, ok := policy.GrantPorts(e)
			if !ok {
				t.Errorf("%s: %q can't be read", c.Name(), e)
			}
			read = append(read, p)
		}
		if c.Ports != "" {
			ps, ok := policy.ACLPorts(c.Proto, c.Ports)
			if !ok {
				t.Errorf("%s can't be read", c.Name())
			}
			read = ps
		}
		got := Opens{}
		for _, p := range read {
			for _, name := range p.Protocols {
				n, ok := numbers[name]
				if !ok {
					n, _ = strconv.Atoi(name)
				}
				got[n] = append(got[n], engine.PortRange{First: uint16(p.First), Last: uint16(p.Last)}) //nolint:gosec // G115: the reader's ports are 0 to 65535
			}
		}
		want := Opens{}
		for p, rs := range c.Opens {
			// The reader leaves out the ping that comes with no protocol.
			if p != 58 && (p != icmp || len(c.Opens) == 1) {
				want[p] = rs
			}
		}
		if !got.Equal(want) {
			t.Errorf("%s: read as %v, want %v", c.Name(), got, want)
		}
	}
	// A4 and A8 are what the others' ports are.
	for _, row := range []string{"G1", "G2", "G3", "G4", "G5", "G6", "G7", "G8", "G9", "A1", "A2", "A3", "A5", "A6", "A7", "A9"} {
		if !rows[row] {
			t.Errorf("no case for %s", row)
		}
	}
}

func TestBadRulesAreUnreadable(t *testing.T) {
	for _, b := range BadRules() {
		bad := parse(t, b.Policy()).UnreadableForms()
		if want := "/" + b.Section + "/0" + b.At; len(bad) != 1 || bad[0].Pointer != want || bad[0].Reason == "" {
			t.Errorf("%s {%s}: %+v, want one at %s", b.Section, b.Fields, bad, want)
		}
	}
}

// A round's policy keeps its cases apart, and lets control in.
func TestARoundsPolicy(t *testing.T) {
	all := Cases()
	if n := len(slices.Concat(Rounds(all)...)); n != len(all) {
		t.Fatalf("the rounds hold %d cases of %d", n, len(all))
	}
	names := map[string]bool{}
	for _, round := range Rounds(all) {
		f := parse(t, Policy(round))
		if got, want := len(f.Policy.Grants)+len(f.Policy.ACLs), len(round)+1; got != want {
			t.Errorf("%d rules for %d cases", got, len(round))
		}
		for _, c := range round {
			if names[c.Name()] {
				t.Errorf("two cases are %s", c.Name())
			}
			names[c.Name()] = true
		}
	}
}

func TestCompiled(t *testing.T) {
	a, b, target := netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("100.64.0.9")
	ports := func(first, last uint16) engine.PortRange { return engine.PortRange{First: first, Last: last} }
	f := engine.Filter{Rules: []engine.FilterRule{
		{SrcIPs: []string{"100.64.0.1"}, DstPorts: []engine.DstPort{{IP: "100.64.0.9", Ports: ports(80, 80)}, {IP: "*", Ports: ports(81, 90)}}, IPProto: []int{6}},
		{SrcIPs: []string{"100.64.0.1/32"}, DstPorts: []engine.DstPort{{IP: "100.64.0.8", Ports: ports(22, 22)}}},
		{SrcIPs: []string{"100.64.0.2"}, DstPorts: []engine.DstPort{{IP: "100.64.0.9/32", Ports: ports(0, 65535)}}},
		{SrcIPs: []string{"100.64.0.2"}, DstPorts: []engine.DstPort{{IP: "*", Ports: ports(1, 65535)}}, IPProto: []int{47}},
	}}
	if got, want := Compiled(f, a, target), (Opens{6: {ports(80, 90)}}); !got.Equal(want) {
		t.Errorf("a: %v, want %v", got, want)
	}
	every := []engine.PortRange{ports(0, 65535)}
	got := Compiled(f, b, target)
	if want := (Opens{1: every, 6: every, 17: every, 58: every, 47: {ports(1, 65535)}}); !got.Equal(want) {
		t.Errorf("b: %v, want %v", got, want)
	}
	// GRE gets in only by a rule for every port, so the two aren't the same.
	if got.Equal(Opens{1: every, 6: every, 17: every, 58: every, 47: every}) {
		t.Error("a GRE rule for ports 1-65535 counts as one for every port")
	}
	for name, other := range map[string]Opens{
		"another protocol": {17: {ports(80, 90)}}, "one port less": {6: {ports(80, 89)}}, "one more": {6: {ports(80, 90)}, 17: every}, "nothing": {},
	} {
		if Compiled(f, a, target).Equal(other) {
			t.Errorf("a's rule equals %s", name)
		}
	}
}
