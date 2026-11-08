package ui

import (
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/project"
)

func TestTheViewDrawsThePolicysPaths(t *testing.T) {
	p, err := project.Load("../suite/testdata/startup")
	if err != nil {
		t.Fatal(err)
	}
	v := NewView(p)
	if len(v.Devices) != 4 {
		t.Errorf("devices: %+v", v.Devices)
	}
	want := []Path{
		{From: "bobs-laptop", To: "server", Ports: []string{"tcp:80"}, Rules: []string{"grant 1"}},
		{From: "laptop", To: "server", Ports: []string{"tcp:80"}, Rules: []string{"grant 1"}},
		{From: "server", To: "db", Ports: []string{"tcp:5432"}, Rules: []string{"grant 2"}},
	}
	if !slices.EqualFunc(v.Paths, want, func(a, b Path) bool {
		return a.From == b.From && a.To == b.To && slices.Equal(a.Ports, b.Ports) && slices.Equal(a.Rules, b.Rules)
	}) {
		t.Errorf("paths = %+v, want %+v", v.Paths, want)
	}
	if len(v.Rules) != 3 {
		t.Fatalf("rules = %+v, want the startup policy's three grants", v.Rules)
	}
	// Each rule carries the comment its author wrote above it.
	if g := v.Rules[0]; g.ID != "grant 1" || g.Pointer != "/grants/0" || g.Comment != "Engineers reach the web tier over HTTP." {
		t.Errorf("grant 1 = %+v", g)
	}
	if g := v.Rules[2]; len(g.Missing) != 1 || !strings.Contains(g.Missing[0], "ipset:office") {
		t.Errorf("grant 3's missing = %q, want the IP set the map can't draw", g.Missing)
	}
}

func TestCutPort(t *testing.T) {
	for in, want := range map[string][2]string{"tag:db:5432": {"tag:db", "5432"}, "*:*": {"*", "*"}, "fd7a::1:22": {"fd7a::1", "22"}} {
		h, p, ok := cutPort(in)
		if !ok || h != want[0] || p != want[1] {
			t.Errorf("cutPort(%q) = %q %q %v", in, h, p, ok)
		}
	}
	if _, _, ok := cutPort("db:"); ok {
		t.Error("cutPort accepted an empty port")
	}
}
