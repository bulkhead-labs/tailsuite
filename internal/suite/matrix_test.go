package suite

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

func matrixOf(t *testing.T, o Options, edit func(*project.Project)) *Matrix {
	t.Helper()
	p, low := startup(t)
	if edit != nil {
		edit(p)
	}
	return BuildMatrix(p, headscale.New(headscale.Config{}).Capabilities(), low, o)
}

func keys(m *Matrix) []string {
	var out []string
	for _, c := range m.Cells {
		out = append(out, fmt.Sprintf("%s:%d/%s(%s) from %s", c.To, c.Port, c.Protocol, c.Probe, c.From))
	}
	return out
}

func TestBuildMatrix(t *testing.T) {
	m := matrixOf(t, Options{}, nil)
	// Three declared ports, each from the three other devices: nine cells,
	// by destination, port, protocol and source, and none from a device to
	// itself.
	want := []string{
		"db:5432/tcp(tcp) from bobs-laptop",
		"db:5432/tcp(tcp) from laptop",
		"db:5432/tcp(tcp) from server",
		"server:80/tcp(http) from bobs-laptop",
		"server:80/tcp(http) from db",
		"server:80/tcp(http) from laptop",
		"server:9000/tcp(tcp) from bobs-laptop",
		"server:9000/tcp(tcp) from db",
		"server:9000/tcp(tcp) from laptop",
	}
	if got := keys(m); !slices.Equal(got, want) {
		t.Errorf("cells:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if m.Skipped != "" || m.SkippedBy != nil {
		t.Errorf("a full run's matrix is skipped: %+v", m)
	}
	// Bob's grant names an IP set, which headscale's copy leaves out, so
	// it could touch every pair from bobs-laptop: the one reason, said
	// once. Every other pair's copy is exact.
	for _, c := range m.Cells {
		if c.From != "bobs-laptop" {
			if len(c.Needs.Refused) != 0 {
				t.Errorf("%s → %s: %v", c.From, c.To, c.Needs.Refused)
			}
			continue
		}
		one := []Refusal{{Engine: "headscale", Capability: engine.IPSets, Rule: "/grants/2", Change: "leaves out"}}
		if !reflect.DeepEqual(c.Needs.Refusals, one) || len(c.Needs.Refused) != 1 || !strings.Contains(c.Needs.Refused[0], "/grants/2") || !c.Needs.OpenProvable {
			t.Errorf("%s → %s: %+v", c.From, c.To, c.Needs)
		}
	}

	// Nothing listens: no cells. One device: no pairs.
	if m := matrixOf(t, Options{}, func(p *project.Project) {
		for name, d := range p.Lab.Devices {
			d.Listen = nil
			p.Lab.Devices[name] = d
		}
	}); len(m.Cells) != 0 || m.Skipped != "" {
		t.Errorf("no declared port: %+v", m)
	}
	if m := matrixOf(t, Options{}, func(p *project.Project) {
		p.Lab.Devices = map[string]project.LabDevice{"db": p.Lab.Devices["db"]}
	}); len(m.Cells) != 0 || m.Skipped != "" {
		t.Errorf("one device: %+v", m)
	}
	// What listens names its protocol, once lab.yaml takes it (#56).
	m = matrixOf(t, Options{}, func(p *project.Project) {
		p.Lab.Devices = map[string]project.LabDevice{"db": {Listen: []project.Listen{{Proto: "udp", Port: 53}, {Proto: "tcp", Port: 53}}}, "laptop": {}}
	})
	if got := keys(m); !slices.Equal(got, []string{"db:53/tcp(tcp) from laptop", "db:53/udp(udp) from laptop"}) {
		t.Errorf("two protocols on one port: %v", got)
	}
}

func TestBuildMatrixSelection(t *testing.T) {
	for name, c := range map[string]struct {
		o       Options
		skipped string
		by      *Skip
	}{
		"the whole suite":           {Options{}, "", nil},
		"--skip leaves tests out":   {Options{Skip: []string{"slow"}}, "", nil},
		"strict":                    {Options{Strict: true}, "", nil},
		"--run":                     {Options{Run: "web"}, "--run web", &Skip{Flag: "run", Value: "web"}},
		"--only, or a profile's":    {Options{Only: []string{"web", "db"}}, "only web, db", &Skip{Flag: "only", Value: "web, db"}},
		"the page's one test":       {Options{Test: "a test"}, "test a test", &Skip{Flag: "test", Value: "a test"}},
		"one test, over the others": {Options{Test: "a test", Run: "web", Only: []string{"db"}}, "test a test", &Skip{Flag: "test", Value: "a test"}},
		"--run, over --only":        {Options{Run: "web", Only: []string{"db"}}, "--run web", &Skip{Flag: "run", Value: "web"}},
	} {
		m := matrixOf(t, c.o, nil)
		if m.Skipped != c.skipped || !reflect.DeepEqual(m.SkippedBy, c.by) {
			t.Errorf("%s: skipped %q by %+v, want %q by %+v", name, m.Skipped, m.SkippedBy, c.skipped, c.by)
		}
		if cells := len(m.Cells); (c.skipped == "" && cells != 9) || (c.skipped != "" && cells != 0) {
			t.Errorf("%s: %d cells", name, cells)
		}
	}
	// The profiles in lab.yaml: pr skips a label, so it keeps the matrix.
	p, _ := startup(t)
	o, err := Resolve(p.Lab, Options{Profile: "pr"})
	if err != nil || len(o.Skip) == 0 {
		t.Fatalf("%+v %v", o, err)
	}
	if m := matrixOf(t, o, nil); len(m.Cells) != 9 {
		t.Errorf("profile pr has %d cells", len(m.Cells))
	}
}

// sayOnce drops only a repeat, never a pair's last reason: without one the
// pair would look exact.
func TestSayOnceKeepsAReason(t *testing.T) {
	p, low := startup(t)
	pl := NewPlanner(p.Tailnet, headscale.New(headscale.Config{}).Capabilities(), low)
	byRow := Refusal{Engine: "headscale", Capability: engine.IPSets, Rule: "/grants/2"}
	change := Refusal{Engine: "headscale", Capability: engine.IPSets, Rule: "/grants/2", Change: "leaves out"}
	otherCap := Refusal{Engine: "headscale", Capability: engine.Posture, Rule: "/grants/2"}
	otherRule := Refusal{Engine: "headscale", Capability: engine.IPSets, Rule: "/grants/0"}
	for name, c := range map[string]struct{ in, want []Refusal }{
		"none":                       {nil, nil},
		"the row alone":              {[]Refusal{byRow}, []Refusal{byRow}},
		"the change alone":           {[]Refusal{change}, []Refusal{change}},
		"both":                       {[]Refusal{byRow, change}, []Refusal{change}},
		"another capability's stays": {[]Refusal{otherCap, change}, []Refusal{otherCap, change}},
		"another rule's stays":       {[]Refusal{otherRule, change}, []Refusal{otherRule, change}},
	} {
		n := Needs{Refusals: c.in}
		for _, r := range c.in {
			n.Refused = append(n.Refused, string(r.Capability)+r.Rule+r.Change)
		}
		got := pl.sayOnce(n)
		if !reflect.DeepEqual(got.Refusals, c.want) || len(got.Refused) != len(c.want) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
