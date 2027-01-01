package suite

import (
	"cmp"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// Matrix is what a run checks after the tests: which device reaches which
// declared port (decision 0048). It's the reachability matrix, not 0016's
// capability matrix.
type Matrix struct {
	// Cells are sorted by destination, port, protocol and source. A lab
	// with one device, or with nothing listening, has none.
	Cells []Cell
	// Skipped says why the run leaves the matrix out, as a test's does; a
	// skipped matrix has no cells. SkippedBy is the same as fields.
	Skipped   string
	SkippedBy *Skip
	// Beyond is project.Lab's: the matrix leaves out the paths that end beyond a
	// device (#173), so nothing may count its cells as every path.
	Beyond bool
}

// Cell is one path: a device to one declared port of another.
type Cell struct {
	// PlannedPair's Probe is what listens on the port: tcp, http, udp or ssh.
	PlannedPair
	// Protocol is what carries the traffic, and what a rule allows: tcp
	// or udp.
	Protocol string
	Port     int
}

// BuildMatrix plans a cell for every ordered pair of different devices and
// everything that listens on the destination: its listen: entries, and port 22
// of a device with ssh: true. All of it comes from lab.yaml alone,
// never from what happens to listen in the lab. A run narrowed to some
// tests (Test, Run or Only) leaves the matrix out: whoever asks for one
// test shouldn't wait for every pair. Skip leaves out tests, not paths.
func BuildMatrix(p *project.Project, caps engine.Capabilities, low engine.Lowering, o Options) *Matrix {
	if skipped, by := narrowed(o); by != nil {
		return &Matrix{Skipped: skipped, SkippedBy: by}
	}
	pl := NewPlanner(p.Tailnet, caps, low)
	m := &Matrix{Beyond: p.Lab.Beyond()}
	for to, d := range p.Lab.Devices {
		for _, l := range d.Listeners() {
			for from := range p.Lab.Devices {
				if from == to {
					continue // its traffic to itself never meets a filter
				}
				m.Cells = append(m.Cells, pl.cell(Pair{From: from, To: to}, l))
			}
		}
	}
	slices.SortFunc(m.Cells, compareCells)
	return m
}

// narrowed says which option narrows a run to some tests, for a person and as
// fields, or nil when none does.
func narrowed(o Options) (string, *Skip) {
	switch {
	case o.Test != "":
		return "test " + o.Test, &Skip{Flag: "test", Value: o.Test}
	case o.Run != "":
		return "--run " + o.Run, &Skip{Flag: "run", Value: o.Run}
	case len(o.Only) > 0:
		only := strings.Join(o.Only, ", ")
		return "only " + only, &Skip{Flag: "only", Value: only}
	}
	return "", nil
}

// cell plans one path: a pair, and what listens on the destination.
func (pl *Planner) cell(pair Pair, l project.Listen) Cell {
	c := Cell{PlannedPair: PlannedPair{Pair: pair, Probe: l.Proto}, Protocol: l.Transport(), Port: l.Port}
	c.Needs = pl.sayOnce(pl.Needs(Test{Port: c.Port, Protocols: []string{c.Protocol}}, pair))
	return c
}

// compareCells orders cells by destination, port, protocol and source.
func compareCells(a, b Cell) int {
	return cmp.Or(cmp.Compare(a.To, b.To), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.From, b.From))
}

// sayOnce drops a reason that says a rule needs a capability the engine
// refuses, when another says the engine's copy leaves out that very rule
// for want of it. It never drops the last reason: the one it keeps is
// what makes the other a repeat.
func (pl *Planner) sayOnce(n Needs) Needs {
	repeat := func(r Refusal) bool {
		if r.Change != "" || !pl.leftOut[r.Rule] {
			return false
		}
		at := pl.filePointer(r.Rule)
		return slices.ContainsFunc(n.Refusals, func(x Refusal) bool {
			return x.Change != "" && x.Rule == at && x.Capability == r.Capability
		})
	}
	out := n
	out.Refused, out.Refusals = nil, nil
	for i, r := range n.Refusals {
		if !repeat(r) {
			out.Refused, out.Refusals = append(out.Refused, n.Refused[i]), append(out.Refusals, r)
		}
	}
	return out
}
