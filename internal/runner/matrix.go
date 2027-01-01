package runner

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// CellState is what a cell of the matrix says (decision 0048).
type CellState string

// The four states. A cell has no expectation, so it never passes or fails.
const (
	// CellOpen: the destination answered, as itself.
	CellOpen CellState = "open"
	// CellClosed: the traffic was blocked, the destination's compiled filter
	// admits nothing that could have let it in, the positive control
	// answered, the engine's copy of the policy is exact for the pair, and
	// every name that could be one of its devices is clear (0056).
	CellClosed CellState = "closed"
	// CellUnknown: the lab couldn't show either.
	CellUnknown CellState = "UNKNOWN"
	// CellRefused: the engine's copy of the policy isn't exact for the pair,
	// or a name could be one of its devices and nobody can tell (0056), and
	// no traffic got through.
	CellRefused CellState = "REFUSED"
)

// The matrix's limits. They don't touch the tests.
const (
	// defaultMatrixParallel bounds cells in flight. A drop takes the whole
	// probe timeout, so the tests' 8 would make a large lab slow.
	defaultMatrixParallel = 64
	// defaultMatrixTimeout bounds the cells. A caller's own deadline can
	// leave them less: see phaseTime.
	defaultMatrixTimeout = 5 * time.Minute
	// defaultMatrixChecks bounds the checks after the cells, which ask every
	// node for its listeners and the lab for its policy, and each other check of
	// the policy. An agent that never answers has a limit of its own (0061).
	defaultMatrixChecks = time.Minute
	// matrixSave is what the run still needs once the matrix is over: to close
	// the stand-ins (standInClose, both tries), to end its sessions (5 seconds,
	// when a node stopped answering), and for the caller to save the results.
	matrixSave = 30 * time.Second
)

// Matrix is what reaches what: every ordered pair of different devices, on
// every port lab.yaml declares.
type Matrix struct {
	// Cells are sorted by destination, port, protocol and source. Every
	// declared path has one, whatever its state.
	Cells []CellResult `json:"cells"`
	// Skipped says why the run left the matrix out, as a test's does.
	Skipped   string      `json:"skipped,omitempty"`
	SkippedBy *suite.Skip `json:"skippedBy,omitempty"`
	// Summary is nil when the matrix is skipped, so it can't read as
	// nothing open.
	Summary *MatrixSummary `json:"summary,omitempty"`

	// beyond says the project has paths that aren't in it: see between.
	beyond bool
}

// MatrixSummary counts the cells by state.
type MatrixSummary struct {
	Open    int `json:"open"`
	Closed  int `json:"closed"`
	Unknown int `json:"unknown"`
	Refused int `json:"refused"`
}

// CellResult is one path. From, To, Protocol and Port are its key.
type CellResult struct {
	From string `json:"from"`
	To   string `json:"to"`
	// Protocol is what a rule allows, tcp or udp; Probe is what was sent
	// over it: tcp, http, udp, or ssh, which reads an SSH server's first line.
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Probe    string `json:"probe"`
	// State is the only verdict. Outcome is evidence, and on an UNKNOWN or
	// REFUSED cell it decides nothing.
	State CellState `json:"state"`
	// Cause is why a cell is UNKNOWN or REFUSED: engine, unclear-name, tofu, moved,
	// unproved, out-of-time, or one of a half's causes. moved is as on a
	// PairResult.
	Cause  string `json:"cause,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Refusals are a REFUSED cell's reasons as fields.
	Refusals []suite.Refusal `json:"refusals,omitempty"`
	// Issue is the issue that adds the probe, with the cause no-probe.
	Issue   int                `json:"issue,omitempty"`
	Outcome *agent.ProbeResult `json:"outcome,omitempty"`
	// Control is the positive control behind a closed cell, or the one that
	// didn't answer (control-dead).
	Control *Control `json:"control,omitempty"`

	// needs is what the pair needs, so that a state taken back later still
	// says whether the engine's copy is exact for it.
	needs suite.Needs
}

func newCell(c suite.Cell) CellResult {
	return CellResult{From: c.From, To: c.To, Protocol: c.Protocol, Port: c.Port, Probe: c.Probe, needs: c.Needs}
}

// newMatrix is a planned matrix's result, before anything is probed.
func newMatrix(planned *suite.Matrix) *Matrix {
	m := &Matrix{Cells: make([]CellResult, len(planned.Cells)), Skipped: planned.Skipped, SkippedBy: planned.SkippedBy, beyond: planned.Beyond}
	for i, c := range planned.Cells {
		m.Cells[i] = newCell(c)
	}
	return m
}

// phaseTime is how long a phase's paths may take, and what to say of those
// that don't make it. what names the phase: "the matrix". A caller whose own
// deadline passes drops the whole run, the tests' results with it, so the
// paths must end early enough for their checks and for saving the run. With
// too little left there's no time for any path: zero or less.
func (r *runner) phaseTime(ctx context.Context, what string) (limit time.Duration, late string) {
	limit = r.cfg.matrixTimeout
	late = what + " ran out of time (" + limit.String() + " for all of it)"
	deadline, ok := ctx.Deadline()
	if !ok {
		return limit, late
	}
	left := time.Until(deadline) - r.cfg.matrixChecks - matrixSave
	switch {
	case left <= 0:
		return 0, "the run's own time limit left no time for " + what
	case left < limit:
		return left, what + " ran out of time (the run's own time limit left " + left.Round(100*time.Millisecond).String() + " for all of it)"
	}
	return limit, late
}

// matrix probes every cell, and takes back what the lab can't vouch for
// afterwards. It has no error of its own: whatever goes wrong makes a cell
// UNKNOWN or REFUSED, and touches nothing else in the run. It ends in time
// for the run to be saved. A lab already unproved, for the reason given, is
// not probed.
func (r *runner) matrix(ctx context.Context, planned *suite.Matrix, prog *progress, unproved string) *Matrix {
	m := newMatrix(planned)
	if m.Skipped != "" {
		return m
	}
	defer m.count()
	limit, late := r.phaseTime(ctx, "the matrix")
	cause, why := "unproved", unproved
	if why == "" && limit <= 0 {
		cause, why = "out-of-time", late
	}
	if why != "" {
		for i := range m.Cells {
			m.Cells[i].notProven(cause, why)
			prog.one()
		}
		return m
	}
	if len(m.Cells) == 0 {
		return m
	}
	if r.cfg.MatrixStarts != nil {
		r.cfg.MatrixStarts(len(m.Cells), limit)
	}

	r.probeCells(ctx, m.Cells, limit, late, prog)
	if replaced := r.vouch(ctx, m.Cells, "the matrix", "cells"); replaced != nil {
		r.replaced = notUnderThisPolicy(replaced)
		takeBack(m.Cells, "unproved", r.replaced)
	}
	return m
}

// probeCells probes every cell, in waves, within limit. A cell it doesn't
// get to is out of time, for the reason in late.
func (r *runner) probeCells(ctx context.Context, all []CellResult, limit time.Duration, late string, prog *progress) {
	cells, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for _, wave := range waves(all) {
		sem := make(chan struct{}, r.cfg.matrixParallel)
		var wg sync.WaitGroup
		for _, i := range wave {
			sem <- struct{}{}
			wg.Go(func() {
				defer func() { <-sem }()
				if c := &all[i]; cells.Err() == nil {
					r.cell(cells, c, late)
				} else {
					c.notProven("out-of-time", late)
				}
				prog.one()
			})
		}
		wg.Wait()
	}
}

// vouch checks the lab once a phase's cells are probed, as for the tests
// (0020, 0030): listeners that changed, or that their node no longer says
// anything of, take back what was read off them, and nothing else (0061). It
// returns why the policy isn't this run's any more, for the caller to take
// back the rest. Checks that don't finish vouch for nothing. what and cells
// are the phase's names, in a reason.
func (r *runner) vouch(ctx context.Context, all []CellResult, what, cells string) (replaced error) {
	moved, late, replaced := r.recheck(ctx, what, cells)
	if late != "" {
		takeBack(all, "out-of-time", late)
		return nil
	}
	for i := range all {
		if why, ok := moved[all[i].To]; ok {
			all[i].notProven("moved", why)
		}
	}
	return replaced
}

// recheck asks what vouch needs: which nodes' listeners can't be vouched for, with
// why, and why the policy isn't this run's any more. late, when it isn't "", says
// that the checks didn't finish, and then the rest says nothing.
func (r *runner) recheck(ctx context.Context, what, cells string) (moved map[string]string, late string, replaced error) {
	checks, cancel := context.WithTimeout(ctx, r.cfg.matrixChecks)
	defer cancel()
	moved = r.moved(checks)
	if r.cfg.Holds != nil {
		replaced = r.cfg.Holds(checks)
	}
	if checks.Err() != nil {
		return nil, "the checks after " + what + " didn't finish in " + r.cfg.matrixChecks.String() + ", so its " + cells + " can't be vouched for", nil
	}
	return moved, "", replaced
}

// waves is the order the cells are probed in, by index: one cell for each
// pair of devices, whichever way it goes, and then the rest. Two devices
// that both send while the tunnel between them is down can each wait on the
// other for longer than a probe lasts, and an allowed path then reads
// UNKNOWN (#155). With one end sending first, the tunnel is up before the
// other does, whether or not the policy lets the probe in.
//
// oneEndFirst orders any two probes of a run like that, whatever they're for
// (0062). The waves need nothing remembered from one probe to the next.
//
// It's only an order: each cell is still probed once, and what proves it is
// the same. A cell that won't be probed can't bring up a tunnel, so it never
// stands for its pair.
func waves(cells []CellResult) [2][]int {
	var out [2][]int
	seen := map[[2]string]bool{}
	for i, c := range cells {
		pair := [2]string{min(c.From, c.To), max(c.From, c.To)}
		if seen[pair] || !c.probed() {
			out[1] = append(out[1], i)
			continue
		}
		seen[pair] = true
		out[0] = append(out[0], i)
	}
	return out
}

// probed says whether the cell is worth a probe. When the engine's copy of
// the policy isn't exact for the pair, it is only if what gets through would
// still prove something.
func (c *CellResult) probed() bool { return len(c.needs.Refused) == 0 || c.needs.OpenProvable }

// cell probes one path, as a test's pair is probed, or refuses it
// unprobed. late is what to say if ctx ends before the cell has its
// evidence.
func (r *runner) cell(ctx context.Context, c *CellResult, late string) {
	if !c.probed() {
		c.refuse("")
		return
	}
	pp := suite.PlannedPair{Pair: suite.Pair{From: c.From, To: c.To}, Probe: c.Probe, Needs: c.needs}
	h := r.half(ctx, suite.Test{Port: c.Port, Protocols: []string{c.Protocol}}, pp, c.Protocol)
	if ctx.Err() == nil {
		late = ""
	}
	c.settle(h, late)
}

// settle turns what the traffic did into the cell's state. Closed asks for
// all of it: the half was blocked, which half says only when the
// destination's filter was read and might not have admitted the source; its
// control answered; and the engine's copy is exact for the pair.
//
// late, unless it's empty, says that time ran out before the half came back.
// What that cut short looks like a failed probe, or a dead control, so the
// cell is out of time. One that has all its evidence keeps it.
func (c *CellResult) settle(h HalfResult, late string) {
	c.Outcome = h.Outcome
	switch {
	case h.Saw == sawReached:
		c.State = CellOpen
	case h.Saw != sawBlocked && late != "":
		c.notProven("out-of-time", late)
	case len(c.needs.Refused) > 0:
		if h.Saw == sawBlocked {
			c.refuse("blocked, but ")
		} else {
			c.refuse(h.Reason + "; ")
		}
	case h.Saw == sawBlocked && h.Control != nil && h.Control.Alive:
		c.State, c.Control = CellClosed, h.Control
	case h.Saw == sawBlocked:
		c.State, c.Cause, c.Reason = CellUnknown, "control-dead", "blocked, with no positive control"
		c.Control = h.Control
	default:
		c.State, c.Cause, c.Reason, c.Issue, c.Control = CellUnknown, h.Cause, h.Reason, h.Issue, h.Control
	}
}

// refuse makes the cell REFUSED: the engine's copy of the policy isn't
// exact for the pair, or a name can't be told. saw leads the reason, with what a probe saw.
func (c *CellResult) refuse(saw string) {
	c.State, c.Cause, c.Reason, c.Refusals = CellRefused, c.needs.Cause(), saw+strings.Join(c.needs.Refused, "; "), c.needs.Refusals
	c.Issue, c.Control = 0, nil
}

// notProven takes back what the cell says, or stands for what was never
// probed. The cell is UNKNOWN, or REFUSED when the engine's copy isn't
// exact for the pair: nothing proved its path open.
func (c *CellResult) notProven(cause, reason string) {
	switch {
	case c.State == CellRefused:
		// Its reason holds whatever happened since.
	case len(c.needs.Refused) > 0:
		c.refuse(reason + "; ")
	default:
		c.State, c.Cause, c.Reason = CellUnknown, cause, reason
		c.Issue, c.Control = 0, nil
	}
}

// unprove takes back every open and closed cell: they weren't read under
// this run's policy, for the reason given.
func (m *Matrix) unprove(reason string) {
	takeBack(m.Cells, "unproved", reason)
	m.count()
}

// takeBack makes every open and closed cell not proven, for the cause and
// the reason. An UNKNOWN cell keeps its own.
func takeBack(cells []CellResult, cause, reason string) {
	for i := range cells {
		if c := &cells[i]; c.State == CellOpen || c.State == CellClosed {
			c.notProven(cause, reason)
		}
	}
}

// count sums the cells, unless the matrix was skipped.
func (m *Matrix) count() {
	if m.Skipped != "" {
		return
	}
	s := sumCells(m.Cells)
	m.Summary = &s
}

// sumCells counts cells by state.
func sumCells(cells []CellResult) MatrixSummary {
	s := MatrixSummary{}
	for _, c := range cells {
		switch c.State {
		case CellOpen:
			s.Open++
		case CellClosed:
			s.Closed++
		case CellRefused:
			s.Refused++
		default:
			s.Unknown++
		}
	}
	return s
}

// refuseMatrix is the matrix of a run no lab can stand in for: every cell
// is REFUSED, for the reason given.
func refuseMatrix(planned *suite.Matrix, reason string) *Matrix {
	m := newMatrix(planned)
	for i := range m.Cells {
		c := &m.Cells[i]
		c.State, c.Cause, c.Reason = CellRefused, "tofu", reason
	}
	m.count()
	return m
}

// notUnderThisPolicy is why nothing read on a lab whose policy was replaced
// is proven.
func notUnderThisPolicy(err error) string {
	return "not read under this run's policy: " + err.Error()
}
