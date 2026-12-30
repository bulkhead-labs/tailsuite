package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// What a half saw, and how exact the engine's copy is, decide the state.
func TestCellState(t *testing.T) {
	timeout := &agent.ProbeResult{Outcome: agent.Timeout}
	alive := &Control{From: "server", Alive: true}
	dead := &Control{From: "db"}
	blocked := HalfResult{Saw: sawBlocked, Reason: "dropped: no answer", Outcome: timeout, Control: alive}
	unknown := func(cause string) HalfResult {
		return HalfResult{Saw: sawUnknown, Cause: cause, Reason: "because " + cause, Outcome: timeout}
	}
	cases := map[string]struct {
		half  HalfResult
		needs suite.Needs
		state CellState
		cause string
	}{
		"reached":                                {HalfResult{Saw: sawReached}, suite.Needs{}, CellOpen, ""},
		"reached past a rule left out":           {HalfResult{Saw: sawReached}, ruleLeftOut, CellOpen, ""},
		"blocked, with all it takes":             {blocked, suite.Needs{}, CellClosed, ""},
		"blocked past a rule left out":           {blocked, ruleLeftOut, CellRefused, "engine"},
		"blocked past an unclear name":           {blocked, suite.Needs{Refused: []string{"a name"}, Refusals: []suite.Refusal{{Capability: suite.UnclearName}}}, CellRefused, "unclear-name"},
		"blocked past both":                      {blocked, suite.Needs{Refused: []string{"a name", "a rule"}, Refusals: []suite.Refusal{{Capability: suite.UnclearName}, {Capability: engine.IPSets}}}, CellRefused, "engine"},
		"blocked, with no control":               {HalfResult{Saw: sawBlocked, Outcome: timeout}, suite.Needs{}, CellUnknown, "control-dead"},
		"blocked, with a dead control":           {HalfResult{Saw: sawBlocked, Outcome: timeout, Control: dead}, suite.Needs{}, CellUnknown, "control-dead"},
		"no probe yet":                           {HalfResult{Saw: sawUnknown, Cause: "no-probe", Issue: 59}, suite.Needs{}, CellUnknown, "no-probe"},
		"a failed probe past a rule left out":    {unknown("probe-error"), ruleLeftOut, CellRefused, "engine"},
		"a dead control past a rule left out":    {HalfResult{Saw: sawUnknown, Cause: "control-dead", Control: dead}, ruleLeftOut, CellRefused, "engine"},
		"something new, that no state is due to": {HalfResult{Saw: "something-new"}, suite.Needs{}, CellUnknown, ""},
	}
	for _, cause := range []string{"probe-error", "other-peer", "silent", "target-refused", "filter-may-admit", "filter-unreadable", "control-dead"} {
		cases[cause] = struct {
			half  HalfResult
			needs suite.Needs
			state CellState
			cause string
		}{unknown(cause), suite.Needs{}, CellUnknown, cause}
	}
	for name, c := range cases {
		cell := newCell(path("laptop>db:5432", c.needs))
		cell.settle(c.half, "")
		if cell.State != c.state || cell.Cause != c.cause {
			t.Errorf("%s: %s %q, want %s %q", name, cell.State, cell.Cause, c.state, c.cause)
		}
		if (cell.State == CellOpen || cell.State == CellClosed) != (cell.Reason == "" && cell.Cause == "") && name != "something new, that no state is due to" {
			t.Errorf("%s: %s with the reason %q", name, cell.State, cell.Reason)
		}
		// What each state carries, for the readers of the JSON.
		if (len(cell.Refusals) > 0) != (cell.State == CellRefused) {
			t.Errorf("%s: %s with refusals %v", name, cell.State, cell.Refusals)
		}
		if (cell.Issue != 0) != (cell.Cause == "no-probe") {
			t.Errorf("%s: cause %q with issue %d", name, cell.Cause, cell.Issue)
		}
		if cell.Control != nil && cell.State != CellClosed && cell.Cause != "control-dead" {
			t.Errorf("%s: %s %q with a control", name, cell.State, cell.Cause)
		}
		if cell.State == CellClosed && (cell.Control == nil || !cell.Control.Alive) {
			t.Errorf("%s: closed with the control %+v", name, cell.Control)
		}

		// The same half, back just after time ran out: a cell with all its
		// evidence keeps it, and any other gives the time as its reason.
		const late = "the matrix ran out of time"
		end := newCell(path("laptop>db:5432", c.needs))
		end.settle(c.half, late)
		state, cause, reason := c.state, c.cause, cell.Reason
		if c.half.Saw != sawReached && c.half.Saw != sawBlocked {
			state, cause, reason = CellUnknown, "out-of-time", late
			if len(c.needs.Refused) > 0 {
				state, cause, reason = CellRefused, "engine", late+"; "+c.needs.Refused[0]
			}
		}
		if end.State != state || end.Cause != cause || end.Reason != reason {
			t.Errorf("%s, at the limit: %s %q (%s), want %s %q (%s)", name, end.State, end.Cause, end.Reason, state, cause, reason)
		}
		if end.Outcome != c.half.Outcome {
			t.Errorf("%s, at the limit: the evidence is gone", name)
		}
	}
}

// Closed takes four things (0048). Each is missing in turn, and the cell is
// never closed.
func TestClosedNeedsAllFour(t *testing.T) {
	const cell = "laptop>db:5432"
	lab := func() *scripted {
		return &scripted{nodes: []string{"laptop", "server", "db"}, open: []string{"server>db:5432"}}
	}
	c := cellAt(t, execute(t, lab().config(path(cell))), cell)
	if c.State != CellClosed || c.Control == nil || c.Control.From != "server" || !c.Control.Alive || c.Outcome == nil {
		t.Fatalf("with all four: %+v control %+v", c, c.Control)
	}
	answer := func(p string, res agent.ProbeResult) func(*scripted) {
		want := path(p)
		return func(s *scripted) {
			s.answer = func(from, to string, port int) *agent.ProbeResult {
				if to == want.To && port == want.Port && (from == want.From || want.From == "*") {
					return &res
				}
				return nil
			}
		}
	}
	for name, m := range map[string]struct {
		missing func(*scripted)
		needs   suite.Needs
		state   CellState
		cause   string
	}{
		"the probe wasn't blocked but refused": {answer(cell, agent.ProbeResult{Outcome: agent.Refused}), suite.Needs{}, CellUnknown, "target-refused"},
		"the probe failed":                     {answer(cell, agent.ProbeResult{Outcome: agent.Error, Detail: "no buffer space"}), suite.Needs{}, CellUnknown, "probe-error"},
		"another node answered":                {answer(cell, agent.ProbeResult{Outcome: agent.Success, Connected: true, Peer: "server"}), suite.Needs{}, CellUnknown, "other-peer"},
		"the filter can't be read": {func(s *scripted) {
			s.filter = func(string) (*engine.Filter, error) { return nil, errScripted }
		}, suite.Needs{}, CellUnknown, "filter-unreadable"},
		"the filter may admit the source": {func(s *scripted) {
			s.filter = func(string) (*engine.Filter, error) {
				return &engine.Filter{Rules: []engine.FilterRule{{SrcIPs: []string{"something-new"}, DstPorts: []engine.DstPort{{IP: "*", Ports: engine.PortRange{Last: 65535}}}}}}, nil
			}
		}, suite.Needs{}, CellUnknown, "filter-may-admit"},
		"no control answers":    {answer("*>db:5432", agent.ProbeResult{Outcome: agent.Timeout}), suite.Needs{}, CellUnknown, "control-dead"},
		"the copy lacks a rule": {func(*scripted) {}, ruleLeftOut, CellRefused, "engine"},
	} {
		s := lab()
		m.missing(s)
		c := cellAt(t, execute(t, s.config(path(cell, m.needs))), cell)
		if c.State != m.state || c.Cause != m.cause {
			t.Errorf("%s: %s %q (%s), want %s %q", name, c.State, c.Cause, c.Reason, m.state, m.cause)
		}
		if c.Outcome == nil {
			t.Errorf("%s: no evidence of what the probe saw", name)
		}
	}
}

// The destination is its own control in two cases (0048): its filter admits
// no other device, or admits one whose traffic didn't get through. Only the
// other cells to the port tell them apart.
func TestTheDestinationAsItsOwnControl(t *testing.T) {
	for name, c := range map[string]struct {
		open   []string
		server CellState
		cause  string
	}{
		"the filter admits nobody":           {nil, CellClosed, ""},
		"what it admits doesn't get through": {[]string{"server>db:5432"}, CellUnknown, "filter-may-admit"},
	} {
		s := &scripted{nodes: []string{"laptop", "server", "db"}, open: c.open}
		s.answer = func(from, _ string, _ int) *agent.ProbeResult {
			if from == "server" {
				return &agent.ProbeResult{Outcome: agent.Timeout}
			}
			return nil
		}
		run := execute(t, s.config(path("laptop>db:5432"), path("server>db:5432")))
		laptop, server := run.Matrix.Cells[0], run.Matrix.Cells[1]
		if laptop.State != CellClosed || laptop.Control == nil || laptop.Control.From != "db" || !laptop.Control.Alive {
			t.Errorf("%s: %+v control %+v", name, laptop, laptop.Control)
		}
		if server.State != c.server || server.Cause != c.cause {
			t.Errorf("%s: the server's cell is %s %q, want %s %q", name, server.State, server.Cause, c.server, c.cause)
		}
	}
}

// A pair whose copy may allow more than the policy isn't probed at all:
// even traffic that gets through would prove nothing.
func TestACopyThatMayAllowMoreIsNotProbed(t *testing.T) {
	s := &scripted{nodes: []string{"laptop", "db"}, open: []string{"laptop>db:5432"}}
	run := execute(t, s.config(path("laptop>db:5432", conditionRemoved)))
	c := cellAt(t, run, "laptop>db:5432")
	if c.State != CellRefused || c.Cause != "engine" || c.Outcome != nil || c.Reason != conditionRemoved.Refused[0] || !reflect.DeepEqual(c.Refusals, conditionRemoved.Refusals) {
		t.Errorf("%+v", c)
	}
	if n := s.count("probe"); n != 0 {
		t.Errorf("%d probes", n)
	}
	// Past a rule left out whole, the same path is open.
	s = &scripted{nodes: []string{"laptop", "db"}, open: []string{"laptop>db:5432"}}
	if c := cellAt(t, execute(t, s.config(path("laptop>db:5432", ruleLeftOut))), "laptop>db:5432"); c.State != CellOpen || c.Refusals != nil {
		t.Errorf("past a rule left out: %+v", c)
	}
}

func plannedTest(name, p, expect string) suite.Planned {
	c := path(p)
	return suite.Planned{Test: suite.Test{Name: name, Port: c.Port, Expect: expect, Protocols: []string{"tcp"}}, Pairs: []suite.PlannedPair{c.PlannedPair}}
}

// Whatever a cell says, the tests, the summary and the exit code are what
// they'd be without a matrix.
func TestMatrixNeverChangesTheExit(t *testing.T) {
	refused := func(s *scripted) {
		s.answer = func(_, to string, port int) *agent.ProbeResult {
			if to == "db" && port == 9 {
				return &agent.ProbeResult{Outcome: agent.Refused}
			}
			return nil
		}
	}
	for state, cell := range map[CellState]suite.Cell{
		CellOpen:    path("laptop>server:80"),
		CellClosed:  path("laptop>db:5432"),
		CellUnknown: path("laptop>db:9"),
		CellRefused: path("laptop>db:5432", ruleLeftOut),
	} {
		for tests, c := range map[string]struct {
			planned      []suite.Planned
			exit, strict int
		}{
			"passing":  {[]suite.Planned{plannedTest("a", "laptop>server:80", suite.Allow), plannedTest("b", "laptop>db:5432", suite.Deny)}, 0, 0},
			"failing":  {[]suite.Planned{plannedTest("a", "laptop>server:80", suite.Deny)}, 1, 1},
			"unproven": {[]suite.Planned{plannedTest("a", "laptop>server:80", suite.Allow), plannedTest("b", "laptop>db:9", suite.Allow)}, 0, 2},
			"none":     {nil, 2, 2},
		} {
			for _, strict := range []bool{false, true} {
				name := fmt.Sprintf("%s cell, %s tests, strict %v", state, tests, strict)
				run := func(matrix bool) *Run {
					s := &scripted{nodes: []string{"laptop", "server", "db"}, open: []string{"laptop>server:80", "server>db:5432"}}
					refused(s)
					cfg := s.config(cell)
					cfg.Options.Strict = strict
					if !matrix {
						cfg.Matrix = nil
					}
					return execute(t, cfg, c.planned...)
				}
				with, without := run(true), run(false)
				want := c.exit
				if strict {
					want = c.strict
				}
				if with.Matrix.Cells[0].State != state {
					t.Fatalf("%s: the cell is %+v", name, with.Matrix.Cells[0])
				}
				if without.Matrix != nil {
					t.Errorf("%s: a run with no matrix has one", name)
				}
				if with.Exit != want || with.Exit != without.Exit || with.Summary != without.Summary {
					t.Errorf("%s: exit %d %+v, want %d; without a matrix, %d %+v", name, with.Exit, with.Summary, want, without.Exit, without.Summary)
				}
				for i := range with.Tests {
					if a, b := with.Tests[i], without.Tests[i]; a.Result != b.Result || a.Reason != b.Reason {
						t.Errorf("%s: test %s is %s (%s); without a matrix, %s (%s)", name, a.Name, a.Result, a.Reason, b.Result, b.Reason)
					}
				}
			}
		}
	}
}

// The tests come first, then the check that the lab still holds the
// policy, then the cells, then both checks again. What fails after the
// tests takes back only the cells.
func TestMatrixRunOrder(t *testing.T) {
	const open, closed, refused, pastRule = "laptop>server:80", "laptop>db:5432", "phone>server:80", "tablet>db:5432"
	lab := func() *scripted {
		s := &scripted{nodes: []string{"laptop", "phone", "server", "tablet", "db"}, open: []string{open, "server>db:5432", pastRule}}
		s.answer = func(from, _ string, port int) *agent.ProbeResult {
			if from == "phone" && port == 80 {
				return &agent.ProbeResult{Outcome: agent.Refused}
			}
			return nil
		}
		return s
	}
	cells := []suite.Cell{path(open), path(closed), path(refused), path(pastRule, ruleLeftOut)}
	tests := []suite.Planned{plannedTest("allow", open, suite.Allow), plannedTest("deny", closed, suite.Deny)}
	// holdsOn fails on the calls it's given, by number.
	holdsOn := func(s *scripted, fails ...int) func(context.Context) error {
		n := 0
		return func(context.Context) error {
			n++
			s.note("holds")
			if slices.Contains(fails, n) {
				return errScripted
			}
			return nil
		}
	}
	states := func(run *Run) string {
		var out []string
		for _, c := range run.Matrix.Cells {
			out = append(out, string(c.State)+" "+c.Cause)
		}
		return strings.Join(out, ", ")
	}

	s := lab()
	cfg := s.config(cells...)
	cfg.Holds = holdsOn(s)
	var progress [][2]int
	cfg.Progress = func(done, total int) { progress = append(progress, [2]int{done, total}) }
	cfg.afterTests = func() { s.note("after the tests") }
	cfg.MatrixStarts = func(n int, limit time.Duration) { s.note("starts: %d cells, %s", n, limit) }
	run := execute(t, cfg, tests...)
	if got, want := states(run), "open , closed , UNKNOWN target-refused, open "; got != want {
		t.Errorf("cells %q, want %q", got, want)
	}
	if want := (MatrixSummary{Open: 2, Closed: 1, Unknown: 1}); *run.Matrix.Summary != want || run.Exit != 0 || run.Summary.Pass != 2 {
		t.Errorf("matrix %+v, exit %d %+v", *run.Matrix.Summary, run.Exit, run.Summary)
	}
	split := slices.Index(s.log, "after the tests")
	before, after := s.log[:split], s.log[split+1:]
	if before[len(before)-1] != "holds" || after[len(after)-1] != "holds" || s.count("holds") != 2 {
		t.Errorf("the lab is checked at the wrong times:\n%s", strings.Join(s.log, "\n"))
	}
	if slices.Contains(before, "probe "+pastRule) || !slices.Contains(after, "probe "+pastRule) || !slices.Contains(after, "listeners db") {
		t.Errorf("cells and their checks don't come after the tests:\n%s", strings.Join(s.log, "\n"))
	}
	if after[0] != "starts: 4 cells, 5m0s" || s.count("starts") != 1 {
		t.Errorf("the matrix's start isn't told once, before the first cell:\n%s", strings.Join(s.log, "\n"))
	}
	// The page's count is one total for both.
	if first, last := progress[0], progress[len(progress)-1]; first != [2]int{0, 6} || last != [2]int{6, 6} || len(progress) != 7 {
		t.Errorf("progress %v", progress)
	}

	// The policy was replaced while the tests ran: nothing is proven, and
	// no cell is probed.
	s = lab()
	cfg = s.config(cells...)
	cfg.Holds = holdsOn(s, 1)
	cfg.MatrixStarts = func(int, time.Duration) { t.Error("told that a matrix starts when no cell is probed") }
	progress = nil
	cfg.Progress = func(done, total int) { progress = append(progress, [2]int{done, total}) }
	run = execute(t, cfg, tests...)
	if got, want := states(run), "UNKNOWN unproved, UNKNOWN unproved, UNKNOWN unproved, REFUSED engine"; got != want {
		t.Errorf("replaced during the tests: %q, want %q", got, want)
	}
	if run.Summary.Unknown != 2 || run.Exit != 2 || s.count("holds") != 1 || s.count("probe "+pastRule) != 0 {
		t.Errorf("replaced during the tests: %+v exit %d\n%s", run.Summary, run.Exit, strings.Join(s.log, "\n"))
	}
	if last := progress[len(progress)-1]; last != [2]int{6, 6} {
		t.Errorf("replaced during the tests: progress ends at %v", last)
	}

	// Replaced while the cells ran: the tests keep their results, and an
	// UNKNOWN cell its own cause.
	s = lab()
	cfg = s.config(cells...)
	cfg.Holds = holdsOn(s, 2)
	run = execute(t, cfg, tests...)
	if got, want := states(run), "UNKNOWN unproved, UNKNOWN unproved, UNKNOWN target-refused, REFUSED engine"; got != want {
		t.Errorf("replaced during the cells: %q, want %q", got, want)
	}
	if run.Summary.Pass != 2 || run.Exit != 0 || !strings.Contains(run.Matrix.Cells[0].Reason, errScripted.Error()) {
		t.Errorf("replaced during the cells: %+v exit %d, %q", run.Summary, run.Exit, run.Matrix.Cells[0].Reason)
	}
	if want := (MatrixSummary{Unknown: 3, Refused: 1}); *run.Matrix.Summary != want {
		t.Errorf("replaced during the cells: %+v", *run.Matrix.Summary)
	}

	// Listeners that moved take back the cells to that node, and no others:
	// the server is db's control, and what db answered it with is db's own
	// (0061).
	for node, want := range map[string]string{
		"db":     "open , UNKNOWN moved, UNKNOWN target-refused, REFUSED engine",
		"server": "UNKNOWN moved, closed , UNKNOWN moved, open ",
		"laptop": "open , closed , UNKNOWN target-refused, open ",
	} {
		s = lab()
		cfg = s.config(cells...)
		cfg.afterTests = func() { s.moveListeners(node) }
		run = execute(t, cfg, tests...)
		if got := states(run); got != want {
			t.Errorf("%s's listeners moved: %q, want %q", node, got, want)
		}
		if run.Summary.Pass != 2 || run.Exit != 0 {
			t.Errorf("%s's listeners moved: %+v exit %d", node, run.Summary, run.Exit)
		}
		for _, c := range run.Matrix.Cells {
			if c.Cause == "moved" && c.Control != nil {
				t.Errorf("%s's listeners moved: a cell taken back keeps its control", node)
			}
		}
	}
}

// What the time limit cuts short, or keeps from starting, is out of time.
// A cell that has all its evidence keeps it, and so do the tests. What hangs is
// between two devices of its own: a control going the other way would wait for
// it longer than the cells have (0062).
func TestMatrixOutOfTime(t *testing.T) {
	s := &scripted{
		nodes: []string{"laptop", "server", "db", "phone"},
		open:  []string{"laptop>server:80", "server>db:5432"},
		hang:  []string{"db>phone:80", "db>phone:9000"},
	}
	cfg := s.config(
		path("laptop>server:80"), path("laptop>db:5432"), // done well inside the limit
		path("db>phone:80"), path("db>phone:9000", ruleLeftOut), // cut short
		path("laptop>server:9000"), path("laptop>server:80", conditionRemoved), // never started
	)
	cfg.matrixParallel, cfg.matrixTimeout = 2, 300*time.Millisecond
	start := time.Now()
	run := execute(t, cfg, plannedTest("allow", "laptop>server:80", suite.Allow))
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the run took %s", took)
	}
	var got []string
	for _, c := range run.Matrix.Cells {
		got = append(got, string(c.State)+" "+c.Cause)
	}
	if want := []string{"open ", "closed ", "UNKNOWN out-of-time", "REFUSED engine", "UNKNOWN out-of-time", "REFUSED engine"}; !slices.Equal(got, want) {
		t.Errorf("cells %q, want %q", got, want)
	}
	// Each says so, one cut short past a left-out rule included.
	for _, c := range run.Matrix.Cells[2:] {
		if !strings.Contains(c.Reason, "300ms") || strings.Contains(c.Reason, "deadline") {
			t.Errorf("%s to %s:%d doesn't name the limit: %q", c.From, c.To, c.Port, c.Reason)
		}
	}
	if n := s.count("probe laptop>server:9000"); n != 0 {
		t.Errorf("%d probes started after the limit", n)
	}
	if run.Exit != 0 || run.Summary.Pass != 1 {
		t.Errorf("exit %d %+v", run.Exit, run.Summary)
	}

	// A control cut short is out of time too, not a dead service.
	s = &scripted{nodes: []string{"laptop", "server", "db"}, open: []string{"server>db:7"}, hang: []string{"server>db:7", "db>db:7"}}
	cfg = s.config(path("laptop>db:7"))
	cfg.matrixTimeout = 200 * time.Millisecond
	if c := cellAt(t, execute(t, cfg), "laptop>db:7"); c.State != CellUnknown || c.Cause != "out-of-time" || c.Control != nil {
		t.Errorf("a control cut short: %+v", c)
	}
}

// A caller whose own deadline passes drops the whole run, so the cells get
// only what the checks after them and the save leave of it, and say so.
func TestMatrixLeavesTimeToSaveTheRun(t *testing.T) {
	const after = defaultMatrixChecks + matrixSave
	for name, c := range map[string]struct {
		left    time.Duration // the caller's
		timeout time.Duration // the matrix's own
		reason  string        // of the cell that hangs
		open    CellState     // of the cell that doesn't
		holds   int
	}{
		"the caller's limit comes first":  {after + 500*time.Millisecond, 0, "the run's own time limit left ", CellOpen, 2},
		"the matrix's own comes first":    {after + time.Hour, 200 * time.Millisecond, "(200ms for all of it)", CellOpen, 2},
		"there's no time for any cell":    {after - time.Second, 0, "the run's own time limit left no time", CellUnknown, 1},
		"there's only time for the tests": {matrixSave / 2, 0, "the run's own time limit left no time", CellUnknown, 1},
	} {
		// The two are between different devices: a pair's second path waits
		// for its first.
		s := &scripted{nodes: []string{"laptop", "phone", "server"}, open: []string{"laptop>server:80"}, hang: []string{"phone>server:7"}}
		cfg := s.config(path("phone>server:7"), path("laptop>server:80"), path("server>laptop:7", ruleLeftOut))
		cfg.matrixTimeout = c.timeout
		cfg.Holds = func(context.Context) error { s.note("holds"); return nil }
		cfg.MatrixStarts = func(int, time.Duration) { s.note("starts") }
		var done, total int
		cfg.Progress = func(d, n int) { done, total = d, n }
		probes := 0
		cfg.afterTests = func() { probes = s.count("probe") }

		ctx, cancel := context.WithTimeout(t.Context(), c.left)
		run, err := Execute(ctx, cfg, []suite.Planned{plannedTest("allow", "laptop>server:80", suite.Allow)})
		deadline, _ := ctx.Deadline()
		left, dropped := time.Until(deadline), ctx.Err()
		cancel()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// runSuite drops a run whose context has ended.
		if dropped != nil || left < min(c.left-time.Second, matrixSave) {
			t.Errorf("%s: %s left to save the run (%v)", name, left, dropped)
		}
		if run.Exit != 0 || run.Summary.Pass != 1 || done != 4 || total != 4 {
			t.Errorf("%s: exit %d %+v, progress %d of %d", name, run.Exit, run.Summary, done, total)
		}
		cut, fine, inexact := run.Matrix.Cells[0], run.Matrix.Cells[1], run.Matrix.Cells[2]
		if cut.State != CellUnknown || cut.Cause != "out-of-time" || !strings.Contains(cut.Reason, c.reason) {
			t.Errorf("%s: the cell that hangs is %s %q (%s), want the reason %q", name, cut.State, cut.Cause, cut.Reason, c.reason)
		}
		if fine.State != c.open || (fine.State != CellOpen && fine.Reason != cut.Reason) {
			t.Errorf("%s: the cell that answers is %s %q (%s), want %s", name, fine.State, fine.Cause, fine.Reason, c.open)
		}
		if inexact.State != CellRefused {
			t.Errorf("%s: the cell past a left-out rule is %s", name, inexact.State)
		}
		if n := s.count("holds"); n != c.holds {
			t.Errorf("%s: the lab was checked %d times, want %d", name, n, c.holds)
		}
		if n := s.count("probe") - probes; c.open != CellOpen && (n != 0 || s.count("starts") != 0) {
			t.Errorf("%s: %d probes with no time for any:\n%s", name, n, strings.Join(s.log, "\n"))
		}
	}
}

// The checks after the cells have a limit too, and never hold up the tests'
// results. A policy nobody confirms takes back every cell. A node that no
// longer says what it listens on takes back its own (0061).
func TestMatrixChecksThatNeverFinish(t *testing.T) {
	for name, c := range map[string]struct {
		stuck  func(*scripted, *Config)
		cells  []string
		reason string // of the cell to db
		took   time.Duration
	}{
		"the listeners": {
			stuck: func(s *scripted, cfg *Config) {
				cfg.afterTests = func() { s.muteListeners("db") }
			},
			cells:  []string{"open ", "UNKNOWN moved", "UNKNOWN moved", "REFUSED engine"},
			reason: "db's agent stopped answering (nothing came back within 10s), so its listeners can't be vouched for",
			took:   10 * time.Second,
		},
		"the policy": {
			stuck: func(_ *scripted, cfg *Config) {
				asked := 0
				cfg.Holds = func(ctx context.Context) error {
					if asked++; asked == 1 {
						return nil
					}
					<-ctx.Done()
					return ctx.Err()
				}
			},
			cells:  []string{"UNKNOWN out-of-time", "UNKNOWN out-of-time", "UNKNOWN target-refused", "REFUSED engine"},
			reason: "the checks after the matrix didn't finish in 1m0s, so its cells can't be vouched for",
			took:   time.Minute,
		},
	} {
		synctest.Test(t, func(t *testing.T) {
			s := &scripted{nodes: []string{"laptop", "server", "db"}, open: []string{"laptop>server:80", "server>db:5432"},
				answer: func(_, _ string, port int) *agent.ProbeResult {
					if port == 9 {
						return &agent.ProbeResult{Outcome: agent.Refused}
					}
					return nil
				}}
			cfg := s.config(path("laptop>server:80"), path("laptop>db:5432"), path("laptop>db:9"), path("server>db:5432", ruleLeftOut))
			c.stuck(s, &cfg)
			run, took := timed(t, cfg, plannedTest("allow", "laptop>server:80", suite.Allow))
			if took != c.took {
				t.Errorf("%s: took %s, want %s", name, took, c.took)
			}
			if run.Exit != 0 || run.Summary.Pass != 1 {
				t.Errorf("%s: exit %d %+v", name, run.Exit, run.Summary)
			}
			for i, want := range c.cells {
				cell := run.Matrix.Cells[i]
				if got := string(cell.State) + " " + cell.Cause; got != want {
					t.Errorf("%s: cell %d is %s (%s), want %s", name, i, got, cell.Reason, want)
				}
			}
			if r := run.Matrix.Cells[1].Reason; r != c.reason {
				t.Errorf("%s: %q, want %q", name, r, c.reason)
			}
		})
	}
}

// A node's filter is read once, and a port's control probed once, however
// many cells want them at the same moment. A read that failed isn't kept.
func TestOneFilterReadAndOneControl(t *testing.T) {
	s := &scripted{nodes: []string{"db"}}
	var cells []suite.Cell
	for i := range 40 {
		s.nodes = append(s.nodes, fmt.Sprintf("n%02d", i))
		cells = append(cells, path(fmt.Sprintf("n%02d>db:5432", i)))
	}
	run := execute(t, s.config(cells...))
	if run.Matrix.Summary.Closed != 40 {
		t.Fatalf("%+v", *run.Matrix.Summary)
	}
	if f, c := s.count("filter db"), s.count("probe db>db:5432"); f != 1 || c != 1 {
		t.Errorf("%d filter reads and %d controls, want one of each", f, c)
	}

	failed := false
	s = &scripted{nodes: []string{"db", "a", "b"}}
	s.filter = func(string) (*engine.Filter, error) { // one read at a time, so no lock
		if !failed {
			failed = true
			return nil, errScripted
		}
		return &engine.Filter{}, nil
	}
	cfg := s.config(path("a>db:5432"), path("b>db:5432"))
	cfg.matrixParallel = 1
	run = execute(t, cfg)
	if a, b := run.Matrix.Cells[0], run.Matrix.Cells[1]; a.Cause != "filter-unreadable" || b.State != CellClosed {
		t.Errorf("after a failed read: %+v, then %+v", a, b)
	}
}

// startupMatrix is what the startup project's matrix looks like.
func startupMatrix() *Matrix {
	ms := func(n int) agent.Duration { return agent.Duration(time.Duration(n) * time.Millisecond) }
	reached := func(peer string) *agent.ProbeResult {
		return &agent.ProbeResult{Outcome: agent.Success, Connected: true, Peer: peer, Connect: ms(2), Total: ms(3)}
	}
	noRoute := &agent.ProbeResult{Outcome: agent.Error, NoRoute: true, Detail: "network is unreachable through tailscale0", Total: ms(1)}
	open := func(from, to string, port int, probe string) CellResult {
		return CellResult{From: from, To: to, Protocol: "tcp", Port: port, Probe: probe, State: CellOpen, Outcome: reached(to)}
	}
	closed := func(from, to string, port int, probe, control string) CellResult {
		return CellResult{From: from, To: to, Protocol: "tcp", Port: port, Probe: probe, State: CellClosed, Outcome: noRoute,
			Control: &Control{From: control, Alive: true, Outcome: reached(to)}}
	}
	refused := func(from, to string, port int) CellResult {
		c := newCell(path(fmt.Sprintf("%s>%s:%d", from, to, port), ruleLeftOut))
		c.Outcome = noRoute
		c.refuse("blocked, but ")
		return c
	}
	m := &Matrix{Cells: []CellResult{
		refused("bobs-laptop", "db", 5432), closed("laptop", "db", 5432, "tcp", "server"), open("server", "db", 5432, "tcp"),
		open("bobs-laptop", "server", 80, "http"), closed("db", "server", 80, "http", "bobs-laptop"), open("laptop", "server", 80, "http"),
		refused("bobs-laptop", "server", 9000), closed("db", "server", 9000, "tcp", "server"), closed("laptop", "server", 9000, "tcp", "server"),
	}}
	m.count()
	return m
}

func skippedMatrix() *Matrix {
	return newMatrix(&suite.Matrix{Skipped: "--run web", SkippedBy: &suite.Skip{Flag: "run", Value: "web"}})
}

// The JSON other parts read (docs/architecture.md): #140 and #142 rely on it.
func TestMatrixJSON(t *testing.T) {
	marshal := func(m *Matrix) string {
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	m := startupMatrix()
	m.Cells = m.Cells[:3]
	m.count()
	want := `{"cells":[` +
		`{"from":"bobs-laptop","to":"db","protocol":"tcp","port":5432,"probe":"tcp","state":"REFUSED","cause":"engine",` +
		`"reason":"blocked, but headscale's copy of the policy leaves out /grants/2 (ip-sets): it names an IP set (ipset:office), which headscale has no section for",` +
		`"refusals":[{"engine":"headscale","capability":"ip-sets","rule":"/grants/2","change":"leaves out"}],` +
		`"outcome":{"outcome":"error","detail":"network is unreachable through tailscale0","no_route":true,"connected":false,"total":"1ms"}},` +
		`{"from":"laptop","to":"db","protocol":"tcp","port":5432,"probe":"tcp","state":"closed",` +
		`"outcome":{"outcome":"error","detail":"network is unreachable through tailscale0","no_route":true,"connected":false,"total":"1ms"},` +
		`"control":{"from":"server","alive":true,"outcome":{"outcome":"success","connected":true,"peer":"db","connect":"2ms","total":"3ms"}}},` +
		`{"from":"server","to":"db","protocol":"tcp","port":5432,"probe":"tcp","state":"open",` +
		`"outcome":{"outcome":"success","connected":true,"peer":"db","connect":"2ms","total":"3ms"}}` +
		`],"summary":{"open":1,"closed":1,"unknown":0,"refused":1}}`
	if got := marshal(m); got != want {
		t.Errorf("shown:\n%s\nwant:\n%s", got, want)
	}
	// Skipped: no summary, so it can't read as nothing open.
	if got, want := marshal(skippedMatrix()), `{"cells":[],"skipped":"--run web","skippedBy":{"flag":"run","value":"web"}}`; got != want {
		t.Errorf("skipped: %s, want %s", got, want)
	}
	// Nothing to check: an empty list, never null, and a summary.
	s := &scripted{nodes: []string{"only"}}
	empty := s.config()
	empty.MatrixStarts = func(int, time.Duration) { t.Error("told that an empty matrix starts") }
	run := execute(t, empty)
	if got, want := marshal(run.Matrix), `{"cells":[],"summary":{"open":0,"closed":0,"unknown":0,"refused":0}}`; got != want {
		t.Errorf("empty: %s, want %s", got, want)
	}
	// Skipped through Execute: nothing is probed, and the lab is checked once.
	s = &scripted{nodes: []string{"laptop", "db"}}
	cfg := s.config()
	cfg.Matrix = &suite.Matrix{Skipped: "--run web", SkippedBy: &suite.Skip{Flag: "run", Value: "web"}}
	cfg.Holds = func(context.Context) error { s.note("holds"); return nil }
	cfg.MatrixStarts = func(int, time.Duration) { t.Error("told that a skipped matrix starts") }
	if got := marshal(execute(t, cfg).Matrix); !strings.Contains(got, `"skipped"`) || strings.Contains(got, `"summary"`) || s.count("probe") != 0 || s.count("holds") != 1 {
		t.Errorf("skipped through a run: %s\n%v", got, s.log)
	}
}

func TestWriteTextMatrix(t *testing.T) {
	text := func(run *Run) string {
		var b bytes.Buffer
		if err := WriteText(&b, run); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	run := sampleRun(false)
	run.Warnings = []string{"a warning"}
	run.Matrix = startupMatrix()
	out := text(run)
	want := `1 passed, 1 failed, 1 unknown, 1 refused, 1 skipped

What reaches what: 3 open, 4 closed, 0 unknown, 2 refused
  db:5432      open from server; closed from laptop (control: server); REFUSED from bobs-laptop
  server:80    open from bobs-laptop, laptop; closed from db (control: bobs-laptop)
  server:9000  closed from db, laptop (control: server itself); REFUSED from bobs-laptop

Paths not proven in this lab (never open, never closed):
  REFUSED bobs-laptop → db:5432, server:9000
          blocked, but headscale's copy of the policy leaves out /grants/2 (ip-sets): it names an IP set (ipset:office), which headscale has no section for

warning: a warning
FAIL
`
	if !strings.HasSuffix(out, want) {
		t.Errorf("got:\n%s\nwant it to end:\n%s", out, want)
	}

	// With no path, the headline says why, in place of an empty matrix.
	run.Matrix = skippedMatrix()
	run.sumUp()
	if out := text(run); !strings.Contains(out, " skipped\n\nOpen paths weren't checked in this run (--run web).\n") || strings.Contains(out, "What reaches what") || strings.Contains(out, "0 open") {
		t.Errorf("skipped:\n%s", out)
	}
	run.Matrix = &Matrix{Cells: []CellResult{}}
	run.Matrix.count()
	run.sumUp()
	if out := text(run); !strings.Contains(out, " skipped\n\nNo path to check: ") || strings.Contains(out, "What reaches what") || strings.Contains(out, "0 open") {
		t.Errorf("no cells:\n%s", out)
	}
	run.Headline = nil
	run.Matrix = nil
	if out := text(run); strings.Contains(out, "What reaches what") {
		t.Errorf("a run with no matrix:\n%s", out)
	}

	// Long lists are cut, and counted; the reason is said once.
	run.Matrix = &Matrix{}
	for i := range 10 {
		c := newCell(path(fmt.Sprintf("n%02d>db:53/udp", i)))
		c.notProven("target-refused", "port unreachable came back")
		run.Matrix.Cells = append(run.Matrix.Cells, c)
	}
	run.Matrix.count()
	out = text(run)
	for _, want := range []string{
		"  db:53/udp  UNKNOWN from n00, n01, n02, n03, n04, n05, n06, n07 and 2 more\n",
		"  UNKNOWN n07 → db:53/udp\n          and from 2 more\n          port unreachable came back\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if n := strings.Count(out, "port unreachable"); n != 1 {
		t.Errorf("the reason is said %d times:\n%s", n, out)
	}
	// A run that proved paths but no test says so.
	run = &Run{Matrix: startupMatrix(), Exit: 2}
	if out := text(run); !strings.HasSuffix(out, "\n\nno test was proven\n") {
		t.Errorf("no test:\n%s", out)
	}
}

// The first cell probed between two devices is on its own: nothing else goes
// between them, either way, until it's done (#155). Every cell is probed
// once, whatever wave it's in.
func TestMatrixProbesOnePathPerPairFirst(t *testing.T) {
	const first, back, again, other = "a>b:80", "b>a:80", "a>b:81", "a>c:80"
	s := &scripted{nodes: []string{"a", "b", "c"}, open: []string{back, again, first, other}}
	var mu sync.Mutex
	inFlight, overlapped := 0, false
	s.answer = func(from, to string, port int) *agent.ProbeResult {
		p := fmt.Sprintf("%s>%s:%d", from, to, port)
		mu.Lock()
		if p == first || p == other {
			inFlight++
		} else if inFlight > 0 {
			overlapped = true
		}
		mu.Unlock()
		if p == first || p == other {
			time.Sleep(50 * time.Millisecond) // long enough for the rest to start, if nothing held them
			mu.Lock()
			inFlight--
			mu.Unlock()
		}
		return nil
	}
	run := execute(t, s.config(path(first), path(again), path(back), path(other)))
	if run.Matrix.Summary.Open != 4 || s.count("probe ") != 4 {
		t.Errorf("%+v, with %d probes for 4 cells", *run.Matrix.Summary, s.count("probe "))
	}
	if overlapped {
		t.Errorf("a pair's second path started before the first wave was done:\n%s", strings.Join(s.log, "\n"))
	}

	for name, c := range map[string]struct {
		cells []suite.Cell
		want  [2][]int
	}{
		"both ways are one pair":          {[]suite.Cell{path("a>b:1"), path("b>a:1"), path("b>a:2")}, [2][]int{{0}, {1, 2}}},
		"each pair has its own":           {[]suite.Cell{path("a>b:1"), path("a>c:1"), path("c>b:1"), path("c>a:1")}, [2][]int{{0, 1, 2}, {3}}},
		"one that isn't probed waits":     {[]suite.Cell{path("a>b:1", conditionRemoved), path("b>a:1"), path("a>b:2")}, [2][]int{{1}, {0, 2}}},
		"TCP and UDP are one pair":        {[]suite.Cell{path("a>b:1"), path("a>b:1/udp"), path("b>a:1/udp")}, [2][]int{{0}, {1, 2}}},
		"UDP can go first":                {[]suite.Cell{path("a>b:1/udp"), path("a>b:2"), path("b>a:1")}, [2][]int{{0}, {1, 2}}},
		"past a rule left out, it can go": {[]suite.Cell{path("a>b:1", ruleLeftOut), path("b>a:1")}, [2][]int{{0}, {1}}},
	} {
		if got := waves(newMatrix(&suite.Matrix{Cells: c.cells}).Cells); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
