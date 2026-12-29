package runner

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// What a run does with a node that stops answering (0061). These run in fake
// time, with the real limits, so a run that waits for good fails at once with
// "all goroutines in bubble are blocked", and so does one that leaves
// anything running behind it.

const (
	noProbeBack  = "db's agent stopped answering (nothing came back within 13s)"
	noAnswerBack = "db's agent stopped answering (nothing came back within 10s)"
	cantVouch    = ", so its listeners can't be vouched for"
)

// smallLab is three devices. The laptop may reach the server, and the server
// the database, which is the one that goes silent.
func smallLab() *scripted {
	return &scripted{nodes: []string{"db", "laptop", "server"}, open: []string{"laptop>server:80", "server>db:5432"}}
}

// timed runs a suite, and says how long it took.
func timed(t *testing.T, cfg Config, planned ...suite.Planned) (*Run, time.Duration) {
	t.Helper()
	start := time.Now()
	run := execute(t, cfg, planned...)
	return run, time.Since(start)
}

func plannedPing(name, from, to, expect string) suite.Planned {
	c := suite.Cell{}
	c.From, c.To, c.Probe = from, to, "icmp"
	return suite.Planned{Test: suite.Test{Name: name, Expect: expect, Protocols: []string{"icmp"}}, Pairs: []suite.PlannedPair{c.PlannedPair}}
}

// nth is true for a node's nth request of a kind, and for that one alone.
func nth(node, op string, n int) func(string, string) bool {
	var asked atomic.Int32
	return func(gotNode, gotOp string) bool {
		return gotNode == node && gotOp == op && int(asked.Add(1)) == n
	}
}

// Inside its limits, a slow agent's answers count as anyone's, and nobody
// takes it for a silent one.
func TestASlowAgentIsntSilent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := smallLab()
		s.slow = func(node, op string) time.Duration {
			switch {
			case node != "db":
				return 0
			case op == agent.OpProbe:
				return 12 * time.Second
			}
			return 9 * time.Second
		}
		cfg := s.config(path("db>laptop:22"), path("db>server:80"), path("laptop>db:22"), path("laptop>db:5432"), path("server>db:5432"))
		run := execute(t, cfg, plannedTest("allow", "server>db:5432", suite.Allow), plannedTest("deny from it", "db>server:80", suite.Deny),
			plannedTest("its own control", "laptop>db:22", suite.Deny), plannedPing("ping", "server", "db", suite.Allow))
		if run.Summary.Pass != 4 || run.Exit != 0 {
			t.Errorf("exit %d %+v: %+v", run.Exit, run.Summary, run.Tests)
		}
		if want := (MatrixSummary{Open: 1, Closed: 4}); *run.Matrix.Summary != want {
			t.Errorf("%+v, want %+v: %+v", *run.Matrix.Summary, want, run.Matrix.Cells)
		}
	})
}

// A node that's silent before anything is probed is a lab that can't be
// driven: an error that names it, and soon.
func TestSilentFromTheStart(t *testing.T) {
	for op, c := range map[string]struct {
		err  string
		took time.Duration
	}{
		agent.OpHello:        {"runner: the agent in node db didn't answer within 20s", 25 * time.Second},
		agent.OpSetListeners: {"runner: declaring db's listeners: " + noAnswerBack, 15 * time.Second},
	} {
		synctest.Test(t, func(t *testing.T) {
			s := smallLab()
			s.nodes = []string{"laptop", "server", "db"}
			s.stops = nth("db", op, 1)
			start := time.Now()
			run, err := Execute(t.Context(), s.config(path("laptop>server:80")), []suite.Planned{plannedTest("allow", "laptop>server:80", suite.Allow)})
			if run != nil || err == nil || err.Error() != c.err {
				t.Errorf("%s: %v, %+v", op, err, run)
			}
			if took := time.Since(start); took != c.took {
				t.Errorf("%s: took %s, want %s", op, took, c.took)
			}
			if n := s.count("probe"); n != 0 {
				t.Errorf("%s: %d probes", op, n)
			}
		})
	}
}

// Whatever a result needed from the silent node makes it UNKNOWN, with the
// reason, and the other devices' results stand.
func TestSilentMidway(t *testing.T) {
	alwaysDown := func(_ *scripted, cfg *Config) { cfg.afterDeclare = func() { cfg.Sandbox.(*scripted).stop("db") } }
	lastly := func(s *scripted, _ *Config) { s.stops = nth("db", agent.OpListeners, 1) }
	for name, c := range map[string]struct {
		test    suite.Planned
		healthy Result // what it is when db answers
		stop    func(*scripted, *Config)
		want    Result
		cause   string
		reason  string
		half    HalfResult // its Saw, Cause and Reason
		took    time.Duration
	}{
		"the source": {plannedTest("t", "db>server:80", suite.Deny), Pass, alwaysDown,
			Unknown, "halves", "tcp: " + noProbeBack, HalfResult{Saw: sawUnknown, Cause: "probe-error", Reason: noProbeBack}, 18 * time.Second},
		"the source, once it has answered": {plannedTest("t", "db>server:80", suite.Deny), Pass, lastly,
			Pass, "halves", "", HalfResult{Saw: sawBlocked, Reason: "dropped: no answer"}, 15 * time.Second},
		"the target of a deny": {plannedTest("t", "laptop>db:5432", suite.Deny), Pass, alwaysDown,
			Unknown, "moved", noAnswerBack + cantVouch, HalfResult{Saw: sawBlocked, Reason: "dropped: no answer"}, 15 * time.Second},
		"the target of an allow": {plannedTest("t", "server>db:5432", suite.Allow), Pass, alwaysDown,
			Unknown, "moved", noAnswerBack + cantVouch, HalfResult{Saw: sawReached}, 15 * time.Second},
		"the target of a deny let through": {plannedTest("t", "server>db:5432", suite.Deny), Fail, alwaysDown,
			Unknown, "moved", noAnswerBack + cantVouch, HalfResult{Saw: sawReached}, 15 * time.Second},
		"its own control": {plannedTest("t", "laptop>db:22", suite.Deny), Pass, alwaysDown,
			Unknown, "moved", noProbeBack + cantVouch, HalfResult{Saw: sawUnknown, Cause: "control-dead",
				Reason: "blocked, but the positive control couldn't show db alive on that port, so a dead service can't be ruled out"}, 18 * time.Second},
		"its own control, once it has answered": {plannedTest("t", "laptop>db:22", suite.Deny), Pass, lastly,
			Unknown, "moved", noAnswerBack + cantVouch, HalfResult{Saw: sawBlocked, Reason: "dropped: no answer"}, 15 * time.Second},
		"the target of a ping": {plannedPing("t", "server", "db", suite.Allow), Pass, alwaysDown,
			Unknown, "moved", noAnswerBack + cantVouch, HalfResult{Saw: sawUnknown, Cause: "probe-error",
				Reason: "the ping was answered, but db's agent couldn't say whether the address is its own: " + noAnswerBack}, 15 * time.Second},
	} {
		synctest.Test(t, func(t *testing.T) {
			others := []suite.Planned{plannedTest("allow", "laptop>server:80", suite.Allow), plannedTest("deny", "laptop>server:22", suite.Deny)}
			lab := func() Config {
				cfg := smallLab().config()
				cfg.Matrix = nil
				return cfg
			}
			if run := execute(t, lab(), append(others, c.test)...); run.Tests[2].Result != c.healthy {
				t.Fatalf("%s: a healthy run says %+v", name, run.Tests[2])
			}
			cfg := lab()
			cfg.Options.Strict = true
			c.stop(cfg.Sandbox.(*scripted), &cfg)
			run, took := timed(t, cfg, append(others, c.test)...)
			got := run.Tests[2].Pairs[0]
			if got.Result != c.want || got.Cause != c.cause || got.Reason != c.reason || run.Tests[2].Result != c.want {
				t.Errorf("%s: %s %q (%s), want %s %q (%s)", name, got.Result, got.Cause, got.Reason, c.want, c.cause, c.reason)
			}
			if h := got.Halves[0]; h.Saw != c.half.Saw || h.Cause != c.half.Cause || h.Reason != c.half.Reason {
				t.Errorf("%s: the half %s %q (%s), want %s %q (%s)", name, h.Saw, h.Cause, h.Reason, c.half.Saw, c.half.Cause, c.half.Reason)
			}
			for _, tr := range run.Tests[:2] {
				if tr.Result != Pass {
					t.Errorf("%s: between two others, %s is %s (%s)", name, tr.Name, tr.Result, tr.Reason)
				}
			}
			// Only a result that isn't proven counts, and only under strict.
			if want := map[bool]int{true: 0, false: 2}[c.want == Pass]; run.Exit != want {
				t.Errorf("%s: exit %d, want %d", name, run.Exit, want)
			}
			if took != c.took {
				t.Errorf("%s: took %s, want %s", name, took, c.took)
			}
		})
	}
}

// A positive control is the target's own answer. Its source may go silent, or
// have its listeners changed, once that has arrived; one that's silent before
// is passed over (0061).
func TestASilentControlSource(t *testing.T) {
	const deny = "laptop>db:5432"
	for name, c := range map[string]struct {
		admitted []string // besides the server
		breaks   func(*scripted, *Config)
		control  string
	}{
		"silent before it's asked": {[]string{"phone", "server"}, func(s *scripted, cfg *Config) { cfg.afterDeclare = func() { s.stop("phone") } }, "server"},
		"silent, and nobody else is admitted": {[]string{"phone"}, func(s *scripted, cfg *Config) {
			cfg.afterDeclare = func() { s.stop("phone") }
		}, "db"},
		"silent once it has answered": {[]string{"phone", "server"}, func(s *scripted, _ *Config) { s.stops = nth("phone", agent.OpListeners, 1) }, "phone"},
		"its listeners change once it's answered": {[]string{"phone", "server"}, func(s *scripted, _ *Config) {
			s.answer = func(from, _ string, _ int) *agent.ProbeResult {
				if from == "phone" {
					s.moveListeners("phone")
				}
				return nil
			}
		}, "phone"},
	} {
		synctest.Test(t, func(t *testing.T) {
			s := &scripted{nodes: []string{"db", "laptop", "phone", "server"}}
			for _, from := range c.admitted {
				s.open = append(s.open, from+">db:5432")
			}
			cfg := s.config(path(deny))
			c.breaks(s, &cfg)
			run := execute(t, cfg, plannedTest("deny", deny, suite.Deny))
			if got := run.Tests[0]; got.Result != Pass {
				t.Errorf("%s: the deny is %s (%s)", name, got.Result, got.Reason)
			} else if ctl := got.Pairs[0].Halves[0].Control; ctl == nil || !ctl.Alive || ctl.From != c.control {
				t.Errorf("%s: control %+v, want one from %s", name, ctl, c.control)
			}
			if cell := cellAt(t, run, deny); cell.State != CellClosed || cell.Control == nil || cell.Control.From != c.control {
				t.Errorf("%s: the cell is %s %q (%s), control %+v", name, cell.State, cell.Cause, cell.Reason, cell.Control)
			}
		})
	}
}

// bigLab is 20 devices, each listening on port 80. n00 may reach them all, so
// it's every closed cell's control, and each of the others may reach the next.
func bigLab() (*scripted, []suite.Cell) {
	s := &scripted{}
	for i := range 20 {
		s.nodes = append(s.nodes, fmt.Sprintf("n%02d", i))
	}
	var cells []suite.Cell
	for i, from := range s.nodes {
		for j, to := range s.nodes {
			p := fmt.Sprintf("%s>%s:80", from, to)
			if i == j {
				continue
			}
			if i == 0 || j == i+1 {
				s.open = append(s.open, p)
			}
			cells = append(cells, path(p))
		}
	}
	return s, cells
}

// With 20 devices, one silent node costs the cells to and from it, and no
// other, whichever it is and whenever it stops. What it adds never grows with
// the paths: a probe's 13 seconds, 13 more for one sent just before the first
// ran out, and 5 for the session.
func TestASilentNodeInTheMatrix(t *testing.T) {
	for name, c := range map[string]struct {
		node string
		stop func(*scripted, *Config, string)
		took time.Duration
	}{
		"after the tests": {"n07", func(s *scripted, cfg *Config, node string) { cfg.afterTests = func() { s.stop(node) } }, 18 * time.Second},
		"after the tests, the source of every control": {"n00", func(s *scripted, cfg *Config, node string) {
			cfg.afterTests = func() { s.stop(node) }
		}, 18 * time.Second},
		"among the cells": {"n07", func(s *scripted, _ *Config, node string) { s.stops = nth(node, agent.OpProbe, 5) }, 31 * time.Second},
		"among the cells, the source of every control": {"n00", func(s *scripted, _ *Config, node string) {
			s.stops = nth(node, agent.OpProbe, 9)
		}, 31 * time.Second},
		"when its listeners are asked for": {"n07", func(s *scripted, _ *Config, node string) {
			s.stops = nth(node, agent.OpListeners, 2)
		}, 15 * time.Second},
	} {
		synctest.Test(t, func(t *testing.T) {
			allow := plannedTest("allow", "n01>n02:80", suite.Allow)
			s, cells := bigLab()
			healthy := execute(t, s.config(cells...), allow)
			if want := (MatrixSummary{Open: 37, Closed: 343}); *healthy.Matrix.Summary != want {
				t.Fatalf("%s: a healthy run says %+v", name, *healthy.Matrix.Summary)
			}
			s, cells = bigLab()
			cfg := s.config(cells...)
			c.stop(s, &cfg, c.node)
			run, took := timed(t, cfg, allow)
			if run.Exit != 0 || run.Summary.Pass != 1 {
				t.Errorf("%s: exit %d %+v", name, run.Exit, run.Summary)
			}
			if took > c.took {
				t.Errorf("%s: took %s, want %s at most", name, took, c.took)
			}
			silent := c.node + "'s agent stopped answering (nothing came back within 1"
			for i, got := range run.Matrix.Cells {
				want := healthy.Matrix.Cells[i]
				switch {
				case got.To == c.node:
					if got.State != CellUnknown || got.Cause != "moved" || !strings.HasPrefix(got.Reason, silent) || !strings.HasSuffix(got.Reason, cantVouch) {
						t.Errorf("%s: %s to %s is %s %q (%s)", name, got.From, got.To, got.State, got.Cause, got.Reason)
					}
				case got.State == want.State:
				case got.From != c.node:
					t.Errorf("%s: a cell between two others, %s to %s, is %s %q (%s), want %s", name, got.From, got.To, got.State, got.Cause, got.Reason, want.State)
				case got.State != CellUnknown || got.Cause != "probe-error" || !strings.HasPrefix(got.Reason, silent):
					t.Errorf("%s: %s to %s is %s %q (%s)", name, got.From, got.To, got.State, got.Cause, got.Reason)
				}
			}
		})
	}
}

// Several silent nodes cost the run one limit between them, not one each: all
// are asked for their listeners at once, and all their sessions end at once.
func TestSeveralSilentNodes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		silent := []string{"n03", "n07", "n11"}
		s, cells := bigLab()
		s.stops = func(node, op string) bool { return op == agent.OpListeners && slices.Contains(silent, node) }
		cfg := s.config(cells...)
		run, took := timed(t, cfg, plannedTest("allow", "n01>n02:80", suite.Allow))
		if want := answerWait + 5*time.Second; took != want {
			t.Errorf("took %s, want %s", took, want)
		}
		// Asked after the tests, they're silent for every cell.
		for _, c := range run.Matrix.Cells {
			want := ""
			switch {
			case slices.Contains(silent, c.To):
				want = "moved"
			case slices.Contains(silent, c.From):
				want = "probe-error"
			}
			if c.Cause != want || (want == "") != (c.State == CellOpen || c.State == CellClosed) {
				t.Errorf("%s to %s is %s %q (%s), want %q", c.From, c.To, c.State, c.Cause, c.Reason, want)
			}
		}
		if run.Exit != 0 {
			t.Errorf("exit %d", run.Exit)
		}
	})
}

// A silent node costs the baseline checks its own paths, and they're never
// clean. Its stand-ins are the one thing it's asked for again, on a session of
// its own: closing them is worth a second try.
func TestASilentNodeInTheBaselineChecks(t *testing.T) {
	p := loadTemplate(t, "startup", withoutIPSet)
	for name, c := range map[string]struct {
		stop    func(*packRun)
		standIn [2]string // cause and reason of a path to one of its stand-ins
		others  string    // what its silence is put down to
		took    time.Duration
	}{
		"before they open their listeners": {func(r *packRun) { r.cfg.afterMatrix = func() { r.lab.stop("db") } },
			[2]string{"no-stand-in", "tailsuite couldn't open its own listener there: " + noAnswerBack}, noAnswerBack, 25 * time.Second},
		"once they have": {func(r *packRun) { r.cfg.BaselineStarts = func(int, time.Duration) { r.lab.stop("db") } },
			[2]string{"moved", noProbeBack + cantVouch}, noProbeBack, 28 * time.Second},
	} {
		synctest.Test(t, func(t *testing.T) {
			r := newPackRun(t, p, headscale.Name, suite.Options{}, startupPaths)
			c.stop(r)
			start := time.Now()
			run := r.run(t)
			if took := time.Since(start); took != c.took {
				t.Errorf("%s: took %s, want %s", name, took, c.took)
			}
			admin := checkOf(t, run, "admin-ports")
			if admin.Result != BaselineUnknown || run.Exit != 0 {
				t.Errorf("%s: %s, exit %d %+v", name, admin.Result, run.Exit, run.Summary)
			}
			for _, got := range admin.Paths {
				want := [3]string{string(CellClosed)}
				switch {
				case got.To == "db" && got.StandIn:
					want = [3]string{string(CellUnknown), c.standIn[0], c.standIn[1]}
				case got.To == "db":
					want = [3]string{string(CellUnknown), "moved", c.others + cantVouch}
				case got.From == "db":
					want = [3]string{string(CellUnknown), "probe-error", c.others}
				case got.State == CellOpen: // startup lets some through
					want[0] = string(CellOpen)
				}
				if is := [3]string{string(got.State), got.Cause, got.Reason}; is != want {
					t.Errorf("%s: %s to %s:%d is %q, want %q", name, got.From, got.To, got.Port, is, want)
				}
			}
			for _, cell := range run.Matrix.Cells {
				if cell.State != CellOpen && cell.State != CellClosed {
					t.Errorf("%s: the matrix's own %s to %s:%d is %s (%s)", name, cell.From, cell.To, cell.Port, cell.State, cell.Reason)
				}
			}
			// The others' stand-ins are closed again.
			for _, node := range r.lab.nodes {
				if sets := r.lab.sets[node]; node != "db" && !reflect.DeepEqual(sets[0], sets[len(sets)-1]) {
					t.Errorf("%s: %s is left listening on %+v", name, node, sets[len(sets)-1])
				}
			}
		})
	}
}

// Once everything has been checked, a node that goes silent changes nothing
// but how long its session takes to end. With the baseline checks, see
// TestSilentWhenItsStandInsAreClosed.
func TestSilentOnlyAtTheEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		do := func(silent bool) (*Run, time.Duration) {
			s := smallLab()
			cfg := s.config(path("db>server:80"), path("laptop>db:5432"), path("server>db:5432"))
			asked := 0
			cfg.Holds = func(context.Context) error { // the last thing asked, after the matrix
				if asked++; asked == 2 && silent {
					s.stop("db")
				}
				return nil
			}
			return timed(t, cfg, plannedTest("allow", "server>db:5432", suite.Allow), plannedTest("deny", "laptop>db:5432", suite.Deny))
		}
		healthy, took := do(false)
		if healthy.Summary.Pass != 2 || healthy.Matrix.Summary.Closed != 2 || took != 0 {
			t.Fatalf("a healthy run: %+v %+v in %s", healthy.Summary, *healthy.Matrix.Summary, took)
		}
		run, took := do(true)
		if diffs := Compare(healthy, run); diffs != nil {
			t.Errorf("%v", diffs)
		}
		if took != 5*time.Second {
			t.Errorf("took %s, want 5s", took)
		}
	})
}

// A node that goes silent when its stand-ins are to be closed, the last thing
// it's asked, is still tried on a new session. When only its first session
// went silent, that closes them: on up's lab they'd outlive the run.
func TestSilentWhenItsStandInsAreClosed(t *testing.T) {
	p := loadTemplate(t, "startup", withoutIPSet)
	closing := func() func(string, string) bool { return nth("db", agent.OpSetListeners, 3) } // after declaring its own, and opening them
	synctest.Test(t, func(t *testing.T) {
		do := func(script func(*scripted)) (*scripted, *Run, time.Duration) {
			r := newPackRun(t, p, headscale.Name, suite.Options{}, startupPaths)
			script(r.lab)
			start := time.Now()
			run := r.run(t)
			return r.lab, run, time.Since(start)
		}
		_, healthy, took := do(func(*scripted) {})
		if took != 0 {
			t.Fatalf("a healthy run took %s", took)
		}
		for name, c := range map[string]struct {
			script func(*scripted)
			closed bool
			took   time.Duration
		}{
			"its session alone": {func(s *scripted) { s.stalls = closing() }, true, 10 * time.Second},
			"all of it":         {func(s *scripted) { s.stops = closing() }, false, 15 * time.Second},
		} {
			lab, run, took := do(c.script)
			if diffs := Compare(healthy, run); diffs != nil {
				t.Errorf("%s: %v", name, diffs)
			}
			if took != c.took {
				t.Errorf("%s: took %s, want %s", name, took, c.took)
			}
			if n := lab.opened["db"]; n != 2 {
				t.Errorf("%s: %d sessions, want 2", name, n)
			}
			sets := lab.sets["db"]
			if closed := reflect.DeepEqual(sets[0], sets[len(sets)-1]); len(sets) < 2 || closed != c.closed {
				t.Errorf("%s: db was told to listen on %+v", name, sets)
			}
		}
	})
}

// A session that's lost fails what needed it at once, as it always has, and
// nothing calls that silence.
func TestALostSessionIsNoticedAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := smallLab()
		s.loses = nth("db", agent.OpProbe, 1)
		cfg := s.config(path("db>laptop:22"), path("db>server:80"), path("laptop>server:80"), path("server>db:5432"))
		run, took := timed(t, cfg, plannedTest("from it", "db>server:80", suite.Deny), plannedTest("to it", "server>db:5432", suite.Allow),
			plannedTest("others", "laptop>server:80", suite.Allow))
		if took != 0 {
			t.Errorf("took %s", took)
		}
		const lost = "lost the session with db's agent, so its listeners can't be vouched for: agent session closed"
		from, to := run.Tests[0].Pairs[0], run.Tests[1].Pairs[0]
		if from.Result != Unknown || from.Halves[0].Cause != "probe-error" || from.Halves[0].Reason != "agent session closed" {
			t.Errorf("from it: %+v", from)
		}
		if to.Result != Unknown || to.Cause != "moved" || to.Reason != lost {
			t.Errorf("to it: %+v", to)
		}
		if run.Tests[2].Result != Pass {
			t.Errorf("between two others: %+v", run.Tests[2])
		}
		var got []string
		for _, c := range run.Matrix.Cells {
			got = append(got, strings.TrimSpace(string(c.State)+" "+c.Cause))
		}
		if want := []string{"UNKNOWN probe-error", "UNKNOWN probe-error", "open", "UNKNOWN moved"}; !slices.Equal(got, want) {
			t.Errorf("cells %q, want %q", got, want)
		}
		if r := run.Matrix.Cells[3].Reason; r != lost {
			t.Errorf("%q", r)
		}
	})
}

// A node whose filter can't be read costs its blocked paths, and two reads at
// most, however many paths lead to it.
func TestAFilterNobodyCanRead(t *testing.T) {
	for name, c := range map[string]struct {
		reading func(context.Context) error
		reads   int
	}{
		"it never comes": {func(ctx context.Context) error {
			<-ctx.Done()
			return fmt.Errorf("exec in node n07: %w", ctx.Err())
		}, 1},
		"the node gives up": {func(context.Context) error { time.Sleep(5 * time.Second); return errScripted }, 2},
	} {
		synctest.Test(t, func(t *testing.T) {
			s, cells := bigLab()
			s.reading = func(ctx context.Context, node string) error {
				if node != "n07" {
					return nil
				}
				return c.reading(ctx)
			}
			run, took := timed(t, s.config(cells...), plannedTest("deny", "n03>n07:80", suite.Deny), plannedTest("allow", "n06>n07:80", suite.Allow))
			if took != 10*time.Second {
				t.Errorf("%s: took %s, want 10s", name, took)
			}
			if n := s.count("filter n07"); n != c.reads {
				t.Errorf("%s: read %d times, want %d", name, n, c.reads)
			}
			if deny, allow := run.Tests[0], run.Tests[1]; deny.Result != Unknown || deny.Pairs[0].Halves[0].Cause != "filter-unreadable" || allow.Result != Pass {
				t.Errorf("%s: the deny %+v, the allow %+v", name, deny, allow)
			}
			for _, got := range run.Matrix.Cells {
				want := CellClosed
				if slices.Contains(s.open, fmt.Sprintf("%s>%s:80", got.From, got.To)) {
					want = CellOpen
				} else if got.To == "n07" {
					want = CellUnknown
				}
				if got.State != want || want == CellUnknown && (got.Cause != "filter-unreadable" ||
					got.Reason != "blocked, but the target's compiled filter couldn't be read, so the block may not be the policy's") {
					t.Errorf("%s: %s to %s is %s %q (%s), want %s", name, got.From, got.To, got.State, got.Cause, got.Reason, want)
				}
			}
		})
	}
}

// A check of the policy after the tests that never ends proves nothing, and
// doesn't say that anybody replaced the policy.
func TestThePolicyCheckAfterTheTestsNeverEnds(t *testing.T) {
	const why = "the check that the lab still holds this run's policy didn't finish in 1m0s, so nothing read on it can be vouched for"
	p := loadTemplate(t, "wide-open", nil)
	synctest.Test(t, func(t *testing.T) {
		r := newPackRun(t, p, headscale.Name, suite.Options{}, everything)
		r.cfg.Holds = func(ctx context.Context) error { <-ctx.Done(); return fmt.Errorf("headscale: %w", ctx.Err()) }
		probes := 0
		r.cfg.afterTests = func() { probes = r.lab.count("probe") }
		start := time.Now()
		run := r.run(t)
		if took := time.Since(start); took != time.Minute {
			t.Errorf("took %s", took)
		}
		if n := r.lab.count("probe") - probes; probes == 0 || n != 0 {
			t.Errorf("%d probes in the tests, and %d after a check that never ended", probes, n)
		}
		if run.Exit != 2 || run.Summary.Pass+run.Summary.Fail != 0 || run.Summary.Unknown == 0 {
			t.Errorf("exit %d %+v", run.Exit, run.Summary)
		}
		for _, tr := range run.Tests {
			if tr.Result != Unknown || tr.Cause != "unproved" || tr.Reason != why {
				t.Errorf("%s: %s %q (%s)", tr.Name, tr.Result, tr.Cause, tr.Reason)
			}
		}
		for _, c := range run.Matrix.Cells {
			if c.State != CellUnknown || c.Cause != "unproved" || c.Reason != why {
				t.Errorf("%s to %s:%d: %s %q (%s)", c.From, c.To, c.Port, c.State, c.Cause, c.Reason)
			}
		}
		for _, c := range checkOf(t, run, "admin-ports").Paths {
			if c.State != CellUnknown || c.Cause != "unproved" || c.Reason != why {
				t.Errorf("%s to %s:%d: %s %q (%s)", c.From, c.To, c.Port, c.State, c.Cause, c.Reason)
			}
		}
	})
}

// Only a node's own limit counts against it. A question the matrix's time cut
// short is put again by the baseline checks, to the agent and to tailscaled.
func TestNobodyIsBlamedForAPhasesEnd(t *testing.T) {
	p := loadTemplate(t, "startup", withoutIPSet)
	synctest.Test(t, func(t *testing.T) {
		r := newPackRun(t, p, headscale.Name, suite.Options{}, startupPaths)
		var inMatrix atomic.Bool
		r.cfg.afterTests = func() { inMatrix.Store(true) }
		r.cfg.afterMatrix = func() { inMatrix.Store(false) }
		r.cfg.matrixTimeout = 2 * time.Second
		r.lab.slow = func(node, op string) time.Duration {
			if inMatrix.Load() && node == "db" && op == agent.OpProbe {
				return 4 * time.Second
			}
			return 0
		}
		r.lab.reading = func(ctx context.Context, _ string) error {
			if !inMatrix.Load() {
				return nil
			}
			<-ctx.Done()
			return ctx.Err()
		}
		r.planned = nil // the tests would have read some of the filters
		run := r.run(t)
		late := 0
		for _, c := range run.Matrix.Cells {
			if c.Cause == "out-of-time" {
				late++
			} else if c.State != CellOpen {
				t.Errorf("%s to %s:%d is %s %q (%s)", c.From, c.To, c.Port, c.State, c.Cause, c.Reason)
			}
		}
		if late == 0 {
			t.Fatal("no cell ran out of time")
		}
		if admin := checkOf(t, run, "admin-ports"); admin.Summary.Unknown != 0 {
			t.Errorf("the baseline checks after it: %+v, %q (%s)", *admin.Summary, admin.Cause, admin.Reason)
		}
	})
}

// A node that missed a limit isn't asked again, whoever asks and whatever for,
// and everyone hears the same reason.
func TestASilentNodeIsAskedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &runner{missed: map[string]error{}}
		asked := 0
		never := func(ctx context.Context) error { asked++; <-ctx.Done(); return ctx.Err() }
		first := r.ask(t.Context(), agentOf("db"), 13*time.Second, never)
		again := r.ask(t.Context(), agentOf("db"), 10*time.Second, never)
		if first == nil || first.Error() != noProbeBack || again != first || asked != 1 { //nolint:errorlint // the very same error, not one like it
			t.Errorf("asked %d times: %v, then %v", asked, first, again)
		}
		// Somebody else, and a real failure, are still asked.
		if err := r.ask(t.Context(), tailscaledOf("db"), time.Second, func(context.Context) error { return errScripted }); err != errScripted { //nolint:errorlint // passed on as it is
			t.Errorf("a failure: %v", err)
		}
		if err := r.ask(t.Context(), tailscaledOf("db"), time.Second, func(context.Context) error { return nil }); err != nil {
			t.Errorf("after a failure: %v", err)
		}
		// The caller's own end counts against nobody.
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := r.ask(ctx, agentOf("server"), 10*time.Second, never); err != context.DeadlineExceeded || r.missed[agentOf("server")] != nil { //nolint:errorlint // passed on as it is
			t.Errorf("the caller's own end: %v, %v", err, r.missed)
		}
	})
}
