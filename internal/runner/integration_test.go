//go:build integration

package runner

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// A real headscale lab, running the synthetic startup project's suite:
//
//	go test -tags integration ./internal/runner/

var agentBinary []byte

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "tailsuite-agent-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	out := filepath.Join(dir, "tailsuite-agent")
	build := exec.Command("go", "build", "-trimpath", "-o", out, "github.com/bulkhead-labs/tailsuite/cmd/tailsuite-agent") //nolint:gosec,noctx // G204: out is this test's own temporary file; the build has no deadline to honour
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "building the agent:", err)
		os.Exit(1)
	}
	agentBinary, err = os.ReadFile(out)
	_ = os.RemoveAll(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

type fixture struct {
	sb      *docker.Sandbox
	lab     engine.Lab
	project *project.Project
	plan    engine.LabPlan // what the lab was started with
	planned func() []suite.Planned
	matrix  func() *suite.Matrix
}

// startLab brings up the startup project's lab, and startProject any
// other's.
func startLab(t *testing.T, extra ...suite.Test) *fixture {
	t.Helper()
	return startProject(t, "../suite/testdata/startup", extra...)
}

func startProject(t *testing.T, dir string, extra ...suite.Test) *fixture {
	t.Helper()
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return startLabFor(t, p, extra...)
}

func startLabFor(t *testing.T, p *project.Project, extra ...suite.Test) *fixture {
	t.Helper()
	ctx := context.Background()
	low, err := headscale.Lower(p.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := docker.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), sandbox.TeardownTimeout)
		defer cancel()
		if err := sb.Teardown(ctx); err != nil {
			t.Errorf("teardown: %v", err)
		}
		_ = sb.Close()
	})
	e := headscale.New(headscale.Config{Sandbox: sb, Agent: agentBinary})
	plan := engine.PlanEveryDevice(p.Tailnet)
	// No command builds an exit node yet, so a test asks for it itself.
	if exits := p.Lab.ExitNodes(); len(exits) > 0 {
		cli, err := docker.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		taken, err := docker.Ranges(ctx, cli)
		_ = cli.Close()
		if err != nil {
			t.Fatal(err)
		}
		in, err := engine.PlanStandIn(exits[0], plan, taken)
		if err != nil {
			t.Fatal(err)
		}
		plan.Internet = &in
	}
	lab, err := e.Start(ctx, plan, low)
	if err != nil {
		t.Fatal(err)
	}
	planned := func() []suite.Planned {
		tests, err := suite.ReadDir(p.Dir)
		if err != nil {
			t.Fatal(err)
		}
		tests = append(append(tests, extra...), suite.PolicyTests(p.Tailnet.Policy)...)
		pl, err := suite.Build(p, tests, e.Capabilities(), low)
		if err != nil {
			t.Fatal(err)
		}
		return pl
	}
	matrix := func() *suite.Matrix { return suite.BuildMatrix(p, e.Capabilities(), low, suite.Options{}) }
	return &fixture{sb: sb, lab: lab, project: p, plan: plan, planned: planned, matrix: matrix}
}

func (f *fixture) config() Config {
	o, _ := suite.Resolve(f.project.Lab, suite.Options{})
	return Config{Sandbox: f.sb, Lab: f.lab, Engine: headscale.Name, Version: "headscale " + headscale.HeadscaleVersion, Project: f.project, Options: o}
}

func test(t *testing.T, run *Run, name string) TestResult {
	t.Helper()
	i := slices.IndexFunc(run.Tests, func(r TestResult) bool { return r.Name == name })
	if i < 0 {
		t.Fatalf("no result for %q", name)
	}
	return run.Tests[i]
}

func pair(t *testing.T, tr TestResult, from string) PairResult {
	t.Helper()
	i := slices.IndexFunc(tr.Pairs, func(p PairResult) bool { return p.From == from })
	if i < 0 {
		t.Fatalf("%s: no pair from %s", tr.Name, from)
	}
	return tr.Pairs[i]
}

func TestTheStartupSuite(t *testing.T) {
	wrong := suite.Test{Name: "the laptop reaches the database (wrongly expected)", From: "laptop", To: "db", Port: 5432, Expect: suite.Allow, Source: suite.SourceTests, Where: "test", Protocols: []string{"tcp"}}
	f := startLab(t, wrong)
	cfg := f.config()
	var mu sync.Mutex
	var progress [][2]int
	cfg.Progress = func(done, total int) {
		mu.Lock()
		progress = append(progress, [2]int{done, total})
		mu.Unlock()
	}
	run, err := Execute(context.Background(), cfg, f.planned())
	if err != nil {
		t.Fatal(err)
	}
	// Progress starts at (0, total) once listeners are declared, never goes
	// backwards, and reaches the total, once per pair.
	mu.Lock()
	if len(progress) < 2 || progress[0][0] != 0 || progress[0][1] != len(progress)-1 {
		t.Fatalf("progress calls = %v", progress)
	}
	total := progress[0][1]
	for i, p := range progress {
		if p[1] != total || p[0] != i {
			t.Errorf("progress[%d] = %v, want [%d %d]", i, p, i, total)
		}
	}
	if last := progress[len(progress)-1]; last[0] != total {
		t.Errorf("progress ended at %v, want done %d", last, total)
	}
	if total == 0 {
		t.Error("progress total is 0 on a suite with pairs")
	}
	mu.Unlock()

	// An allow, proven: Alice's laptop reaches the server over HTTP.
	e := test(t, run, "engineers reach the web tier")
	if p := pair(t, e, "laptop"); p.Result != Pass || p.Probe != "http" {
		t.Errorf("laptop: %+v", p)
	}
	// Bob's laptop could be touched by the rule headscale's copy leaves
	// out, so it's REFUSED, and so is the test: never a pass.
	if p := pair(t, e, "bobs-laptop"); p.Result != Refused {
		t.Errorf("bobs-laptop: %+v", p)
	}
	if e.Result != Refused {
		t.Errorf("test: %s", e.Result)
	}

	// A deny with no path at all: no route, and the positive control
	// (the server, which the database's filter admits) shows db alive.
	d := test(t, run, "laptops can't reach the database")
	if d.Result != Pass {
		t.Fatalf("%+v", d)
	}
	h := d.Pairs[0].Halves[0]
	if h.Saw != sawBlocked || h.Control == nil || !h.Control.Alive || h.Control.From != "server" {
		t.Errorf("deny half %+v control %+v", h, h.Control)
	}

	// A deny between peers: dropped. Nothing may reach the admin port,
	// so the control comes from the server itself.
	a := pair(t, test(t, run, "the web tier's admin port is closed to engineers"), "laptop")
	if a.Result != Pass || a.Halves[0].Outcome.Outcome != agent.Timeout || a.Halves[0].Control.From != "server" {
		t.Errorf("admin port: %+v %+v", a, a.Halves[0].Control)
	}

	if r := test(t, run, "the web tier reaches the database"); r.Result != Pass {
		t.Errorf("%+v", r)
	}
	if r := test(t, run, wrong.Name); r.Result != Fail {
		t.Errorf("a wrong expectation: %+v", r)
	}

	// The policy's own tests: an accept passes on TCP alone (either half);
	// a deny with an omitted proto is UNKNOWN, because nothing listens on
	// db over UDP here; one naming no lab device is UNKNOWN.
	if r := test(t, run, "policy tests[0]: alice@example.com → tag:prod:80"); r.Result != Pass {
		t.Errorf("%+v", r)
	}
	if r := test(t, run, "policy tests[0]: alice@example.com → tag:db:5432"); r.Result != Unknown || halfOf(t, r, "tcp").Saw != sawBlocked || halfOf(t, r, "udp").Cause != "no-listener" {
		t.Errorf("%+v", r)
	}
	if r := test(t, run, "policy tests[1]: carol@example.com → tag:prod:80"); r.Result != Unknown {
		t.Errorf("%+v", r)
	}
	if run.Exit != 1 || run.Summary.Fail != 1 {
		t.Errorf("exit %d, %+v", run.Exit, run.Summary)
	}
}

// A dead service never reads as a deny (0001). db's port answers every
// connection with a reset, its own included, while its listener stays
// declared: the laptop's probe is still blocked (no route), but the
// positive control can't show db alive, so the deny isn't proven.
func TestADeadServiceIsNeverADeny(t *testing.T) {
	f := startLab(t)
	db := node(t, f, "db")
	var out strings.Builder
	code, err := f.sb.Exec(context.Background(), db.Sandbox, sandbox.ExecSpec{
		Cmd:    []string{"iptables", "-I", "INPUT", "-p", "tcp", "--dport", "5432", "-j", "REJECT", "--reject-with", "tcp-reset"},
		Stdout: &out, Stderr: &out,
	})
	if err != nil || code != 0 {
		t.Fatalf("iptables: %d %v %s", code, err, out.String())
	}
	run, err := Execute(context.Background(), f.config(), f.planned())
	if err != nil {
		t.Fatal(err)
	}
	d := test(t, run, "laptops can't reach the database")
	if d.Result != Unknown || !strings.Contains(d.Reason, "positive control") {
		t.Errorf("%+v", d)
	}
	if c := d.Pairs[0].Halves[0].Control; c == nil || c.Alive {
		t.Errorf("control %+v", c)
	}
	// An allow to it is UNKNOWN too: refused isn't the lab's deny.
	if r := test(t, run, "the web tier reaches the database"); r.Result != Unknown || !strings.Contains(r.Reason, "refused") {
		t.Errorf("an allow to a dead service: %+v", r)
	}
}

// Listeners another process changes during a run make what they served
// UNKNOWN (0020): here db's are closed once they're declared.
func TestChangedListenersAreUnknown(t *testing.T) {
	f := startLab(t)
	cfg := f.config()
	db := node(t, f, "db")
	cfg.afterDeclare = func() {
		s, err := control.Start(context.Background(), f.sb, db.Sandbox)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = s.Close() }()
		if _, _, err := s.SetListeners(context.Background(), []agent.Listener{}); err != nil {
			t.Error(err)
		}
	}
	run, err := Execute(context.Background(), cfg, f.planned())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"laptops can't reach the database", "the web tier reaches the database"} {
		if r := test(t, run, name); r.Result != Unknown || !strings.Contains(r.Reason, "listeners changed") {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// The server's weren't touched.
	if r := pair(t, test(t, run, "engineers reach the web tier"), "laptop"); r.Result != Pass {
		t.Errorf("%+v", r)
	}
}

// A node whose agent stops answering never holds the run, and costs nobody
// else a result (0061). db's agent is stopped by a signal once the listeners
// are declared: its kernel still takes connections and its sessions stay open,
// as on a node that hangs.
func TestAStoppedAgentIsUnknown(t *testing.T) {
	f := startLab(t)
	cfg := f.config()
	cfg.Matrix = f.matrix()
	cfg.afterDeclare = func() { f.sh(t, "db", "pkill -STOP -f '^/opt/tailsuite/tailsuite-agent run '") }
	// Only a run that would never end gets this far.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	start := time.Now()
	run, err := Execute(ctx, cfg, f.planned())
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	t.Logf("the run took %s", took.Round(time.Second))
	if ctx.Err() != nil || took > time.Minute {
		t.Error("it didn't end by itself in good time")
	}
	const silent = "db's agent stopped answering (nothing came back within "
	for _, name := range []string{"laptops can't reach the database", "the web tier reaches the database"} {
		if r := test(t, run, name); r.Result != Unknown || r.Pairs[0].Cause != "moved" || !strings.Contains(r.Reason, silent) {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if p := pair(t, test(t, run, "engineers reach the web tier"), "laptop"); p.Result != Pass {
		t.Errorf("laptop to server:80: %+v", p)
	}
	if p := pair(t, test(t, run, "the web tier's admin port is closed to engineers"), "laptop"); p.Result != Pass {
		t.Errorf("laptop to server:9000: %+v", p)
	}
	for _, c := range run.Matrix.Cells {
		is, want := string(c.State)+" "+c.Cause, ""
		switch p := fmt.Sprintf("%s>%s:%d", c.From, c.To, c.Port); {
		case c.From == "bobs-laptop" && c.To == "db":
			want = "REFUSED engine" // the engine's copy isn't exact for it, whatever db does
		case c.To == "db":
			want = "UNKNOWN moved"
		case c.From == "db":
			want = "UNKNOWN probe-error"
		case p == "laptop>server:80":
			want = "open "
		case p == "laptop>server:9000":
			want = "closed "
		default: // from bobs-laptop to the server
			continue
		}
		if is != want {
			t.Errorf("%s to %s:%d is %s (%s), want %s", c.From, c.To, c.Port, is, c.Reason, want)
		}
	}
	if run.Exit != 0 || run.Summary.Fail != 0 {
		t.Errorf("exit %d %+v", run.Exit, run.Summary)
	}
}

func node(t *testing.T, f *fixture, name string) engine.Node {
	t.Helper()
	for _, n := range f.lab.Nodes() {
		if n.Name == name {
			return n
		}
	}
	t.Fatalf("no node %s", name)
	return engine.Node{}
}

// The startup project's matrix, on a real lab: nine paths, three open.
func TestTheStartupMatrix(t *testing.T) {
	f := startLab(t)
	cfg := f.config()
	cfg.Matrix = f.matrix()
	cfg.Holds = f.lab.(*headscale.Lab).StillHolds
	run, err := Execute(context.Background(), cfg, f.planned())
	if err != nil {
		t.Fatal(err)
	}
	// saw is how the traffic ended. A cell with a control was blocked: with
	// no route when the policy gives the two devices no path at all, and
	// with a drop when it gives them another.
	want := map[string]struct {
		state   CellState
		saw     string
		control string
	}{
		"laptop>server:80":        {CellOpen, answered, ""},
		"bobs-laptop>server:80":   {CellOpen, answered, ""},
		"server>db:5432":          {CellOpen, answered, ""},
		"laptop>db:5432":          {CellClosed, noRoute, "server"},
		"db>server:80":            {CellClosed, dropped, "bobs-laptop"},
		"laptop>server:9000":      {CellClosed, dropped, "server"}, // nobody may reach it, so the server itself
		"db>server:9000":          {CellClosed, dropped, "server"},
		"bobs-laptop>db:5432":     {CellRefused, noRoute, ""},
		"bobs-laptop>server:9000": {CellRefused, dropped, ""},
	}
	if len(run.Matrix.Cells) != len(want) {
		t.Errorf("%d cells, want %d", len(run.Matrix.Cells), len(want))
	}
	for p, w := range want {
		c := cellAt(t, run, p)
		if c.State != w.state {
			t.Errorf("%s is %s (%s %s), want %s", p, c.State, c.Cause, c.Reason, w.state)
			continue
		}
		saw := ended(c.Outcome)
		if saw != w.saw || (saw == answered && c.Outcome.Peer != c.To) {
			t.Errorf("%s saw %s (%+v), want %s", p, saw, c.Outcome, w.saw)
		}
		if w.control == "" {
			if c.Control != nil {
				t.Errorf("%s is %s with the control %+v", p, c.State, c.Control)
			}
		} else if c.Control == nil || !c.Control.Alive || c.Control.From != w.control || c.Control.Outcome == nil || c.Control.Outcome.Peer != c.To {
			t.Errorf("%s's control: %+v, want %s, answered by %s", p, c.Control, w.control, c.To)
		}
		if w.state == CellRefused && (c.Cause != "engine" || len(c.Refusals) != 1 || c.Refusals[0].Rule != "/grants/2") {
			t.Errorf("%s is refused for %q %+v, want the IP set's rule", p, c.Cause, c.Refusals)
		}
	}
	if want := (MatrixSummary{Open: 3, Closed: 4, Refused: 2}); *run.Matrix.Summary != want {
		t.Errorf("summary %+v, want %+v", *run.Matrix.Summary, want)
	}

	// The same tests on the same lab with no matrix: the same results.
	cfg.Matrix = nil
	without, err := Execute(context.Background(), cfg, f.planned())
	if err != nil {
		t.Fatal(err)
	}
	run.Matrix, run.Headline = nil, nil // the headline is the matrix's, summed up
	if diffs := Compare(without, run); diffs != nil || run.Exit != 0 {
		t.Errorf("the matrix changed the tests' run (exit %d): %q", run.Exit, diffs)
	}
}

// With no test before it to bring the tunnels up, the matrix still proves
// both directions between two devices on a lab that has just started (#155).
func TestMatrixAloneProvesBothDirections(t *testing.T) {
	f := startLabFor(t, loadTemplate(t, "wide-open", nil))
	cfg := f.config()
	cfg.Matrix = f.matrix()
	run, err := Execute(context.Background(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range run.Matrix.Cells {
		if c.State != CellOpen {
			t.Errorf("%s to %s:%d is %s (%s %s), and the policy allows all", c.From, c.To, c.Port, c.State, c.Cause, c.Reason)
		}
	}
	if want := (MatrixSummary{Open: 9}); *run.Matrix.Summary != want {
		t.Errorf("summary %+v, want %+v", *run.Matrix.Summary, want)
	}
}

// The first run on a lab that has just started proves both directions between
// two devices with its tests alone, over each protocol (#155). Eight probes
// start at once, and a policy that allows all leaves no reason for any of them
// to be UNKNOWN but a tunnel both ends started.
func TestFirstRunProvesBothDirections(t *testing.T) {
	dir := protocolsUnder(t, `"*"`)
	if err := os.RemoveAll(filepath.Join(dir, "tests")); err != nil { // the project's own expect another policy
		t.Fatal(err)
	}
	var tests []suite.Test
	for _, w := range [][3]string{
		{"dns", "db", "tcp"}, {"db", "dns", "tcp"}, {"dns", "db", "udp"}, {"db", "dns", "udp"},
		{"laptop", "dns", "icmp"}, {"dns", "laptop", "icmp"}, {"laptop", "db", "icmp"}, {"db", "laptop", "icmp"},
	} {
		from, to, proto := w[0], w[1], w[2]
		tc := suite.Test{Name: from + " to " + to + " over " + proto, From: from, To: to, Probe: proto, Expect: suite.Allow,
			Source: suite.SourceTests, Where: "test", Protocols: []string{proto}}
		if proto != "icmp" {
			tc.Port = map[string]int{"dns": 53, "db": 5432}[to]
		}
		tests = append(tests, tc)
	}
	f := startProject(t, dir, tests...)
	run := f.run(t, f.config(), f.planned())
	for _, tr := range run.Tests {
		if tr.Result != Pass {
			t.Errorf("%s is %s (%s), and the policy allows all", tr.Name, tr.Result, tr.Reason)
		}
	}
	if want := (Summary{Pass: 8}); run.Summary != want {
		t.Errorf("summary %+v, want %+v", run.Summary, want)
	}
}

// A dead service never reads as closed (0001), as in
// TestADeadServiceIsNeverADeny: db resets every connection to 5432, its
// own included, while its listener stays declared.
func TestMatrixDeadServiceIsNeverClosed(t *testing.T) {
	f := startLab(t)
	var out strings.Builder
	code, err := f.sb.Exec(context.Background(), node(t, f, "db").Sandbox, sandbox.ExecSpec{
		Cmd:    []string{"iptables", "-I", "INPUT", "-p", "tcp", "--dport", "5432", "-j", "REJECT", "--reject-with", "tcp-reset"},
		Stdout: &out, Stderr: &out,
	})
	if err != nil || code != 0 {
		t.Fatalf("iptables: %d %v %s", code, err, out.String())
	}
	cfg := f.config()
	cfg.Matrix = f.matrix()
	run, err := Execute(context.Background(), cfg, f.planned())
	if err != nil {
		t.Fatal(err)
	}
	if c := cellAt(t, run, "laptop>db:5432"); c.State != CellUnknown || c.Cause != "control-dead" || c.Control == nil || c.Control.Alive {
		t.Errorf("laptop to a dead service: %+v control %+v", c, c.Control)
	}
	if c := cellAt(t, run, "server>db:5432"); c.State != CellUnknown || c.Cause != "target-refused" {
		t.Errorf("server to a dead service: %+v", c)
	}
	for _, c := range run.Matrix.Cells {
		if c.To == "db" && (c.State == CellClosed || c.State == CellOpen) {
			t.Errorf("%s to a dead service is %s", c.From, c.State)
		}
	}
	// The server's ports are as they were.
	if s := run.Matrix.Summary; s.Open != 2 || s.Closed != 3 || s.Unknown != 2 || s.Refused != 2 {
		t.Errorf("summary %+v", *s)
	}
}

// Listeners another process changes once the tests are done take back the
// cells to that node, and no test's result: here db's are closed.
func TestMatrixChangedListenersAreUnknown(t *testing.T) {
	f := startLab(t)
	cfg := f.config()
	cfg.Matrix = f.matrix()
	cfg.afterTests = func() {
		s, err := control.Start(context.Background(), f.sb, node(t, f, "db").Sandbox)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = s.Close() }()
		if _, _, err := s.SetListeners(context.Background(), []agent.Listener{}); err != nil {
			t.Error(err)
		}
	}
	run, err := Execute(context.Background(), cfg, f.planned())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"laptop>db:5432", "server>db:5432"} {
		if c := cellAt(t, run, p); c.State != CellUnknown || c.Cause != "moved" || !strings.Contains(c.Reason, "listeners changed") {
			t.Errorf("%s: %+v", p, c)
		}
	}
	if c := cellAt(t, run, "bobs-laptop>db:5432"); c.State != CellRefused {
		t.Errorf("bobs-laptop to db: %+v", c)
	}
	if c := cellAt(t, run, "laptop>server:80"); c.State != CellOpen {
		t.Errorf("the server's weren't touched: %+v", c)
	}
	for _, name := range []string{"laptops can't reach the database", "the web tier reaches the database"} {
		if r := test(t, run, name); r.Result != Pass {
			t.Errorf("a test that was done before: %+v", r)
		}
	}
	if run.Exit != 0 {
		t.Errorf("exit %d", run.Exit)
	}
}

// A policy another process applies once the tests are done takes back every
// open and closed cell, and no test's result. This one allows everything,
// so the cells would otherwise show paths the project's policy doesn't
// have.
func TestMatrixReplacedPolicyProvesNothing(t *testing.T) {
	f := startLab(t)
	cfg := f.config()
	cfg.Matrix = f.matrix()
	cfg.Holds = f.lab.(*headscale.Lab).StillHolds
	cfg.afterTests = func() {
		sb, err := docker.Attach(context.Background(), f.sb.RunID())
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = sb.Close() }()
		other, err := headscale.New(headscale.Config{Sandbox: sb}).Attach(context.Background(), sb.Nodes(), engine.PlanEveryDevice(f.project.Tailnet))
		if err != nil {
			t.Error(err)
			return
		}
		if _, err := other.Apply(context.Background(), []byte(`{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`)); err != nil {
			t.Error(err)
		}
	}
	run, err := Execute(context.Background(), cfg, f.planned())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range run.Matrix.Cells {
		switch {
		case c.From == "bobs-laptop":
			if c.State != CellRefused {
				t.Errorf("%s to %s:%d: %+v", c.From, c.To, c.Port, c)
			}
		case c.State != CellUnknown || c.Cause != "unproved":
			t.Errorf("%s to %s:%d: %+v", c.From, c.To, c.Port, c)
		}
	}
	if r := test(t, run, "laptops can't reach the database"); r.Result != Pass || run.Exit != 0 {
		t.Errorf("a test that was done before: %+v, exit %d", r, run.Exit)
	}
}

// pack is the baseline pack, planned for the fixture's project (0053).
func (f *fixture) pack(t *testing.T, planned []suite.Planned) *suite.Baseline {
	t.Helper()
	low, err := headscale.Lower(f.project.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	pack, _, err := suite.SelectAll(planned, suite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return suite.BuildBaseline(f.project, headscale.New(headscale.Config{}).Capabilities(), low, planned, pack)
}

// listeners are what a node's agent has open.
func listeners(t *testing.T, f *fixture, name string, set ...agent.Listener) []agent.Listener {
	t.Helper()
	s, err := control.Start(context.Background(), f.sb, node(t, f, name).Sandbox)
	if err != nil {
		t.Error(err)
		return nil
	}
	defer func() { _ = s.Close() }()
	if set != nil {
		if _, _, err := s.SetListeners(context.Background(), set); err != nil {
			t.Error(err)
		}
	}
	open, _, err := s.Listeners(context.Background())
	if err != nil {
		t.Error(err)
	}
	return open
}

// With no test or matrix before it to bring the tunnels up, the pack still
// proves every path of an allow-all policy open on a lab that has just
// started (#155).
func TestBaselineAloneProvesEveryPath(t *testing.T) {
	f := startLabFor(t, loadTemplate(t, "wide-open", nil))
	cfg := f.config()
	cfg.Baseline = f.pack(t, f.planned())
	run, err := Execute(context.Background(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	admin, wild := checkOf(t, run, "admin-ports"), checkOf(t, run, "wildcard-sources")
	for _, p := range admin.Paths {
		if p.State != CellOpen || p.Outcome == nil || p.Outcome.Peer != p.To {
			t.Errorf("%s to %s:%d is %s (%s %s), and the policy allows all", p.From, p.To, p.Port, p.State, p.Cause, p.Reason)
		}
	}
	if admin.Result != Finding || *admin.Summary != (PathSummary{Open: 84, Expected: 1}) || wild.Result != Finding || !wild.AllowAll {
		t.Errorf("%s %+v; %s, allow-all %v", admin.Result, *admin.Summary, wild.Result, wild.AllowAll)
	}
}

// Three runs of the pack on one lab whose policy opens one admin port, to a
// device that needs it: as it is, then with listeners another process
// changes, then with a stand-in that's dead.
func TestBaselineClean(t *testing.T) {
	f := startLabFor(t, loadTemplate(t, "startup", withoutIPSet))
	run := func(during func()) *Run {
		t.Helper()
		planned := f.planned()
		cfg := f.config()
		cfg.Baseline = f.pack(t, planned)
		cfg.BaselineStarts = func(int, time.Duration) { during() }
		run, err := Execute(context.Background(), cfg, planned)
		if err != nil {
			t.Fatal(err)
		}
		if got := listeners(t, f, "db"); !slices.Equal(got, []agent.Listener{{Proto: "tcp", Port: 5432}}) {
			t.Errorf("db listens on %+v after the run", got)
		}
		return run
	}

	c := checkOf(t, run(func() {
		// Each stand-in is on the tailnet address, and no other.
		addr, standIns := node(t, f, "db").IPv4.String(), 0
		for _, l := range listeners(t, f, "db") {
			if l.Port != 5432 {
				standIns++
				if l.Addr != addr {
					t.Errorf("a stand-in at %+v, want on %s", l, addr)
				}
			}
		}
		if standIns != 6 {
			t.Errorf("db has %d stand-ins, want 6", standIns)
		}
	}), "admin-ports")
	if c.Result != Clean || *c.Summary != (PathSummary{Open: 1, Expected: 1, Closed: 83}) {
		t.Errorf("%s %+v: %s", c.Result, *c.Summary, c.Reason)
	}
	for _, p := range c.Paths {
		if p.State == CellClosed && (p.Control == nil || !p.Control.Alive) {
			t.Errorf("%s to %s:%d is closed with no live control: %+v", p.From, p.To, p.Port, p.Control)
		}
	}

	// Another process's listeners, once the pack has opened its own.
	c = checkOf(t, run(func() { listeners(t, f, "db", []agent.Listener{{Proto: "tcp", Port: 5432}}...) }), "admin-ports")
	for _, p := range c.Paths {
		if p.To == "db" && (p.State != CellUnknown || p.Cause != "moved") || p.To != "db" && p.State != CellClosed {
			t.Errorf("changed listeners: %s to %s:%d is %s %q", p.From, p.To, p.Port, p.State, p.Cause)
		}
	}
	if c.Result != BaselineUnknown {
		t.Errorf("changed listeners: %s", c.Result)
	}

	// db resets every connection to 6379, its own included.
	var out strings.Builder
	code, err := f.sb.Exec(context.Background(), node(t, f, "db").Sandbox, sandbox.ExecSpec{
		Cmd:    []string{"iptables", "-I", "INPUT", "-p", "tcp", "--dport", "6379", "-j", "REJECT", "--reject-with", "tcp-reset"},
		Stdout: &out, Stderr: &out,
	})
	if err != nil || code != 0 {
		t.Fatalf("iptables: %d %v %s", code, err, out.String())
	}
	c = checkOf(t, run(func() {}), "admin-ports")
	for _, p := range c.Paths {
		if dead := p.To == "db" && p.Port == 6379; dead && (p.State != CellUnknown || p.Cause != "control-dead") || !dead && p.State == CellUnknown {
			t.Errorf("a dead stand-in: %s to %s:%d is %s %q", p.From, p.To, p.Port, p.State, p.Cause)
		}
	}
	if c.Result != BaselineUnknown {
		t.Errorf("a dead stand-in: %s", c.Result)
	}
}

// A path the policy may open is never reported closed because tailsuite
// can't tell whose device a rule names (#187, decision 0056). headscale takes
// each of these rules and opens nothing for it, so before 0056 the lab proved
// all four paths closed. Spelled plainly, the same rules open them.
func TestANameTheLabCantReadIsNeverClosed(t *testing.T) {
	const rules = `{
	"tagOwners": {"tag:prod": [], "tag:db": [], "tag:ctl": []},
	"groups": {"group:eng": [%q]},
	"grants": [
		{"src": [%q], "dst": ["tag:prod"], "ip": ["tcp:80"]},
		{"src": ["group:eng"], "dst": ["tag:db"], "ip": ["tcp:80"]},
		{"src": ["tag:ctl"], "dst": [%q], "ip": ["tcp:81"]},
		{"src": [%q], "dst": ["tag:ctl"], "ip": ["tcp:80"]},
		{"src": ["tag:db"], "dst": ["tag:ctl"], "ip": ["tcp:80"]},
	],
}`
	const alice = "alice@example.com"
	run := func(t *testing.T, login, policy string) *Run {
		t.Helper()
		dir := t.TempDir()
		for name, body := range map[string]string{
			"policy.hujson": policy,
			"lab.yaml": strings.ReplaceAll(`version: 1
devices:
  laptop: { user: "LOGIN", listen: [{ tcp: 81 }] }
  server: { os: linux, listen: [{ tcp: 80 }] }
  db: { os: linux, listen: [{ tcp: 80 }] }
  ctl: { os: linux, listen: [{ tcp: 80 }] }
users:
  "LOGIN": { roles: [owner] }
`, "LOGIN", login),
			"tofu/tailnet.auto.tfvars": `devices = {
  server = { tags = ["tag:prod"] }
  db     = { tags = ["tag:db"] }
  ctl    = { tags = ["tag:ctl"] }
}
`,
		} {
			at := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(at, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		f := startProject(t, dir)
		cfg := f.config()
		cfg.Matrix = f.matrix()
		out, err := Execute(context.Background(), cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	paths := map[string]string{ // each with its rule
		"laptop>server:80": "/grants/0", "laptop>db:80": "/grants/1", "ctl>laptop:81": "/grants/2", "laptop>ctl:80": "/grants/3",
	}

	t.Run("odd names", func(t *testing.T) {
		odd := run(t, alice, fmt.Sprintf(rules, "user:*@example.com", "user:*@example.com", "Alice@example.com", "autogroup:admin"))
		for p, rule := range paths {
			c := cellAt(t, odd, p)
			if c.State != CellRefused || c.Cause != suite.CauseUnclearName || !slices.ContainsFunc(c.Refusals, func(r suite.Refusal) bool { return r.Rule == rule }) {
				t.Errorf("%s is %s (%s %s), want REFUSED for %s", p, c.State, c.Cause, c.Reason, rule)
			}
		}
		// The controls: what the odd names can't touch is still proven, both
		// ways.
		if c := cellAt(t, odd, "db>ctl:80"); c.State != CellOpen || c.Outcome == nil || c.Outcome.Peer != "ctl" {
			t.Errorf("db to ctl: %s (%s) %+v, want open", c.State, c.Reason, c.Outcome)
		}
		if c := cellAt(t, odd, "db>laptop:81"); c.State != CellClosed || c.Control == nil || !c.Control.Alive {
			t.Errorf("db to laptop: %s (%s) %+v, want closed with a live control", c.State, c.Reason, c.Control)
		}
	})
	// A guest's login has characters the docs don't show. lab.yaml has it, so
	// it's read as that user's, and the lab does the same.
	for name, login := range map[string]string{"plain names": alice, "a guest's login": "alice_example.org#ext#@example.com"} {
		t.Run(name, func(t *testing.T) {
			plain := run(t, login, fmt.Sprintf(rules, login, login, login, "autogroup:owner"))
			for p := range paths {
				if c := cellAt(t, plain, p); c.State != CellOpen {
					t.Errorf("%s with the rule spelled plainly is %s (%s %s), want open", p, c.State, c.Cause, c.Reason)
				}
			}
			if c := cellAt(t, plain, "db>laptop:81"); c.State != CellClosed || c.Control == nil || !c.Control.Alive {
				t.Errorf("db to laptop: %s (%s) %+v, want closed with a live control", c.State, c.Reason, c.Control)
			}
		})
	}
}
