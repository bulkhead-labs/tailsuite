// Package runner runs a planned suite against a running lab, with real
// traffic, and turns what the node agents saw into PASS, FAIL, UNKNOWN or
// REFUSED (decisions 0001, 0015, 0016, 0020).
//
// It never decides allow or deny from the policy. A deny is proven only by
// traffic that didn't arrive, together with a positive control: proof, in
// the same run, that the target is alive, from an allowed source or from
// itself.
package runner

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// Result is a test's or a pair's result (0001).
type Result string

// The four results.
const (
	Pass    Result = "PASS"
	Fail    Result = "FAIL"
	Unknown Result = "UNKNOWN"
	Refused Result = "REFUSED"
)

// Config is what a run needs.
type Config struct {
	Sandbox sandbox.Sandbox
	Lab     engine.Lab
	// Engine and Version name the engine, for results.
	Engine  string
	Version string
	Project *project.Project
	Options suite.Options
	// ProbeTimeout bounds each probe; zero means DefaultProbeTimeout.
	ProbeTimeout time.Duration
	// Parallel bounds probes in flight; zero means DefaultParallel.
	Parallel int
	// Progress, if set, is told (0, total) once the listeners are declared
	// and after each pair completes, never with a result: the tests' pairs,
	// then the matrix's cells and the baseline pack's paths, as one total. It
	// is for the page's count while a run is on.
	Progress func(done, total int)
	// Matrix is what to check after the tests: every device pair on every
	// declared port (0048). Nil checks nothing, and leaves Run.Matrix nil.
	Matrix *suite.Matrix
	// MatrixStarts, if set, is told how many cells there are, and how long
	// they get at most, just before the first is probed. It isn't called
	// when none will be.
	MatrixStarts func(cells int, limit time.Duration)
	// Baseline is tailsuite's own checks, run after the matrix (0053). Nil
	// runs none, and leaves Run.Baseline nil.
	Baseline *suite.Baseline
	// BaselineStarts is MatrixStarts for the pack's paths.
	BaselineStarts func(paths int, limit time.Duration)
	// Holds, if set, says whether the lab still holds this run's policy. A
	// lab other processes can reach sets it (0030). It's asked after the
	// tests, again after the matrix, and before and after the baseline pack.
	Holds func(context.Context) error

	// afterDeclare, for tests, runs once the listeners are declared, and
	// afterTests once the tests' results are settled, before the matrix, and
	// afterMatrix once the matrix's are, before the baseline pack.
	afterDeclare func()
	afterTests   func()
	afterMatrix  func()
	// matrixParallel, matrixTimeout and matrixChecks, for tests, replace the
	// matrix's limits.
	matrixParallel int
	matrixTimeout  time.Duration
	matrixChecks   time.Duration
}

// Defaults.
const (
	DefaultProbeTimeout = 3 * time.Second
	DefaultParallel     = 8
)

// Run is a finished run, as every output reports it.
type Run struct {
	Engine   string       `json:"engine"`
	Version  string       `json:"version"`
	Profile  string       `json:"profile"`
	Strict   bool         `json:"strict"`
	Tests    []TestResult `json:"tests"`
	Warnings []string     `json:"warnings,omitempty"`
	Summary  Summary      `json:"summary"`
	// Matrix is what reaches what (0048). It never counts in Summary or
	// Exit. It's nil in a run saved before it existed.
	Matrix *Matrix `json:"matrix,omitempty"`
	// Headline sums up Matrix and how the policy reads (0050). It's nil
	// without a matrix, and in a run saved before it existed.
	Headline *Headline `json:"headline,omitempty"`
	// Baseline is what tailsuite's own checks found (0053). It never counts
	// in Summary, and in Exit only when Fails says so, or when it's all that
	// ran. It's nil in a run saved before it existed.
	Baseline *Baseline `json:"baseline,omitempty"`
	// Exit is the exit code (0015): 0 fine, 1 a FAIL, or a baseline finding
	// in a profile that fails on them; 2 no test proven, or unproven results
	// under strict.
	Exit int `json:"exit"`

	// allowAll is how the policy reads, before what traffic says of it.
	allowAll policy.AllowAll
	// packOnly says the run was narrowed to the baseline pack.
	packOnly bool
}

// Summary counts the tests by result. Positive controls aren't tests, and
// aren't counted.
type Summary struct {
	Pass    int `json:"pass"`
	Fail    int `json:"fail"`
	Unknown int `json:"unknown"`
	Refused int `json:"refused"`
	Skipped int `json:"skipped"`
}

// TestResult is one test's result.
type TestResult struct {
	Name      string      `json:"name"`
	Source    string      `json:"source"`
	Where     string      `json:"where"`
	Labels    []string    `json:"labels"`
	Expect    string      `json:"expect"`
	Port      int         `json:"port,omitempty"`
	From      string      `json:"from,omitempty"`
	To        string      `json:"to,omitempty"`
	Comment   string      `json:"comment,omitempty"`
	Cause     string      `json:"cause,omitempty"`
	Identity  string      `json:"identity,omitempty"`
	Side      string      `json:"side,omitempty"`
	Skipped   string      `json:"skipped,omitempty"`
	SkippedBy *suite.Skip `json:"skippedBy,omitempty"`
	// Protocols are what the test asserts on the port, "tcp" and "udp".
	Protocols []string     `json:"protocols,omitempty"`
	Result    Result       `json:"result,omitempty"`
	Reason    string       `json:"reason,omitempty"`
	Pairs     []PairResult `json:"pairs,omitempty"`
}

// PairResult is one device pair's result.
type PairResult struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Probe  string `json:"probe"`
	Result Result `json:"result"`
	// Cause is why a pair isn't PASS or FAIL: engine, moved, unproved,
	// needs-ssh or halves. The Reason stays the runner's own text.
	Cause  string `json:"cause,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Refusals are a REFUSED pair's reasons as fields, for the UI.
	Refusals []suite.Refusal `json:"refusals,omitempty"`
	Halves   []HalfResult    `json:"halves,omitempty"`
}

// HalfResult is what one protocol of a pair saw.
type HalfResult struct {
	Protocol string `json:"protocol"`
	// Saw is reached, blocked or unknown.
	Saw    string `json:"saw"`
	Reason string `json:"reason,omitempty"`
	// Cause is why an unknown half is unknown: no-probe (with Issue),
	// probe-error, other-peer, silent, target-refused, filter-may-admit,
	// filter-unreadable or control-dead.
	Cause   string             `json:"cause,omitempty"`
	Issue   int                `json:"issue,omitempty"`
	Outcome *agent.ProbeResult `json:"outcome,omitempty"`
	// Control is the positive control behind a blocked half.
	Control *Control `json:"control,omitempty"`
}

// Control is a positive control: the target answered, from an allowed
// source or from itself (0001).
type Control struct {
	// From is the target itself when its filter admits no other lab node,
	// or when none of those it admits got through. So it shows that the
	// service was up, never that the policy lets nobody in.
	From    string             `json:"from"`
	Alive   bool               `json:"alive"`
	Outcome *agent.ProbeResult `json:"outcome,omitempty"`
}

// What a half saw.
const (
	sawReached = "reached"
	sawBlocked = "blocked"
	sawUnknown = "unknown"
)

type runner struct {
	cfg      Config
	nodes    map[string]engine.Node
	sessions map[string]*control.Session
	gens     map[string]uint64
	silent   map[string]bool // nodes that never said what they opened for the pack

	mu       sync.Mutex
	controls map[string]*Control // by "to:port:probe"
	filters  map[string]engine.Filter
	busy     map[string]*sync.Mutex // see turn
	// replaced is why the matrix's checks found the lab no longer holds this
	// run's policy, or "".
	replaced string
}

// Execute runs the planned tests, then the matrix, then the baseline pack.
// Neither can change the tests' results or the summary, and only the pack can
// change the exit code, when the options say so. A lab that can't be driven
// (a session that won't open, listeners that can't be declared) is an
// error: exit 3.
func Execute(ctx context.Context, cfg Config, planned []suite.Planned) (*Run, error) {
	if cfg.ProbeTimeout == 0 {
		cfg.ProbeTimeout = DefaultProbeTimeout
	}
	if cfg.Parallel == 0 {
		cfg.Parallel = DefaultParallel
	}
	if cfg.matrixParallel == 0 {
		cfg.matrixParallel = defaultMatrixParallel
	}
	if cfg.matrixTimeout == 0 {
		cfg.matrixTimeout = defaultMatrixTimeout
	}
	if cfg.matrixChecks == 0 {
		cfg.matrixChecks = defaultMatrixChecks
	}
	r := &runner{cfg: cfg, nodes: map[string]engine.Node{}, sessions: map[string]*control.Session{},
		gens: map[string]uint64{}, silent: map[string]bool{}, controls: map[string]*Control{}, filters: map[string]engine.Filter{}, busy: map[string]*sync.Mutex{}}
	for _, n := range cfg.Lab.Nodes() {
		r.nodes[n.Name] = n
	}
	defer func() {
		for _, s := range r.sessions {
			_ = s.Close()
		}
	}()
	if err := r.declare(ctx); err != nil {
		return nil, err
	}
	if cfg.afterDeclare != nil {
		cfg.afterDeclare()
	}

	results := make([]TestResult, len(planned))
	type job struct{ ti, pi int }
	var jobs []job
	for ti, pt := range planned {
		results[ti] = resultFor(pt)
		if pt.Skipped != "" || pt.Unknown != "" {
			continue
		}
		results[ti].Pairs = make([]PairResult, len(pt.Pairs))
		for pi := range pt.Pairs {
			jobs = append(jobs, job{ti, pi})
		}
	}
	prog := newProgress(cfg.Progress)
	total := len(jobs)
	if cfg.Matrix != nil {
		total += len(cfg.Matrix.Cells)
	}
	if cfg.Baseline != nil {
		total += len(cfg.Baseline.Paths)
	}
	prog.start(total)
	sem := make(chan struct{}, cfg.Parallel)
	var wg sync.WaitGroup
	for _, j := range jobs {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			results[j.ti].Pairs[j.pi] = r.pair(ctx, planned[j.ti], planned[j.ti].Pairs[j.pi])
			prog.one()
		})
	}
	wg.Wait()

	// Listeners that changed under the probes make what they served
	// UNKNOWN (0020): another process declared a different set.
	moved := r.moved(ctx)
	for ti := range results {
		for pi := range results[ti].Pairs {
			pr := &results[ti].Pairs[pi]
			if why, ok := moved[pr.To]; ok && pr.Result != Refused {
				pr.Result, pr.Reason, pr.Cause = Unknown, why, "moved"
			}
			for hi := range pr.Halves {
				if c := pr.Halves[hi].Control; c != nil {
					if why, ok := moved[c.From]; ok && pr.Result != Refused {
						pr.Result, pr.Reason, pr.Cause = Unknown, why, "moved"
					}
				}
			}
		}
	}

	run := &Run{Engine: cfg.Engine, Version: cfg.Version, Profile: cfg.Options.Profile, Strict: cfg.Options.Strict}
	for ti, pt := range planned {
		tr := &results[ti]
		switch {
		case tr.Skipped != "":
			run.Summary.Skipped++
		case pt.Unknown != "":
			tr.Result, tr.Reason = Unknown, pt.Unknown
		default:
			tr.Result, tr.Reason = combine(tr.Pairs)
		}
		switch tr.Result {
		case Pass:
			run.Summary.Pass++
		case Fail:
			run.Summary.Fail++
		case Unknown:
			run.Summary.Unknown++
		case Refused:
			run.Summary.Refused++
		}
	}
	run.Tests = results
	run.packOnly = onlyThePack(cfg.Options, planned, cfg.Baseline)
	run.settleExit()

	// Another process may have applied its own policy while the tests
	// probed: then no result here was read under this run's policy.
	unproved := ""
	if cfg.Holds != nil {
		if err := cfg.Holds(ctx); err != nil {
			unproved = notUnderThisPolicy(err)
			run.Unprove(unproved)
		}
	}
	if cfg.afterTests != nil {
		cfg.afterTests()
	}
	if cfg.Matrix != nil {
		run.Matrix = r.matrix(ctx, cfg.Matrix, prog, unproved)
	}
	run.allowAll = cfg.Project.Tailnet.Policy.AllowAll()
	if cfg.afterMatrix != nil {
		cfg.afterMatrix()
	}
	if cfg.Baseline != nil {
		if unproved == "" {
			unproved = r.replaced
		}
		run.Baseline = r.baseline(ctx, cfg.Baseline, run.allowAll, prog, unproved)
	}
	run.sumUp()
	return run, nil
}

// sumUp writes the headline from the matrix and the tests as they are now,
// judges the baseline pack from its paths, and settles the exit code.
func (run *Run) sumUp() {
	run.Headline = NewHeadline(run.Matrix, run.allowAll, run.Summary.Fail > 0)
	if run.Baseline != nil {
		run.Baseline.judge(run.Matrix)
	}
	run.settleExit()
}

// progress reports how many of a run's pairs are done, monotonically, to
// the page's count. Callbacks are serialised so they never go backwards.
type progress struct {
	mu     sync.Mutex
	done   int
	total  int
	report func(done, total int)
}

func newProgress(report func(done, total int)) *progress {
	if report == nil {
		return nil
	}
	return &progress{report: report}
}

func (p *progress) start(total int) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.done, p.total = 0, total
	p.report(0, total)
}

func (p *progress) one() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done < p.total {
		p.done++
	}
	p.report(p.done, p.total)
}

// resultFor copies a planned test's fields onto its result, so Execute
// and RefuseAll keep the page's cause, identity, side, comment and
// skippedBy alongside the runner's own report.
func resultFor(pt suite.Planned) TestResult {
	return TestResult{
		Name: pt.Name, Source: pt.Source, Where: pt.Where, Labels: pt.AllLabels, Expect: pt.Expect, Port: pt.Port,
		From: pt.From, To: pt.To, Comment: pt.Comment, Cause: pt.Cause, Identity: pt.Identity, Side: pt.Side,
		Skipped: pt.Skipped, SkippedBy: pt.SkippedBy, Protocols: pt.Protocols,
	}
}

// RefuseAll is a run in which nothing could be proven at all: every test
// the options select, every cell of the matrix and every check of the
// baseline pack is REFUSED, with the reason, and no lab is touched. It's for a project the lab can't stand in
// for, such as one whose tofu/ applies more than tailsuite's module (0014).
func RefuseAll(engine, version string, o suite.Options, planned []suite.Planned, matrix *suite.Matrix, pack *suite.Baseline, reason string) *Run {
	run := &Run{Engine: engine, Version: version, Profile: o.Profile, Strict: o.Strict}
	for _, pt := range planned {
		tr := resultFor(pt)
		if pt.Skipped == "" {
			tr.Result, tr.Reason, tr.Cause = Refused, reason, "tofu"
		}
		run.Tests = append(run.Tests, tr)
	}
	if matrix != nil {
		run.Matrix = refuseMatrix(matrix, reason)
	}
	if pack != nil {
		run.Baseline = refuseBaseline(pack, o, reason)
	}
	run.packOnly = onlyThePack(o, planned, pack)
	run.allowAll = policy.AllowAll{State: policy.AllowAllUnclear, Cause: causeTofu}
	run.Unprove(reason) // counts the summary, sets the exit and sums up; nothing is PASS or FAIL
	return run
}

// Unprove turns every PASS and FAIL into UNKNOWN, with the reason, and
// recomputes the summary and the exit code. A matrix's open and closed
// cells and the baseline pack's paths are taken back too, and the headline is
// written again, so it can't outlive the cells it counted. It's for a run whose results the lab can no
// longer vouch for, such as one whose policy changed under it (0001).
func (run *Run) Unprove(reason string) {
	run.Summary = Summary{}
	for i := range run.Tests {
		t := &run.Tests[i]
		if t.Result == Pass || t.Result == Fail {
			t.Result, t.Reason, t.Cause = Unknown, reason, "unproved"
			for j := range t.Pairs {
				if p := &t.Pairs[j]; p.Result == Pass || p.Result == Fail {
					p.Result, p.Reason, p.Cause = Unknown, reason, "unproved"
				}
			}
		}
		switch {
		case t.Skipped != "":
			run.Summary.Skipped++
		case t.Result == Pass:
			run.Summary.Pass++
		case t.Result == Fail:
			run.Summary.Fail++
		case t.Result == Unknown:
			run.Summary.Unknown++
		case t.Result == Refused:
			run.Summary.Refused++
		}
	}
	if run.Matrix != nil {
		run.Matrix.unprove(reason)
	}
	if run.Baseline != nil {
		run.Baseline.unprove(reason)
	}
	run.sumUp()
}

// declare makes every node's listeners exactly lab.yaml's, on one session
// per node that lasts the run, and records each set's generation.
func (r *runner) declare(ctx context.Context) error {
	names := make([]string, 0, len(r.nodes))
	for n := range r.nodes {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, name := range names {
		s, err := control.Start(ctx, r.cfg.Sandbox, r.nodes[name].Sandbox)
		if err != nil {
			return fmt.Errorf("runner: %w", err)
		}
		r.sessions[name] = s
		want := r.declared(name)
		got, gen, err := s.SetListeners(ctx, want)
		if err != nil {
			return fmt.Errorf("runner: declaring %s's listeners: %w", name, err)
		}
		for _, w := range want {
			if !slices.ContainsFunc(got, func(l agent.Listener) bool { return l.Proto == w.Proto && l.Port == w.Port }) {
				return fmt.Errorf("runner: %s couldn't open its %s listener on port %d", name, w.Proto, w.Port)
			}
		}
		r.gens[name] = gen
	}
	return nil
}

// declared are a node's listeners as lab.yaml has them.
func (r *runner) declared(name string) []agent.Listener {
	want := []agent.Listener{}
	for _, l := range r.cfg.Project.Lab.Devices[name].Listen {
		want = append(want, agent.Listener{Proto: l.Proto, Port: l.Port})
	}
	return want
}

// moved reads each node's generation again, on the session that declared
// it. A changed generation, or a session that's gone, makes what that node
// served UNKNOWN.
func (r *runner) moved(ctx context.Context) map[string]string {
	out := map[string]string{}
	for name, s := range r.sessions {
		_, gen, err := s.Listeners(ctx)
		switch {
		case err != nil:
			out[name] = fmt.Sprintf("lost the session with %s's agent, so its listeners can't be vouched for: %v", name, err)
		case gen != r.gens[name] && r.silent[name]:
			out[name] = fmt.Sprintf("%s's agent didn't answer when tailsuite opened its own listeners there, so its listeners can't be vouched for", name)
		case gen != r.gens[name]:
			out[name] = fmt.Sprintf("%s's listeners changed during the run (another tailsuite process declared a different set)", name)
		}
	}
	return out
}

func (r *runner) pair(ctx context.Context, pt suite.Planned, pp suite.PlannedPair) PairResult {
	pr := PairResult{From: pp.From, To: pp.To, Probe: pp.Probe}
	if len(pp.Needs.Refused) > 0 {
		pr.Result, pr.Reason, pr.Refusals, pr.Cause = Refused, strings.Join(pp.Needs.Refused, "; "), pp.Needs.Refusals, "engine"
		return pr
	}
	for _, proto := range pt.Protocols {
		pr.Halves = append(pr.Halves, r.half(ctx, pp, pt.Port, proto))
	}
	pr.Result, pr.Reason, pr.Cause = judge(pt.Expect, pr.Halves)
	return pr
}

func (r *runner) half(ctx context.Context, pp suite.PlannedPair, port int, proto string) HalfResult {
	h := HalfResult{Protocol: proto}
	if pp.Probe == "ssh" {
		h.Saw, h.Reason, h.Cause, h.Issue = sawUnknown, "there's no SSH probe yet (#59)", "no-probe", 59
		return h
	}
	if proto != "tcp" {
		h.Saw, h.Reason, h.Cause, h.Issue = sawUnknown, fmt.Sprintf("there's no %s probe yet (#56)", proto), "no-probe", 56
		return h
	}
	res, err := r.probe(ctx, pp.From, pp.To, port, pp.Probe)
	if err != nil {
		h.Saw, h.Reason, h.Cause = sawUnknown, err.Error(), "probe-error"
		return h
	}
	h.Outcome = &res
	h.Saw, h.Reason, h.Cause = read(res, pp.To)
	// A block the target's own filter says shouldn't happen isn't the
	// policy's: it's the lab (a peer not yet set up, a lost packet). It
	// can't be a proven deny.
	if h.Saw == sawBlocked {
		f, err := r.filter(ctx, pp.To)
		if cause, why := labsFault(f, err, uint16(port), r.nodes[pp.From].IPv4, r.nodes[pp.To].IPv4); why != "" { //nolint:gosec // G115: checked when the suite loaded
			h.Saw, h.Reason, h.Cause = sawUnknown, "blocked, but "+why+", so the block may not be the policy's", cause
		}
	}
	if h.Saw == sawBlocked {
		c := r.control(ctx, pp, port)
		h.Control = c
		if !c.Alive {
			h.Saw, h.Reason, h.Cause = sawUnknown, "blocked, but the positive control couldn't show "+pp.To+" alive on that port, so a dead service can't be ruled out", "control-dead"
		}
	}
	return h
}

func (r *runner) probe(ctx context.Context, from, to string, port int, proto string) (agent.ProbeResult, error) {
	src, ok := r.sessions[from]
	if !ok {
		return agent.ProbeResult{}, fmt.Errorf("no session with %s", from)
	}
	dst, ok := r.nodes[to]
	if !ok || !dst.IPv4.IsValid() {
		return agent.ProbeResult{}, fmt.Errorf("%s has no tailnet address in the lab", to)
	}
	spec := agent.ProbeSpec{Proto: proto, Host: dst.IPv4.String(), Port: port, Timeout: agent.Duration(r.cfg.ProbeTimeout)}
	if proto == "http" {
		spec.Path = "/"
	}
	return src.Probe(ctx, spec)
}

// read turns an agent's outcome into what the traffic did, and a cause
// when it's unknown. A deny has two forms (0025): a drop between peers is
// a timeout; between nodes the policy gives no path, there's no route at
// all.
func read(res agent.ProbeResult, to string) (saw, reason, cause string) {
	switch {
	case res.Outcome == agent.Success && res.Peer == to:
		return sawReached, "", ""
	case res.Outcome == agent.Success:
		return sawUnknown, fmt.Sprintf("something answered, but not %s (peer %q)", to, res.Peer), "other-peer"
	case res.Outcome == agent.Timeout && !res.Connected:
		return sawBlocked, "dropped: no answer", ""
	case res.Outcome == agent.Timeout:
		return sawUnknown, "the connection opened, then nothing answered", "silent"
	case res.Outcome == agent.Error && strings.Contains(res.Detail, "network is unreachable"):
		return sawBlocked, "no route: the policy gives the two devices no path, so they aren't peers", ""
	case res.Outcome == agent.Refused:
		return sawUnknown, "the target refused the connection, as if nothing listened there", "target-refused"
	default:
		return sawUnknown, "the probe failed: " + res.Detail, "probe-error"
	}
}

// control proves the target is alive on the port (0001): from a lab node
// the target's compiled filter admits on that port, other than the
// test's source. When there's no such node, or none of them gets through,
// it's the target itself, whose traffic to its own address never meets the
// filter. It's done once per target and port.
func (r *runner) control(ctx context.Context, pp suite.PlannedPair, port int) *Control {
	key := fmt.Sprintf("%s:%d:%s", pp.To, port, pp.Probe)
	defer r.turn("control " + key)()
	r.mu.Lock()
	if c, ok := r.controls[key]; ok {
		r.mu.Unlock()
		return c
	}
	r.mu.Unlock()

	c := &Control{}
	try := func(from string) bool {
		res, err := r.probe(ctx, from, pp.To, port, pp.Probe)
		if err != nil {
			return false
		}
		c.From, c.Outcome = from, &res
		saw, _, _ := read(res, pp.To)
		c.Alive = saw == sawReached
		return c.Alive
	}
	allowed := r.admitted(ctx, pp.To, uint16(port)) //nolint:gosec // G115: a port, checked when the suite loaded
	ok := false
	for _, from := range allowed {
		if from != pp.From && from != pp.To && try(from) {
			ok = true
			break
		}
	}
	if !ok {
		try(pp.To)
	}
	r.mu.Lock()
	r.controls[key] = c
	r.mu.Unlock()
	return c
}

// admitted lists the lab nodes whose addresses the target's compiled
// filter admits on port, by name.
func (r *runner) admitted(ctx context.Context, to string, port uint16) []string {
	f, err := r.filter(ctx, to)
	if err != nil {
		return nil
	}
	addrs := map[string]netip.Addr{}
	for name, n := range r.nodes {
		addrs[name] = n.IPv4
	}
	return filterAdmits(f, port, addrs, r.nodes[to].IPv4)
}

// turn waits until no one else is working out what key names, and returns
// what ends the caller's turn. Whoever waited finds the answer already
// there, instead of every probe to a node reading its filter at once.
func (r *runner) turn(key string) (done func()) {
	r.mu.Lock()
	m := r.busy[key]
	if m == nil {
		m = &sync.Mutex{}
		r.busy[key] = m
	}
	r.mu.Unlock()
	m.Lock()
	return m.Unlock
}

// filter reads a node's compiled filter, once per run. A read that failed
// isn't kept: the next caller tries again.
func (r *runner) filter(ctx context.Context, name string) (engine.Filter, error) {
	defer r.turn("filter " + name)()
	r.mu.Lock()
	f, ok := r.filters[name]
	r.mu.Unlock()
	if ok {
		return f, nil
	}
	f, err := r.cfg.Lab.CompiledFilter(ctx, r.nodes[name])
	if err != nil {
		return f, err
	}
	r.mu.Lock()
	r.filters[name] = f
	r.mu.Unlock()
	return f, nil
}

// labsFault says why a blocked probe may be the lab's fault rather than
// the policy's, or "" when the target's filter rules that out. It gives
// the benefit of the doubt toward the lab: an unreadable filter, or a rule
// that might admit the source (a source or destination it can't parse),
// is enough. A deny is proven only when the filter shows nothing that
// could have let the probe in.
func labsFault(f engine.Filter, err error, port uint16, from, to netip.Addr) (cause, why string) {
	if err != nil {
		return "filter-unreadable", "the target's compiled filter couldn't be read"
	}
	for _, fr := range f.Rules {
		if len(fr.IPProto) > 0 && !slices.Contains(fr.IPProto, 6) {
			continue
		}
		if !fr.SrcAdmits(from) {
			continue
		}
		for _, d := range fr.DstPorts {
			if d.Ports.First > port || port > d.Ports.Last {
				continue
			}
			if d.IP == "*" || (engine.FilterRule{SrcIPs: []string{d.IP}}).SrcAdmits(to) {
				return "filter-may-admit", "the target's compiled filter may admit the source on that port"
			}
		}
	}
	return "", ""
}

// filterAdmits lists, by name, the nodes a filter certainly admits on a
// port to the target's address.
func filterAdmits(f engine.Filter, port uint16, nodes map[string]netip.Addr, target netip.Addr) []string {
	var out []string
	for name, a := range nodes {
		if slices.ContainsFunc(f.Rules, func(fr engine.FilterRule) bool {
			return reachesOn(fr, port, target) && admitsOnly(fr, a)
		}) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// reachesOn says whether a rule allows TCP to port on the target's
// address, not only on some destination.
func reachesOn(fr engine.FilterRule, port uint16, target netip.Addr) bool {
	if len(fr.IPProto) > 0 && !slices.Contains(fr.IPProto, 6) {
		return false
	}
	for _, d := range fr.DstPorts {
		if d.Ports.First > port || port > d.Ports.Last {
			continue
		}
		if d.IP == "*" || admitsOnly(engine.FilterRule{SrcIPs: []string{d.IP}}, target) {
			return true
		}
	}
	return false
}

// admitsOnly is SrcAdmits without its benefit of the doubt: a control
// source is one the filter certainly admits.
func admitsOnly(fr engine.FilterRule, a netip.Addr) bool {
	for _, s := range fr.SrcIPs {
		if s == "*" {
			return true
		}
		if p, err := netip.ParsePrefix(s); err == nil && p.Contains(a) {
			return true
		}
		if b, err := netip.ParseAddr(s); err == nil && a == b {
			return true
		}
		if lo, hi, ok := strings.Cut(s, "-"); ok {
			l, e1 := netip.ParseAddr(lo)
			h, e2 := netip.ParseAddr(hi)
			if e1 == nil && e2 == nil && l.Compare(a) <= 0 && a.Compare(h) <= 0 {
				return true
			}
		}
	}
	return false
}

// judge turns a pair's halves into its result (0015) and its cause. For a
// test with two protocols, an allow passes when either half got through
// and fails when both were blocked; a deny passes when both were blocked
// and fails when either got through. Anything between is UNKNOWN.
func judge(expect string, halves []HalfResult) (Result, string, string) {
	count := func(saw string) int {
		n := 0
		for _, h := range halves {
			if h.Saw == saw {
				n++
			}
		}
		return n
	}
	reasons := func() string {
		var out []string
		for _, h := range halves {
			if h.Reason != "" {
				out = append(out, h.Protocol+": "+h.Reason)
			}
		}
		return strings.Join(out, "; ")
	}
	reached, blocked := count(sawReached), count(sawBlocked)
	switch expect {
	case suite.Allow:
		switch {
		case reached > 0:
			return Pass, "", "halves"
		case blocked == len(halves):
			return Fail, "expected allow, and the traffic was blocked: " + reasons(), "halves"
		}
	case suite.Deny:
		switch {
		case reached > 0:
			return Fail, "expected deny, and the traffic got through", "halves"
		case blocked == len(halves):
			return Pass, "", "halves"
		}
	default:
		return Refused, "expect " + expect + " needs SSH (M3)", "needs-ssh"
	}
	return Unknown, reasons(), "halves"
}

// combine turns a test's pairs into its result (0015): any FAIL makes it a
// FAIL; otherwise any REFUSED makes it REFUSED; otherwise any UNKNOWN; it's
// a PASS only when every pair passed.
func combine(pairs []PairResult) (Result, string) {
	for _, want := range []Result{Fail, Refused, Unknown} {
		for _, p := range pairs {
			if p.Result == want {
				return want, p.From + " → " + p.To + ": " + p.Reason
			}
		}
	}
	if len(pairs) == 0 {
		return Unknown, "no device pair to probe"
	}
	return Pass, ""
}

// exitCode is 0015's: 1 for a FAIL; 2 when nothing was proven, or when
// anything is unproven under strict; else 0.
func exitCode(s Summary, strict bool) int {
	switch {
	case s.Fail > 0:
		return 1
	case s.Pass == 0:
		return 2
	case strict && s.Unknown+s.Refused > 0:
		return 2
	}
	return 0
}
