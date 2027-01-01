// Package runner runs a planned suite against a running lab, with real
// traffic, and turns what the node agents saw into PASS, FAIL, UNKNOWN or
// REFUSED (decisions 0001, 0015, 0016, 0020, 0049).
//
// It never decides allow or deny from the policy. A deny is proven only by
// traffic that didn't arrive, together with a positive control: proof, in
// the same run and over the same protocol, that the target is alive, from an
// allowed source or from itself.
package runner

import (
	"context"
	"errors"
	"fmt"
	"maps"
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
	// then the matrix's cells, the baseline pack's paths and the login table's
	// logins, as one total. It is for the page's count while a run is on.
	Progress func(done, total int)
	// Matrix is what to check after the tests: every device pair on every
	// declared port (0048). Nil checks nothing, and leaves Run.Matrix nil.
	Matrix *suite.Matrix
	// MatrixStarts, if set, is told how many cells there are, and how long
	// they get at most, just before the first is probed. It isn't called
	// when none will be.
	MatrixStarts func(cells int, limit time.Duration)
	// Logins is which SSH logins to try, whatever the tests try, after everything
	// else (0074). Nil tries none, and leaves Run.Logins nil.
	Logins *suite.Logins
	// LoginsStart is MatrixStarts for the logins that will be tried.
	LoginsStart func(logins int, limit time.Duration)
	// Baseline is tailsuite's own checks, run after the matrix (0053). Nil
	// runs none, and leaves Run.Baseline nil.
	Baseline *suite.Baseline
	// BaselineStarts is MatrixStarts for the pack's paths.
	BaselineStarts func(paths int, limit time.Duration)
	// Holds, if set, says whether the lab still holds this run's policy. A
	// lab other processes can reach sets it (0030). It's asked after the
	// tests, again after the matrix, before and after the baseline pack, and after
	// the logins, for a minute at most each time (0061). It must return when its context
	// ends.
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
	// Logins is who could log in to which SSH server, and as whom (0074). It never
	// counts in Summary, Matrix or Exit. It's nil when there was nothing to say of
	// logins, and in a run saved before it existed, which says nothing of them.
	Logins *Logins `json:"logins,omitempty"`
	// Headline sums up Matrix, Logins and how the policy reads (0050). It's nil
	// without a matrix, and in a run saved before it existed.
	Headline *Headline `json:"headline,omitempty"`
	// Baseline is what tailsuite's own checks found (0053). It never counts
	// in Summary, and in Exit only when Fails says so, or when the run was
	// narrowed to it alone. It's nil in a run saved before it existed.
	Baseline *Baseline `json:"baseline,omitempty"`
	// Exit is the exit code (0015): 0 fine, 1 a FAIL, or a baseline finding
	// in a profile that fails on them; 2 no test proven (no check, in a run
	// narrowed to the baseline pack alone), or unproven results under strict, where
	// the pack's count only when Fails says so.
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
	Name   string   `json:"name"`
	Source string   `json:"source"`
	Where  string   `json:"where"`
	Labels []string `json:"labels"`
	Expect string   `json:"expect"`
	Port   int      `json:"port,omitempty"`
	// SSH is the login the test tries. A test of port 22 has none, even when
	// Tailscale's SSH server is what answers there.
	SSH       string      `json:"ssh,omitempty"`
	From      string      `json:"from,omitempty"`
	To        string      `json:"to,omitempty"`
	Comment   string      `json:"comment,omitempty"`
	Cause     string      `json:"cause,omitempty"`
	Identity  string      `json:"identity,omitempty"`
	Side      string      `json:"side,omitempty"`
	Skipped   string      `json:"skipped,omitempty"`
	SkippedBy *suite.Skip `json:"skippedBy,omitempty"`
	// Protocols are what the test asserts: "tcp" and "udp" on the port, or
	// "icmp" for a ping, which has none.
	Protocols []string     `json:"protocols,omitempty"`
	Result    Result       `json:"result,omitempty"`
	Reason    string       `json:"reason,omitempty"`
	Pairs     []PairResult `json:"pairs,omitempty"`
}

// PairResult is one device pair's result.
type PairResult struct {
	From string `json:"from"`
	To   string `json:"to"`
	// Through is the router in front of To, when that's a machine behind one, or the
	// exit node when it's the internet.
	Through *suite.Through `json:"through,omitempty"`
	// Probe is the first half's that something listens for. Each half has
	// its own.
	Probe  string `json:"probe"`
	Result Result `json:"result"`
	// Cause is why a pair isn't PASS or FAIL: engine, unclear-name, moved, unproved,
	// needs-ssh, route-not-enabled or halves. moved says that the target's listeners changed, or
	// that nobody could say whether they did (0061). The Reason stays the
	// runner's own text.
	Cause  string `json:"cause,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Refusals are a REFUSED pair's reasons as fields, for the UI.
	Refusals []suite.Refusal `json:"refusals,omitempty"`
	Halves   []HalfResult    `json:"halves,omitempty"`
}

// HalfResult is what one protocol of a pair saw.
type HalfResult struct {
	Protocol string `json:"protocol"`
	// Probe is what the half was probed with: tcp, http, udp, icmp or ssh. It's
	// empty when nothing was sent, with the cause no-probe, no-listener,
	// no-ssh-server or no-account.
	Probe string `json:"probe,omitempty"`
	// Saw is reached, blocked or unknown.
	Saw    string `json:"saw"`
	Reason string `json:"reason,omitempty"`
	// Cause is why an unknown half is unknown: no-probe, no-listener,
	// probe-error, other-peer, silent, target-refused, filter-may-admit,
	// filter-unreadable, control-dead or, for a machine behind a router or the
	// internet, route-down. On an SSH server also no-ssh-server, and
	// for a login no-account, check-demanded, ssh-may-accept, ssh-unreadable or
	// ssh-rules-differ (#221). Issue is the one that brings what's missing, if one does.
	Cause   string             `json:"cause,omitempty"`
	Issue   int                `json:"issue,omitempty"`
	Outcome *agent.ProbeResult `json:"outcome,omitempty"`
	// StoppedAt is where the policy is shown to have refused a login: network
	// or ssh. Nothing else has it.
	StoppedAt string `json:"stoppedAt,omitempty"`
	// Control is the positive control behind a blocked half.
	Control *Control `json:"control,omitempty"`
}

// Control is a positive control: the target answered, over the same
// protocol, from an allowed source or from itself (0001).
type Control struct {
	// From is the target itself when its filter admits no other lab node,
	// or when none of those it admits got through. So it shows that the
	// service was up, never that the policy lets nobody in. For a login that the
	// SSH server refused, it's the login's own source, which the server answered.
	From    string             `json:"from"`
	Alive   bool               `json:"alive"`
	Outcome *agent.ProbeResult `json:"outcome,omitempty"`
	// SSHServer is what the target's own Tailscale client says of its SSH
	// server, on or off. It's asked only when the filter admits no other node,
	// since that server can't answer its own node (#221). Then nobody was
	// answered: the client's word is all there is.
	SSHServer string `json:"sshServer,omitempty"`
	// OnLAN says that From is the router in front of the target, which reached it
	// from its own side of the LAN, or an exit node that reached the lab's stand-in
	// for the internet from its own side: the policy lets no other device in. It's
	// the weaker control, since that traffic never met the tailnet.
	OnLAN bool `json:"onLAN,omitempty"`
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
	machines map[string]engine.LANNode   // behind routers: see lan.go. And the internet: see internet.go
	sessions map[string]*control.Session // the nodes' and the machines'
	gens     map[string]uint64
	silent   map[string]bool // nodes that never said what they opened for the pack
	// accounts are what each SSH server's agent said of the accounts it was asked
	// for, by device and name. Each is made before the first login as it: see
	// makeAccounts and makeTableAccounts.
	accounts map[string]map[string]agent.Account
	// unsaid is why an SSH server's agent didn't say whether it has the accounts that
	// only the login table asks for, by device.
	unsaid map[string]error
	// exits is the lab when it has a stand-in for the internet, or nil, and standIn
	// what that one listens on: whatever the tests ask for.
	exits   engine.InternetLab
	standIn []agent.Listener

	mu       sync.Mutex
	controls map[string]*Control // by "to:port:probe"
	filters  map[string]engine.Filter
	servers  map[string]engine.SSHServer
	unread   map[string][]error                 // the failed reads of each: see readOnce
	missed   map[string]error                   // who stopped answering: see ask
	addrs    map[string]map[string][]netip.Addr // see addrsOf
	busy     map[string]chan struct{}           // see turn
	tunnels  map[[2]string]*tunnel              // by the two devices' names, in order: see oneEndFirst
	// replaced is why the checks of the matrix or of the baseline pack found that the
	// lab no longer holds this run's policy, or "".
	replaced string
}

func newRunner(cfg Config) *runner {
	r := &runner{cfg: cfg, nodes: map[string]engine.Node{}, machines: map[string]engine.LANNode{}, sessions: map[string]*control.Session{},
		gens: map[string]uint64{}, silent: map[string]bool{}, accounts: map[string]map[string]agent.Account{}, controls: map[string]*Control{},
		filters: map[string]engine.Filter{}, servers: map[string]engine.SSHServer{},
		unread: map[string][]error{}, missed: map[string]error{}, addrs: map[string]map[string][]netip.Addr{}, busy: map[string]chan struct{}{},
		tunnels: map[[2]string]*tunnel{}}
	for _, n := range cfg.Lab.Nodes() {
		r.nodes[n.Name] = n
	}
	for _, m := range cfg.Lab.Machines() {
		r.machines[m.Name] = m
	}
	return r
}

// names are the lab's nodes, sorted, and not the machines behind them.
func (r *runner) names() []string { return slices.Sorted(maps.Keys(r.nodes)) }

// Execute runs the planned tests, then the matrix, the baseline pack and the SSH
// logins. None can change the tests' results or the summary, and only the pack can
// change the exit code, when the options say so. The logins come last, so that
// nothing they do, and no time they take, can change what the rest says (0074). A lab that can't be driven
// (a session that won't open, listeners that can't be declared, an agent that
// says nothing of its accounts) is an error: exit 3.
//
// It ends by itself, whatever the nodes do: each question to one has a limit,
// and one that missed it isn't asked again (0061).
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
	r := newRunner(cfg)
	defer r.end()
	if err := r.addInternet(planned); err != nil {
		return nil, err
	}
	if err := r.declare(ctx); err != nil {
		return nil, err
	}
	if err := r.checkInternet(ctx); err != nil {
		return nil, err
	}
	warnings, err := r.makeAccounts(ctx, planned)
	if err != nil {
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
	if cfg.Logins != nil {
		total += len(cfg.Logins.Cells)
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
	// UNKNOWN (0020): another process declared a different set. So do those
	// of a node that no longer says. Only the target's count: a positive
	// control proves it by the target's own answer, which had arrived, so the
	// control's source has nothing left to vouch for (0061).
	moved := r.moved(ctx)
	for ti := range results {
		for pi := range results[ti].Pairs {
			pr := &results[ti].Pairs[pi]
			if why, ok := moved[pr.To]; ok && pr.Result != Refused {
				pr.notProven("moved", why)
			}
		}
	}
	r.recheckInternet(ctx, results)

	run := &Run{Engine: cfg.Engine, Version: cfg.Version, Profile: cfg.Options.Profile, Strict: cfg.Options.Strict, Warnings: warnings}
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
	unproved := r.testsUnproved(ctx)
	if unproved != "" {
		run.Unprove(unproved)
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
	if unproved == "" {
		unproved = r.replaced
	}
	if cfg.Baseline != nil {
		run.Baseline = r.baseline(ctx, cfg.Baseline, run.allowAll, prog, unproved)
	}
	// Last: an agent that stops answering a login, or a login that takes all the time
	// there is, would otherwise cost the pack its findings, and the run its exit code.
	if cfg.Logins != nil {
		if unproved == "" {
			unproved = r.replaced
		}
		var warnings []string
		run.Logins, warnings = r.loginTable(ctx, cfg.Logins, prog, unproved)
		run.Warnings = append(run.Warnings, warnings...)
	}
	run.sumUp()
	return run, nil
}

// testsUnproved says why nothing the tests read can be vouched for, or "". A
// check of the policy that doesn't finish vouches for nothing either, but it
// doesn't say that anybody replaced the policy.
func (r *runner) testsUnproved(ctx context.Context) string {
	if r.cfg.Holds == nil {
		return ""
	}
	check, cancel := context.WithTimeout(ctx, r.cfg.matrixChecks)
	defer cancel()
	err := r.cfg.Holds(check)
	switch {
	case err == nil:
		return ""
	case check.Err() != nil && ctx.Err() == nil:
		return "the check that the lab still holds this run's policy didn't finish in " + r.cfg.matrixChecks.String() + ", so nothing read on it can be vouched for"
	}
	return notUnderThisPolicy(err)
}

// end ends every session, all at once: a node that stopped answering holds
// its own for the whole of Close's limit.
func (r *runner) end() {
	var wg sync.WaitGroup
	for _, s := range r.sessions {
		wg.Go(func() { _ = s.Close() })
	}
	wg.Wait()
}

// sumUp writes the headline from the matrix, the logins and the tests as they are now,
// judges the baseline pack from its paths, and settles the exit code.
func (run *Run) sumUp() {
	run.Headline = NewHeadline(run.Matrix, run.allowAll, run.Summary.Fail > 0)
	if run.Headline != nil {
		run.Headline.Logins = run.Logins.sentence()
	}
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
		Skipped: pt.Skipped, SkippedBy: pt.SkippedBy, Protocols: pt.Protocols, SSH: pt.SSH,
	}
}

// RefuseAll is a run in which nothing could be proven at all: every test
// the options select, every cell of the matrix, every SSH login and every check of the
// baseline pack is REFUSED, with the reason, and no lab is touched. It's for a project the lab can't stand in
// for, such as one whose tofu/ applies more than tailsuite's module (0014).
func RefuseAll(engine, version string, o suite.Options, planned []suite.Planned, matrix *suite.Matrix, logins *suite.Logins, pack *suite.Baseline, reason string) *Run {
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
	if logins != nil {
		run.Logins = refuseLogins(logins, reason)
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
// cells, the SSH logins and the baseline pack's paths are taken back too, and the headline is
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
					p.notProven("unproved", reason)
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
	if run.Logins != nil {
		run.Logins.unprove(reason)
	}
	if run.Baseline != nil {
		run.Baseline.unprove(reason)
	}
	run.sumUp()
}

// notProven makes a pair UNKNOWN, whatever its halves saw. A login's refusal is
// taken back with it: nothing says any more that the policy made it.
func (p *PairResult) notProven(cause, reason string) {
	p.Result, p.Reason, p.Cause = Unknown, reason, cause
	for i := range p.Halves {
		p.Halves[i].StoppedAt = ""
	}
}

// declare makes every node's and machine's listeners exactly what declared has for
// it, on one session per node that lasts the run, and records each set's generation.
func (r *runner) declare(ctx context.Context) error {
	for _, name := range slices.Concat(r.names(), slices.Sorted(maps.Keys(r.machines))) {
		in := r.nodes[name].Sandbox
		if m, ok := r.machines[name]; ok {
			in = m.Sandbox
		}
		s, err := control.Start(ctx, r.cfg.Sandbox, in)
		if err != nil {
			return fmt.Errorf("runner: %w", err)
		}
		r.sessions[name] = s
		want := r.declared(name)
		got, gen, err := r.setListeners(ctx, name, want)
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

// declared are the listeners that lab.yaml has a node's agent open, or for the lab's
// stand-in for the internet, the ones that the tests ask for. A node's SSH server isn't
// one: Tailscale's own client runs that.
func (r *runner) declared(name string) []agent.Listener {
	if r.isStandIn(name) {
		return append([]agent.Listener{}, r.standIn...)
	}
	want := []agent.Listener{}
	listen := r.cfg.Project.Lab.Devices[name].Listen
	if _, ok := r.machines[name]; ok {
		listen = r.cfg.Project.Lab.Listeners(name)
	}
	for _, l := range listen {
		want = append(want, agent.Listener{Proto: l.Proto, Port: l.Port})
	}
	return want
}

// setListeners makes a node's listeners exactly want, as the agent's client
// does.
func (r *runner) setListeners(ctx context.Context, name string, want []agent.Listener) (open []agent.Listener, gen uint64, err error) {
	err = r.ask(ctx, agentOf(name), answerWait, func(ctx context.Context) error {
		var err error
		open, gen, err = r.sessions[name].SetListeners(ctx, want)
		return err
	})
	return open, gen, err
}

// moved reads each node's generation again, on the session that declared
// it, and says why a node's listeners can't be vouched for: a changed
// generation, a session that's gone, or an agent that stopped answering. What
// that node served is then UNKNOWN. It asks every node at once, so silent ones
// cost one limit between them.
func (r *runner) moved(ctx context.Context) map[string]string {
	out := map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for name, s := range r.sessions {
		wg.Go(func() {
			var gen uint64
			err := r.ask(ctx, agentOf(name), answerWait, func(ctx context.Context) error {
				var err error
				_, gen, err = s.Listeners(ctx)
				return err
			})
			var silent *silentError
			why := ""
			switch {
			case errors.As(err, &silent):
				why = silent.Error() + ", so its listeners can't be vouched for"
			case err != nil:
				why = fmt.Sprintf("lost the session with %s's agent, so its listeners can't be vouched for: %v", name, err)
			case gen != r.gens[name] && r.silent[name]:
				why = fmt.Sprintf("%s's agent didn't answer when tailsuite opened or closed its own listeners there, so its listeners can't be vouched for", name)
			case gen != r.gens[name]:
				why = fmt.Sprintf("%s's listeners changed during the run (another tailsuite process declared a different set)", name)
			default:
				return
			}
			mu.Lock()
			defer mu.Unlock()
			out[name] = why
		})
	}
	wg.Wait()
	return out
}

func (r *runner) pair(ctx context.Context, pt suite.Planned, pp suite.PlannedPair) PairResult {
	if r.overHTTP(pp, pt.Port) {
		pp.Probe = agent.ProtoHTTP
	}
	pr := PairResult{From: pp.From, To: pp.To, Through: pp.Through, Probe: pp.Probe}
	if len(pp.Needs.Refused) > 0 {
		pr.Result, pr.Reason, pr.Refusals, pr.Cause = Refused, strings.Join(pp.Needs.Refused, "; "), pp.Needs.Refusals, pp.Needs.Cause()
		return pr
	}
	switch {
	case pt.Expect == suite.Check:
		pr.Result, pr.Reason, pr.Cause = Refused, expectsACheck, "needs-ssh"
		return pr
	case pt.SSH != "":
		// Before the route: a machine behind a router has no SSH server for the
		// login, whether its route is on or not.
		h := r.login(ctx, pp, pt.SSH)
		pr.Halves = []HalfResult{h}
		pr.Result, pr.Reason, pr.Cause = judgeLogin(pt.Expect, pt.SSH, h)
		return pr
	case pp.NoRoute != "":
		// Nobody gets there, so nothing would be shown of the policy.
		pr.Result, pr.Reason, pr.Cause = Unknown, pp.NoRoute, suite.CauseRouteNotEnabled
		return pr
	}
	for _, proto := range pt.Protocols {
		pr.Halves = append(pr.Halves, r.half(ctx, pt.Test, pp, proto))
	}
	pr.Result, pr.Reason, pr.Cause = judge(pt.Expect, pr.Halves)
	// Whoever opened only a port will wonder: the policy doesn't say ping.
	if pr.Result == Fail && slices.ContainsFunc(pr.Halves, func(h HalfResult) bool { return h.Protocol == "icmp" && h.Saw == sawReached }) {
		pr.Reason += fmt.Sprintf(". Tailscale lets a ping through when any rule opens anything from %s to %s", pp.From, pp.To)
	}
	return pr
}

// half probes one protocol of a pair, and says what the traffic did.
// Everything about it is that protocol's own: its listener, its probe, what
// the target's filter admits, and its positive control.
func (r *runner) half(ctx context.Context, pt suite.Test, pp suite.PlannedPair, proto string) HalfResult {
	h, port := HalfResult{Protocol: proto}, pt.Port
	if slices.Contains(pp.NoListener, proto) {
		h.Saw, h.Reason, h.Cause = sawUnknown, noListener(pt, pp, proto), "no-listener"
		return h
	}
	if h.Probe = pp.ProbeFor(proto); h.Probe == "" {
		h.Saw, h.Reason, h.Cause = sawUnknown, "tailsuite sends TCP, UDP and pings, and has "+suite.NoProbe(proto), "no-probe"
		return h
	}
	if h.Probe == agent.ProtoSSH && !r.nodes[pp.To].SSH {
		h.Probe, h.Saw, h.Reason, h.Cause = "", sawUnknown, noSSHServer(pp), suite.CauseNoSSHServer
		return h
	}
	res, err := r.probe(ctx, pp.From, pp.To, port, h.Probe)
	if err != nil {
		h.Saw, h.Reason, h.Cause = sawUnknown, err.Error(), "probe-error"
		return h
	}
	h.Outcome = &res
	if h.Saw, h.Reason, h.Cause = r.saw(ctx, h.Probe, res, pp.To); h.Saw == sawBlocked {
		r.block(ctx, pp, port, &h)
	}
	return h
}

// block asks for the rest of what shows that the policy blocked a probe, and
// makes the half unknown when some of it is missing.
func (r *runner) block(ctx context.Context, pp suite.PlannedPair, port int, h *HalfResult) {
	if m, ok := r.machines[pp.To]; ok {
		r.blockOnLAN(ctx, pp, m, port, h)
		return
	}
	// A block the target's own filter says shouldn't happen isn't the
	// policy's: it's the lab (a peer not yet set up, a lost packet). It
	// can't be a proven deny.
	f, err := r.filter(ctx, pp.To)
	if cause, why := labsFault(f, err, h.Protocol, uint16(port), r.nodes[pp.From].IPv4, r.nodes[pp.To].IPv4); why != "" { //nolint:gosec // G115: checked when the suite loaded
		h.Saw, h.Reason, h.Cause = sawUnknown, "blocked, but "+why+", so the block may not be the policy's", cause
		return
	}
	if h.Control = r.control(ctx, pp, port, h.Protocol, h.Probe); h.Control.Alive {
		return
	}
	h.controlDead(pp.To)
}

// controlDead makes a blocked half unknown, for a control that didn't answer.
func (h *HalfResult) controlDead(to string) {
	dead := map[string]string{
		"tcp":  " alive on that port, so a dead service",
		"udp":  " alive on that UDP port, so a dead service",
		"icmp": " answering a ping, so a target that answers none",
	}[h.Protocol]
	if h.Probe == agent.ProtoSSH {
		dead = "'s SSH server running, so a dead one"
	}
	h.Saw, h.Reason, h.Cause = sawUnknown, "blocked, but the positive control couldn't show "+to+dead+" can't be ruled out", "control-dead"
}

// noListener says why one half of a test wasn't probed, and the ways out: have
// the lab listen, or have a test of two protocols say it's about the other one
// only.
func noListener(pt suite.Test, pp suite.PlannedPair, proto string) string {
	field := "devices." + pp.To
	if pp.Through != nil {
		field = "lans." + pp.Through.LAN + ".hosts." + pp.To
	}
	out := fmt.Sprintf("nothing listens on %s %s %d in the lab; add `{ %s: %d }` to %s.listen", pp.To, strings.ToUpper(proto), pt.Port, proto, pt.Port, field)
	if len(pt.Protocols) < 2 {
		return out
	}
	other := map[string]string{"tcp": "udp", "udp": "tcp"}[proto]
	say := fmt.Sprintf("the policy's test `\"proto\": \"%s\"`", other)
	if pt.Source != suite.SourcePolicy {
		say = "the test `probe: " + other + "`"
	}
	return out + ", or give " + say + " if only " + strings.ToUpper(other) + " matters"
}

// probe sends one probe to a port, or a ping. It never tries a login: on an SSH
// server it only reads the first line, which says that the network lets the
// source in. tryLogin is for the rest.
func (r *runner) probe(ctx context.Context, from, to string, port int, probe string) (agent.ProbeResult, error) {
	spec := agent.ProbeSpec{Proto: probe, Port: port}
	switch probe {
	case "http":
		spec.Path = "/"
	case "icmp":
		spec.Port = 0
	}
	return r.send(ctx, from, to, spec)
}

// send sends a probe through the tailnet or not at all: without Via, a
// node with another way out could reach the target, or something else, past
// the policy. The one exception is a router's control of a machine on its own
// LAN, or an exit node's of the stand-in for the internet, which goes through its
// interface there or not at all. Every probe of a run
// goes through here, controls and logins included, so this is where two devices'
// first probes are put in order.
func (r *runner) send(ctx context.Context, from, to string, spec agent.ProbeSpec) (agent.ProbeResult, error) {
	src, ok := r.sessions[from]
	if !ok {
		return agent.ProbeResult{}, fmt.Errorf("no session with %s", from)
	}
	// end is the device at the other end of the tunnel: the router, for a machine.
	addr, end, via := r.nodes[to].IPv4, to, engine.TailnetInterface
	if m, ok := r.machines[to]; ok {
		addr, end = m.IPv4, m.Router
		if from == m.Router {
			addrs, err := r.addrsOf(ctx, from)
			if err != nil {
				return agent.ProbeResult{}, err
			}
			if via = interfaceWith(addrs, m.RouterIP); via == "" {
				network := "the LAN " + m.LAN
				if r.isStandIn(to) {
					network = fmt.Sprintf("%s, the network of %s", m.Range, theStandIn)
				}
				return agent.ProbeResult{}, fmt.Errorf("%s has no interface on %s", from, network)
			}
		}
	}
	if !addr.IsValid() {
		return agent.ProbeResult{}, fmt.Errorf("%s has no address in the lab", to)
	}
	spec.Host, spec.Via, spec.Timeout = addr.String(), via, agent.Duration(r.cfg.ProbeTimeout)
	over := r.oneEndFirst(ctx, from, end) // before ask, whose limit is the node's own
	var res agent.ProbeResult
	err := r.ask(ctx, agentOf(from), r.cfg.ProbeTimeout+answerWait, func(ctx context.Context) error {
		// The client may still send what's asked for once ctx is over, and
		// this probe's turn may not have come.
		err := ctx.Err()
		if err == nil {
			res, err = src.Probe(ctx, spec)
		}
		return err
	})
	// An error may be a probe that never left, as with no route.
	over(err == nil && res.Outcome != agent.Error)
	return res, err
}

// saw is read, and for a ping or an SSH server also who answered. Neither names
// itself: the answer is tied to the probed address, and Tailscale takes a packet
// only from the peer that owns its source address. So it's the target's
// only if the target holds that address, which its own agent says (0049).
func (r *runner) saw(ctx context.Context, probe string, res agent.ProbeResult, to string) (saw, reason, cause string) {
	saw, reason, cause = read(probe, res, to)
	if cause == "target-refused" && probe == "udp" && r.isStandIn(to) { // lab.yaml has no line for it
		reason = "port unreachable came back: nothing listened, though this run had " + theStandIn + " open a UDP listener there"
	}
	answered := map[string]string{"icmp": "the ping was answered", agent.ProtoSSH: "an SSH server answered"}[probe]
	if answered == "" || saw != sawReached {
		return saw, reason, cause
	}
	switch holds, err := r.holdsItsAddress(ctx, to); {
	case err != nil:
		return sawUnknown, fmt.Sprintf("%s, but %s's agent couldn't say whether the address is its own: %v", answered, to, err), "probe-error"
	case !holds:
		return sawUnknown, fmt.Sprintf("%s, but not by %s: it doesn't hold that address", answered, to), "other-peer"
	}
	return sawReached, "", ""
}

// holdsItsAddress says whether a node has the address the lab gives it: on its
// tailnet interface or, for a machine behind a router, which has no such
// interface, on any.
func (r *runner) holdsItsAddress(ctx context.Context, name string) (bool, error) {
	addrs, err := r.addrsOf(ctx, name)
	if m, ok := r.machines[name]; ok {
		return interfaceWith(addrs, m.IPv4) != "", err
	}
	return slices.Contains(addrs[engine.TailnetInterface], r.nodes[name].IPv4), err
}

// interfaceWith is the interface that has an address, or "".
func interfaceWith(addrs map[string][]netip.Addr, addr netip.Addr) string {
	for _, iface := range slices.Sorted(maps.Keys(addrs)) {
		if slices.Contains(addrs[iface], addr) {
			return iface
		}
	}
	return ""
}

// addrsOf asks a node's own agent, through the sandbox and never the network,
// for the addresses of each of its interfaces. It asks once per run; a question
// that failed is asked again, unless the agent stopped answering.
func (r *runner) addrsOf(ctx context.Context, name string) (map[string][]netip.Addr, error) {
	defer r.turn("address " + name)()
	r.mu.Lock()
	addrs, ok := r.addrs[name]
	r.mu.Unlock()
	if ok {
		return addrs, nil
	}
	s, ok := r.sessions[name]
	if !ok {
		return nil, fmt.Errorf("no session with %s", name)
	}
	var hello agent.Hello
	if err := r.ask(ctx, agentOf(name), answerWait, func(ctx context.Context) error {
		var err error
		hello, err = s.Hello(ctx)
		return err
	}); err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.addrs[name] = hello.Addrs
	r.mu.Unlock()
	return hello.Addrs, nil
}

// read turns an agent's outcome into what the traffic did, and a cause
// when it's unknown. A deny has two forms (0025): a drop between peers is
// a timeout; between nodes the policy gives no path, there's no route at
// all, and nothing is sent. Neither is a deny by itself: see half.
func read(probe string, res agent.ProbeResult, to string) (saw, reason, cause string) {
	switch {
	case res.Outcome == agent.Success && (res.Peer == to || probe == "icmp" || probe == agent.ProtoSSH): // see saw
		return sawReached, "", ""
	case res.Outcome == agent.Success && probe == "udp" && res.Peer == "":
		return sawUnknown, "something answered, but no answer carried this probe's value, so none can be told to be " + to + "'s", "other-peer"
	case res.Outcome == agent.Success:
		return sawUnknown, fmt.Sprintf("something answered, but not %s (peer %q)", to, res.Peer), "other-peer"
	case res.Outcome == agent.Timeout && res.Connected:
		return sawUnknown, "the connection opened, then nothing answered", "silent"
	case res.Outcome == agent.Timeout && (probe == "udp" || probe == "icmp"):
		return sawBlocked, res.Detail, "" // how many went out, and for how long
	case res.Outcome == agent.Timeout:
		return sawBlocked, "dropped: no answer", ""
	case res.Outcome == agent.Error && res.NoRoute:
		return sawBlocked, "no route: the policy gives the two devices no path, so they aren't peers", ""
	case res.Outcome == agent.Refused && probe == "udp":
		return sawUnknown, "port unreachable came back: nothing listened, though lab.yaml declares a UDP listener there", "target-refused"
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
// filter. It's done once per target, port and probe: what answers over TCP
// says nothing about UDP, or about pings. An SSH server has its own: sshControl.
func (r *runner) control(ctx context.Context, pp suite.PlannedPair, port int, proto, probe string) *Control {
	key := fmt.Sprintf("%s:%d:%s", pp.To, port, probe)
	defer r.turn("control " + key)()
	r.mu.Lock()
	if c, ok := r.controls[key]; ok {
		r.mu.Unlock()
		return c
	}
	r.mu.Unlock()

	c := &Control{}
	try := func(from string) bool { return r.tryControl(ctx, c, from, pp.To, port, probe) }
	if probe == agent.ProtoSSH {
		r.sshControl(ctx, pp.To, c, try)
	} else {
		allowed := r.admitted(ctx, pp.To, proto, uint16(port)) //nolint:gosec // G115: a port, checked when the suite loaded
		if !slices.ContainsFunc(allowed, func(from string) bool { return from != pp.From && from != pp.To && try(from) }) {
			try(pp.To)
		}
	}
	r.mu.Lock()
	r.controls[key] = c
	r.mu.Unlock()
	return c
}

// tryControl probes a target from one node, notes on the control what came of it,
// and says whether the target answered.
func (r *runner) tryControl(ctx context.Context, c *Control, from, to string, port int, probe string) bool {
	res, err := r.probe(ctx, from, to, port, probe)
	if err != nil {
		return false
	}
	c.From, c.Outcome = from, &res
	saw, _, _ := r.saw(ctx, probe, res, to)
	c.Alive = saw == sawReached
	return c.Alive
}

// admitted lists the lab nodes whose addresses the target's compiled
// filter admits on port, over a protocol, by name.
func (r *runner) admitted(ctx context.Context, to, proto string, port uint16) []string {
	f, err := r.filter(ctx, to)
	if err != nil {
		return nil
	}
	addrs := map[string]netip.Addr{}
	for name, n := range r.nodes {
		addrs[name] = n.IPv4
	}
	return filterAdmits(f, proto, port, addrs, r.nodes[to].IPv4)
}

// turn waits until no one else is working out what key names, and returns
// what ends the caller's turn. Whoever waited finds the answer already
// there, instead of every probe to a node reading its filter at once.
func (r *runner) turn(key string) (done func()) {
	r.mu.Lock()
	t := r.busy[key]
	if t == nil {
		t = make(chan struct{}, 1)
		r.busy[key] = t
	}
	r.mu.Unlock()
	t <- struct{}{}
	return func() { <-t }
}

// filter reads a node's compiled filter, once per run.
func (r *runner) filter(ctx context.Context, name string) (engine.Filter, error) {
	return readOnce(ctx, r, "filter", name, r.filters, r.cfg.Lab.CompiledFilter)
}

// readOnce reads something from a node's tailscaled, once per run, and keeps it in
// got. After a read that failed the next caller tries again, up to filterTries
// reads; one that never came back isn't tried again (0061).
func readOnce[T any](ctx context.Context, r *runner, what, name string, got map[string]T, read func(context.Context, engine.Node) (T, error)) (T, error) {
	key := what + " " + name
	defer r.turn(key)()
	r.mu.Lock()
	v, ok := got[name]
	unread := r.unread[key]
	r.mu.Unlock()
	if ok {
		return v, nil
	}
	if len(unread) >= filterTries {
		return v, unread[len(unread)-1]
	}
	err := r.ask(ctx, tailscaledOf(name), filterWait, func(ctx context.Context) error {
		var err error
		v, err = read(ctx, r.nodes[name])
		return err
	})
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case err == nil:
		got[name] = v
	case ctx.Err() == nil: // a read cut short by the phase's end says nothing of the node
		r.unread[key] = append(unread, err)
	}
	return v, err
}

// labsFault says why a blocked probe may be the lab's fault rather than
// the policy's, or "" when the target's filter rules that out. It gives
// the benefit of the doubt toward the lab: an unreadable filter, or a rule
// that might admit the source (a source or destination it can't parse),
// is enough. A deny is proven only when the filter shows nothing that
// could have let the probe in.
func labsFault(f engine.Filter, err error, proto string, port uint16, from, to netip.Addr) (cause, why string) {
	if err != nil {
		return "filter-unreadable", "the target's compiled filter couldn't be read"
	}
	mayAdmit := map[string]string{
		"tcp":  "the target's compiled filter may admit the source on that port",
		"udp":  "the target's compiled filter may admit the source on that UDP port",
		"icmp": "the target's compiled filter may admit the source to something, and a ping gets through wherever anything does",
	}[proto]
	// Tailscale lets a ping in for a source it admits by capability, whatever the
	// rule's destination.
	byCapability := proto == "icmp" && slices.ContainsFunc(f.Rules, engine.FilterRule.SrcUnreadable)
	if byCapability || f.Admits(from, map[string]int{"tcp": 6, "udp": 17}[proto], port, to) {
		return "filter-may-admit", mayAdmit
	}
	return "", ""
}

// carries says whether a filter's rule is about a protocol. Every rule is
// about pings, whatever protocols it names: Tailscale lets a ping through as
// soon as a rule opens anything between the two (0049).
func carries(fr engine.FilterRule, proto string) bool {
	number := map[string]int{"tcp": 6, "udp": 17}[proto]
	return proto == "icmp" || len(fr.IPProto) == 0 || slices.Contains(fr.IPProto, number)
}

// covers says whether a destination's ports include the probe's. Any port
// will do for a ping, which has none.
func covers(d engine.DstPort, proto string, port uint16) bool {
	return proto == "icmp" || (d.Ports.First <= port && port <= d.Ports.Last)
}

// filterAdmits lists, by name, the nodes a filter certainly admits to the
// target's address, over a protocol and on a port.
func filterAdmits(f engine.Filter, proto string, port uint16, nodes map[string]netip.Addr, target netip.Addr) []string {
	var out []string
	for name, a := range nodes {
		if slices.ContainsFunc(f.Rules, func(fr engine.FilterRule) bool {
			return reachesOn(fr, proto, port, target) && admitsOnly(fr, a)
		}) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// reachesOn says whether a rule allows a protocol to port on the target's
// address, not only on some destination.
func reachesOn(fr engine.FilterRule, proto string, port uint16, target netip.Addr) bool {
	return carries(fr, proto) && slices.ContainsFunc(fr.DstPorts, func(d engine.DstPort) bool {
		return covers(d, proto, port) && (d.IP == "*" || admitsOnly(engine.FilterRule{SrcIPs: []string{d.IP}}, target))
	})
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

// expectsACheck is why a test that expects an SSH check is REFUSED.
var expectsACheck = fmt.Sprintf("it expects an SSH check, which tailsuite can't judge yet (#%d)", checkIssue)

// judge turns a pair's halves into its result (0015) and its cause. For a
// test with two protocols, an allow passes when either half got through
// and fails when both were blocked; a deny passes when both were blocked
// and fails when either got through. Anything between is UNKNOWN. A login has
// its own: judgeLogin.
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
	// through names what a deny let through.
	through := func() string {
		var out []string
		for _, h := range halves {
			switch {
			case h.Saw != sawReached:
			case h.Protocol == "icmp":
				return "the ping got through" // always a half on its own
			default:
				out = append(out, strings.ToUpper(h.Protocol))
			}
		}
		return "the traffic got through over " + strings.Join(out, " and ")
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
			return Fail, "expected deny, and " + through(), "halves"
		case blocked == len(halves):
			return Pass, "", "halves"
		}
	default:
		return Refused, expectsACheck, "needs-ssh"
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
				return want, p.name() + ": " + p.Reason
			}
		}
	}
	if len(pairs) == 0 {
		return Unknown, "no device pair to probe"
	}
	return Pass, ""
}

// exitCode is 0015's, from the tests alone: 1 for a FAIL; 2 when none was
// proven, or when any is unproven under strict; else 0. settleExit adds the
// baseline pack.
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
