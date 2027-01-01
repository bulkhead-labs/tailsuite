package runner

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// Baseline is what tailsuite's own checks found (decision 0053). They aren't
// tests: they never count in Summary, the matrix or the headline.
type Baseline struct {
	// Fails says a finding fails the run, as the profile's findings: has it.
	Fails   bool            `json:"fails"`
	Checks  []BaselineCheck `json:"checks"`
	Summary BaselineSummary `json:"summary"`

	planned *suite.Baseline
	paths   []CellResult // one for each of planned.Paths, in its order
	reading policy.AllowAll
	// matrixClosed says the matrix proved a path closed.
	matrixClosed bool
	// refused is why nothing can be judged at all, or "".
	refused string
}

// BaselineSummary counts the checks by result.
type BaselineSummary struct {
	Findings int `json:"findings"`
	Clean    int `json:"clean"`
	Unknown  int `json:"unknown"`
	Refused  int `json:"refused"`
	Skipped  int `json:"skipped"`
}

// BaselineResult is what one check says.
type BaselineResult string

// The four results, in the order they win.
const (
	// Finding: traffic got through where the check says it shouldn't. For
	// Funnel, the policy file says so.
	Finding BaselineResult = "finding"
	// BaselineRefused: no finding, and at least one path that can't be judged,
	// for the engine's sake or an unclear name's.
	BaselineRefused BaselineResult = "REFUSED"
	// BaselineUnknown: no finding, nothing refused, and something not proven.
	BaselineUnknown BaselineResult = "UNKNOWN"
	// Clean isn't PASS, so nobody counts it as a test. For a check of the
	// file it says nothing about traffic.
	Clean BaselineResult = "clean"
)

// What a result rests on.
const (
	ProofTraffic = "traffic"
	ProofConfig  = "config" // the policy file alone: no traffic was sent
)

// BaselineCheck is one check's result.
type BaselineCheck struct {
	Name string `json:"name"`
	// Check is admin-ports, wildcard-sources or funnel.
	Check  string         `json:"check"`
	Labels []string       `json:"labels"`
	Result BaselineResult `json:"result,omitempty"`
	Proof  string         `json:"proof,omitempty"`
	// Title is for people. Scripts read Result and Summary.
	Title string `json:"title,omitempty"`
	// Cause and Reason are why a check is REFUSED or UNKNOWN.
	Cause     string      `json:"cause,omitempty"`
	Reason    string      `json:"reason,omitempty"`
	Skipped   string      `json:"skipped,omitempty"`
	SkippedBy *suite.Skip `json:"skippedBy,omitempty"`
	// AllowAll says the finding is an allow-all policy.
	AllowAll bool `json:"allowAll,omitempty"`
	// Summary counts an admin port check's paths.
	Summary *PathSummary   `json:"summary,omitempty"`
	Paths   []BaselinePath `json:"paths,omitempty"`
	// Rules are those with * or autogroup:danger-all as a source, and those
	// nobody can say that of.
	Rules []BaselineRule `json:"rules,omitempty"`
	// Entries are the nodeAttrs entries that allow Funnel.
	Entries []string `json:"entries,omitempty"`
}

// PathSummary counts paths by state. Expected are the open ones a test of
// the project's expects.
type PathSummary struct {
	Open     int `json:"open"`
	Expected int `json:"expected"`
	Closed   int `json:"closed"`
	Unknown  int `json:"unknown"`
	Refused  int `json:"refused"`
}

// BaselinePath is a path as the matrix has one, judged the same way.
type BaselinePath struct {
	CellResult
	// Service is what an admin port usually serves. It never says that
	// service runs there.
	Service string `json:"service,omitempty"`
	// StandIn says lab.yaml declares no listener there, so tailsuite listened
	// itself.
	StandIn bool `json:"standIn,omitempty"`
	// ExpectedBy is the project's test that expects this path open.
	ExpectedBy string `json:"expectedBy,omitempty"`
}

// BaselineRule is one rule with a wildcard source, or one nobody can say that
// of.
type BaselineRule struct {
	// Rule is its pointer, or "" for a policy with neither an acls nor a
	// grants section.
	Rule   string         `json:"rule,omitempty"`
	Result BaselineResult `json:"result"`
	Cause  string         `json:"cause,omitempty"`
	Reason string         `json:"reason,omitempty"`
	Paths  []BaselinePath `json:"paths,omitempty"`

	reached []suite.BaselineTarget // what every other device got through to
}

// standInClose bounds closing the stand-ins, on a context of its own, and
// standInFirst the first of its two tries, so the second always has time left.
const (
	standInClose = 10 * time.Second
	standInFirst = standInClose / 2
)

func newBaseline(planned *suite.Baseline, o suite.Options, reading policy.AllowAll) *Baseline {
	b := &Baseline{Fails: o.Findings == "fail", planned: planned, reading: reading, paths: make([]CellResult, len(planned.Paths))}
	for i, p := range planned.Paths {
		b.paths[i] = newCell(p.Cell)
	}
	return b
}

// baseline runs the pack, after the matrix's own checks. Like the matrix it
// has no error of its own: whatever goes wrong makes a path UNKNOWN or
// REFUSED. unproved is why the lab is already known not to hold this run's
// policy, or "".
func (r *runner) baseline(ctx context.Context, planned *suite.Baseline, reading policy.AllowAll, prog *progress, unproved string) *Baseline {
	b := newBaseline(planned, r.cfg.Options, reading)
	if len(b.paths) > 0 {
		r.baselinePaths(ctx, b, prog, unproved)
	}
	return b
}

func (r *runner) baselinePaths(ctx context.Context, b *Baseline, prog *progress, unproved string) {
	none := func(cause, why string) {
		for i := range b.paths {
			b.paths[i].notProven(cause, why)
			prog.one()
		}
	}
	// What comes before the paths is held to the same time as they are, so an
	// agent that hangs there never eats into what the closing checks need.
	limit, late := r.phaseTime(ctx, "the baseline pack")
	if unproved == "" && r.cfg.Holds != nil && limit > 0 {
		check, cancel := context.WithTimeout(ctx, min(limit, r.cfg.matrixChecks))
		err := r.cfg.Holds(check)
		cut := check.Err() != nil
		cancel()
		switch {
		case err != nil && cut:
			// Nobody said the policy was replaced.
			none("out-of-time", "the check of the policy before the baseline pack didn't finish in time")
			return
		case err != nil:
			unproved = notUnderThisPolicy(err)
			r.replaced = unproved
		}
		limit, late = r.phaseTime(ctx, "the baseline pack")
	}
	if unproved != "" {
		none("unproved", unproved)
		return
	}
	if limit <= 0 {
		none("out-of-time", late)
		return
	}

	defer r.closeStandIns(ctx, b.planned.Paths)
	missing := r.openStandIns(ctx, b.planned.Paths, min(limit, r.cfg.matrixChecks))
	var live []int
	for i, p := range b.planned.Paths {
		if why, ok := missing[listenerKey{p.To, p.Port}]; ok && p.StandIn {
			b.paths[i].notProven("no-stand-in", why)
			prog.one()
			continue
		}
		live = append(live, i)
	}
	// A control from before the pack may have answered through a listener
	// that has since been replaced.
	r.mu.Lock()
	r.controls = map[string]*Control{}
	r.mu.Unlock()

	limit, late = r.phaseTime(ctx, "the baseline pack")
	if r.cfg.BaselineStarts != nil && len(live) > 0 && limit > 0 {
		r.cfg.BaselineStarts(len(live), limit)
	}
	cells := make([]CellResult, len(live))
	for i, at := range live {
		cells[i] = b.paths[at]
	}
	r.probeCells(ctx, cells, limit, late, prog)
	if replaced := r.vouch(ctx, cells, "the baseline pack", "paths"); replaced != nil {
		r.replaced = notUnderThisPolicy(replaced)
		takeBack(cells, "unproved", r.replaced)
	}
	for i, at := range live {
		b.paths[at] = cells[i]
	}
}

type listenerKey struct {
	node string
	port int
}

// standIns are the listeners the paths need that lab.yaml doesn't declare,
// by node.
func standIns(paths []suite.BaselinePath) map[string][]int {
	out := map[string][]int{}
	for _, p := range paths {
		if p.StandIn && !slices.Contains(out[p.To], p.Port) {
			out[p.To] = append(out[p.To], p.Port)
		}
	}
	return out
}

// openStandIns opens the stand-ins beside the declared listeners, each on its
// node's own tailnet address alone, and records each node's new generation.
// It returns why any of them isn't open.
func (r *runner) openStandIns(ctx context.Context, paths []suite.BaselinePath, limit time.Duration) map[listenerKey]string {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	missing := map[listenerKey]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for node, ports := range standIns(paths) {
		wg.Go(func() {
			why := "tailsuite couldn't open its own listener there"
			var open []agent.Listener
			var gen uint64
			s, addr := r.sessions[node], r.nodes[node].IPv4
			if s != nil && addr.IsValid() {
				want := r.declared(node)
				for _, port := range ports {
					want = append(want, agent.Listener{Proto: agent.ProtoTCP, Port: port, Addr: addr.String()})
				}
				var err error
				if open, gen, err = r.setListeners(ctx, node, want); err != nil {
					why += ": " + err.Error()
				}
			} else {
				why += ": " + node + " has no session, or no tailnet address"
			}
			mu.Lock()
			defer mu.Unlock()
			// With no answer the generation is 0, which a node that changed
			// anything never says: its paths are then taken back as moved.
			r.gens[node] = gen
			if gen == 0 {
				r.silent[node] = true
			}
			for _, port := range ports {
				if !slices.ContainsFunc(open, func(l agent.Listener) bool {
					return l.Proto == agent.ProtoTCP && l.Port == port && l.Addr == addr.String()
				}) {
					missing[listenerKey{node, port}] = why
				}
			}
		})
	}
	wg.Wait()
	return missing
}

// closeStandIns puts back the listeners lab.yaml declares, and those alone,
// even when the run was stopped: its sessions are then gone, so it opens
// others. It tries that once on a node that stopped answering too, even one that
// did so just now, in case only its session did: a stand-in left open on up's
// lab outlives the run. It records each node's new generation, for the checks after
// the logins. A node that never answered is silent, as in openStandIns.
func (r *runner) closeStandIns(ctx context.Context, paths []suite.BaselinePath) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), standInClose)
	defer cancel()
	var mu sync.Mutex
	closed := func(node string, gen uint64) {
		mu.Lock()
		defer mu.Unlock()
		if gen == 0 {
			r.silent[node] = true
			return
		}
		r.gens[node] = gen
		delete(r.silent, node)
	}
	var wg sync.WaitGroup
	for node := range standIns(paths) {
		wg.Go(func() {
			if s := r.sessions[node]; s != nil {
				first, cancel := context.WithTimeout(ctx, standInFirst)
				_, gen, err := r.setListeners(first, node, r.declared(node))
				cancel()
				if err == nil {
					closed(node, gen)
					return
				}
			}
			s, err := control.Start(ctx, r.cfg.Sandbox, r.nodes[node].Sandbox)
			if err != nil {
				closed(node, 0)
				return // the node is gone, or the next run declares its own
			}
			defer func() { _ = s.Close() }()
			_, gen, _ := s.SetListeners(ctx, r.declared(node))
			closed(node, gen)
		})
	}
	wg.Wait()
}

// judge works out every check from its paths as they are now, and counts
// them. A finding wins, then REFUSED, then UNKNOWN; clean takes all of it.
func (b *Baseline) judge(matrix *Matrix) {
	b.matrixClosed = matrix != nil && slices.ContainsFunc(matrix.Cells, func(c CellResult) bool { return c.State == CellClosed })
	b.Checks, b.Summary = nil, BaselineSummary{}
	for _, p := range b.planned.Checks {
		c := BaselineCheck{Name: p.Name, Check: p.Check, Labels: p.AllLabels, Skipped: p.Skipped, SkippedBy: p.SkippedBy}
		switch {
		case p.Skipped != "":
		case b.refused != "":
			c.Result, c.Cause, c.Reason = BaselineRefused, causeTofu, b.refused
			c.Paths = b.results(p.Paths)
			c.Title = "Not checked: tofu/ isn't tailsuite's module alone, so this policy may not be what it applies."
		case p.Policy == suite.NoWildcardSource:
			b.judgeWildcards(&c, p)
		case p.Policy == suite.NoFunnel:
			judgeFunnel(&c, p)
		default:
			b.judgePaths(&c, p)
		}
		switch {
		case c.Skipped != "":
			b.Summary.Skipped++
		case c.Result == Finding:
			b.Summary.Findings++
		case c.Result == Clean:
			b.Summary.Clean++
		case c.Result == BaselineRefused:
			b.Summary.Refused++
		default:
			b.Summary.Unknown++
		}
		b.Checks = append(b.Checks, c)
	}
}

// results are paths with what came of them.
func (b *Baseline) results(at []int) []BaselinePath {
	var out []BaselinePath
	for _, i := range at {
		p := b.planned.Paths[i]
		out = append(out, BaselinePath{CellResult: b.paths[i], Service: p.Service, StandIn: p.StandIn, ExpectedBy: p.ExpectedBy})
	}
	return out
}

// judgePaths judges a check that no path but an expected one is open.
func (b *Baseline) judgePaths(c *BaselineCheck, p suite.BaselineCheck) {
	c.Proof, c.Paths = ProofTraffic, b.results(p.Paths)
	var s PathSummary
	unexpected := 0
	for _, path := range c.Paths {
		switch path.State {
		case CellOpen:
			s.Open++
			if path.ExpectedBy != "" {
				s.Expected++
			} else {
				unexpected++
			}
		case CellClosed:
			s.Closed++
		case CellRefused:
			s.Refused++
		default:
			s.Unknown++
		}
	}
	c.Summary = &s
	switch {
	case unexpected > 0:
		c.Result = Finding
	case s.Refused > 0:
		c.Result = BaselineRefused
		c.Cause, c.Reason = firstIn(c.Paths, CellRefused)
	case len(c.Paths) == 0:
		c.Result, c.Cause = BaselineUnknown, "no-path"
	case s.Open+s.Closed < len(c.Paths):
		c.Result = BaselineUnknown
		c.Cause, c.Reason = firstIn(c.Paths, CellUnknown)
	default:
		c.Result = Clean
	}
	c.Title = adminTitle(s, between(b.planned.Beyond))
}

// firstIn is the cause and reason of the first path in a state.
func firstIn(paths []BaselinePath, state CellState) (cause, reason string) {
	for _, p := range paths {
		if p.State == state {
			return p.Cause, p.From + " → " + p.target() + ": " + p.Reason
		}
	}
	return "", ""
}

// judgeWildcards judges the rules with a wildcard source. The file names the
// rule; only traffic makes it a finding.
func (b *Baseline) judgeWildcards(c *BaselineCheck, p suite.BaselineCheck) {
	if p.Unreadable != "" {
		c.Proof, c.Result, c.Cause = ProofConfig, BaselineUnknown, p.Unreadable
		c.Title = "Can't tell whether a rule lets every device in: " + unreadable(p.Unreadable)
		return
	}
	if len(p.Rules) == 0 {
		c.Proof, c.Result = ProofConfig, Clean
		c.Title = "No grant or accepting acl has " + wildcardSource + ". One can still cover every device another way, such as by an address range, and so can several together."
		return
	}
	// With no path worth a probe, the file is all that was read.
	c.Proof = ProofConfig
	for _, r := range p.Rules {
		rule := b.judgeRule(r)
		if slices.ContainsFunc(rule.Paths, func(p BaselinePath) bool { return p.probed() }) {
			c.Proof = ProofTraffic
		}
		c.Rules = append(c.Rules, rule)
	}
	for _, want := range []BaselineResult{Finding, BaselineRefused, BaselineUnknown} {
		i := slices.IndexFunc(c.Rules, func(r BaselineRule) bool { return r.Result == want })
		if i < 0 {
			continue
		}
		c.Result = want
		if want != Finding {
			c.Cause, c.Reason = c.Rules[i].Cause, c.Rules[i].Reason
		}
		break
	}
	c.AllowAll = b.reading.State == policy.AllowAllFound && !b.closed() &&
		slices.ContainsFunc(c.Rules, func(r BaselineRule) bool { return r.Rule == b.reading.Rule && r.Result == Finding })
	c.Title = wildcardTitle(c.Rules)
	if c.AllowAll {
		c.Title = policySentence(b.reading, 0)
	}
}

// closed says whether the run proved any path closed: then no policy is
// called allow-all, as in the headline (0050).
func (b *Baseline) closed() bool {
	return b.matrixClosed || slices.ContainsFunc(b.paths, func(c CellResult) bool { return c.State == CellClosed })
}

// judgeRule judges one rule. It's a finding when, for at least one device it
// opens a port on, every other device got through. A rule the lab never held
// is REFUSED, whatever got through: that was another rule's doing.
func (b *Baseline) judgeRule(r suite.BaselineRule) BaselineRule {
	out := BaselineRule{Rule: r.Rule}
	for _, t := range r.Targets {
		paths := b.results(t.Paths)
		if !slices.ContainsFunc(paths, func(p BaselinePath) bool { return p.State != CellOpen }) {
			out.reached = append(out.reached, t)
		}
		out.Paths = append(out.Paths, paths...)
	}
	has := func(s CellState) bool {
		return slices.ContainsFunc(out.Paths, func(p BaselinePath) bool { return p.State == s })
	}
	switch {
	case r.LeftOut != "":
		out.Result, out.Cause = BaselineRefused, cmp.Or(r.LeftOutCause, suite.CauseEngine)
		out.Reason = "the lab never held this rule, so no traffic there can prove it: " + r.LeftOut
	case len(out.reached) > 0:
		out.Result = Finding
	case has(CellRefused):
		out.Result = BaselineRefused
		out.Cause, out.Reason = firstIn(out.Paths, CellRefused)
	case has(CellUnknown):
		out.Result = BaselineUnknown
		out.Cause, out.Reason = firstIn(out.Paths, CellUnknown)
	case has(CellClosed):
		out.Result, out.Cause, out.Reason = BaselineUnknown, causeClosedPath, "the lab proved a path closed, to a device the rule leads to"
	default:
		out.Result, out.Cause, out.Reason = BaselineUnknown, r.Cause, r.Reason
	}
	return out
}

// judgeFunnel reads what the file says of Funnel. Nothing here is proven by
// traffic, and it always says so.
func judgeFunnel(c *BaselineCheck, p suite.BaselineCheck) {
	c.Proof, c.Entries = ProofConfig, p.Entries
	switch {
	case p.Unreadable != "":
		c.Result, c.Cause = BaselineUnknown, p.Unreadable
		c.Title = "Can't tell whether the policy file allows Funnel: " + unreadable(p.Unreadable)
	case len(p.Entries) > 0:
		c.Result, c.Title = Finding, funnelTitle(p.Entries)
	default:
		c.Result, c.Title = Clean, "No nodeAttrs entry allows Funnel."
	}
}

// unprove takes back every open and closed path. What only the file says
// stands.
func (b *Baseline) unprove(reason string) {
	if b.refused == "" {
		takeBack(b.paths, "unproved", reason)
	}
}

// refuseBaseline is the pack of a run no lab can stand in for: every check
// is REFUSED, those of the file too, because the file may not be what gets
// applied.
func refuseBaseline(planned *suite.Baseline, o suite.Options, reason string) *Baseline {
	b := newBaseline(planned, o, policy.AllowAll{})
	b.refused = reason
	for i := range b.paths {
		c := &b.paths[i]
		c.State, c.Cause, c.Reason = CellRefused, causeTofu, reason
	}
	return b
}

// settleExit works out the exit code (0015, 0053) from the tests, or, in a run
// narrowed to the pack alone, from whether any check ended as a finding or
// clean. Findings and unproven checks change that only when the profile says
// findings: fail.
func (run *Run) settleExit() {
	run.Exit = exitCode(run.Summary, run.Strict)
	b := run.Baseline
	if b == nil {
		return
	}
	s := b.Summary
	if run.packOnly {
		run.Exit = 2
		if s.Findings+s.Clean > 0 {
			run.Exit = 0
		}
	}
	switch {
	case !b.Fails:
	case s.Findings > 0:
		run.Exit = 1
	case run.Exit == 0 && run.Strict && s.Unknown+s.Refused > 0:
		run.Exit = 2
	}
}

// onlyThePack says whether a run was narrowed to checks of the pack, and to
// none of the project's own tests.
func onlyThePack(o suite.Options, planned []suite.Planned, pack *suite.Baseline) bool {
	return pack != nil && (o.Test != "" || o.Run != "" || len(o.Only) > 0) &&
		!slices.ContainsFunc(planned, func(t suite.Planned) bool { return t.Skipped == "" }) &&
		slices.ContainsFunc(pack.Checks, func(c suite.BaselineCheck) bool { return c.Skipped == "" })
}

// unprovenFails says whether the pack's unproven checks made the run exit 2.
func (run *Run) unprovenFails() bool {
	return run.Exit == 2 && run.Baseline != nil && (run.packOnly || run.Baseline.Fails && run.Strict)
}
