package suite

import (
	_ "embed" // the pack
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

//go:embed baseline.yaml
var baselineYAML []byte

// Baseline is tailsuite's own checks, as a run sees them before anything is
// probed (decision 0053).
type Baseline struct {
	Checks []BaselineCheck
	// Paths are every path the checks need, each once, sorted as the matrix's
	// cells are.
	Paths []BaselinePath
}

// BaselineCheck is one check of the pack, planned.
type BaselineCheck struct {
	// Name, labels, and why it's skipped. It has no pairs of its own.
	Planned
	// Check is what it is: admin-ports, wildcard-sources or funnel.
	Check string
	// Paths are an admin port check's paths, as indexes in Baseline.Paths.
	Paths []int
	// Rules are those with * or autogroup:danger-all as a source, and those a
	// null makes unreadable.
	Rules []BaselineRule
	// Entries are the nodeAttrs entries that allow Funnel, as pointers.
	Entries []string
	// Unreadable is why the policy file can't be vouched for, as one of the
	// policy package's causes, or "".
	Unreadable string
}

// BaselinePath is one path the pack probes. Nothing in it is ever added to
// lab.yaml's own listeners, or to the matrix.
type BaselinePath struct {
	Cell
	// Service is the usual service of an admin port, or "".
	Service string
	// StandIn says lab.yaml declares nothing there, so tailsuite listens
	// itself while the pack runs.
	StandIn bool
	// ExpectedBy is the first of the project's tests that expects the path
	// open, by name.
	ExpectedBy string
}

// BaselineRule is one rule with a wildcard source, or with a null.
type BaselineRule struct {
	// Rule is its pointer, or "" for a policy with neither section.
	Rule string
	// Targets are the devices it certainly opens a port on, each with the
	// paths to it from every other device.
	Targets []BaselineTarget
	// LeftOut is why the engine's copy of the policy leaves the rule out, or
	// "". The lab then never holds it, so no traffic can speak for it, and it
	// has no targets: another rule may open the same paths.
	LeftOut string
	// Cause and Reason say what of the rule no path stands for: ports, null,
	// no-device or no-listener. They're empty when every destination has a
	// target.
	Cause, Reason string
}

// BaselineTarget is a device and port a rule opens, with the paths to it.
type BaselineTarget struct {
	To    string
	Port  int
	Paths []int
}

// BaselineTests are the pack's checks, labelled, for Select to choose from
// with the project's own tests.
func BaselineTests() ([]Planned, error) {
	tests, err := readFile(baselineYAML, "tailsuite's baseline pack", SourceBaseline)
	if err != nil {
		return nil, err
	}
	out := make([]Planned, len(tests))
	for i, t := range tests {
		out[i] = Planned{Test: t}
		out[i].AllLabels = labels(out[i])
	}
	return out, nil
}

// SelectAll is Select over the project's tests and the baseline pack
// together, so a label or a name of either counts. It returns the pack as
// selected, apart from the tests: its checks are never results of theirs.
func SelectAll(tests []Planned, o Options) (pack []Planned, warnings []string, err error) {
	pack, err = BaselineTests()
	if err != nil {
		return nil, nil, err
	}
	for _, t := range tests {
		if slices.ContainsFunc(pack, func(p Planned) bool { return p.Name == t.Name }) {
			return nil, nil, &LoadError{Problems: []error{fmt.Errorf("%s: test %q: the name is taken, by tailsuite's own check; names are unique in a suite", t.Where, t.Name)}}
		}
	}
	all := slices.Concat(tests, pack)
	if warnings, err = Select(all, o); err != nil {
		return nil, warnings, err
	}
	copy(tests, all)
	return all[len(tests):], warnings, nil
}

// BuildBaseline plans the pack's selected checks against a project and one
// engine. tests are the project's own, which say what's meant to be open. A
// check that's skipped plans no path.
func BuildBaseline(p *project.Project, caps engine.Capabilities, low engine.Lowering, tests, pack []Planned) *Baseline {
	b := &baselineBuilder{p: p, pl: NewPlanner(p.Tailnet, caps, low), r: NewResolver(p.Tailnet), at: map[pathKey]int{}}
	b.expect(tests)
	out := &Baseline{}
	for _, t := range pack {
		c := BaselineCheck{Planned: t}
		if len(t.Labels) > 0 {
			c.Check = strings.TrimPrefix(t.Labels[0], "baseline-")
		}
		if t.Skipped == "" {
			switch t.Policy {
			case NoWildcardSource:
				b.wildcards(&c)
			case NoFunnel:
				c.Entries, c.Unreadable = p.Tailnet.Policy.FunnelEntries()
			default:
				c.Paths = b.traffic(t.Test)
			}
		}
		out.Checks = append(out.Checks, c)
	}
	out.Paths = b.sorted(out.Checks)
	return out
}

type pathKey struct {
	Pair
	port int
}

type baselineBuilder struct {
	p        *project.Project
	pl       *Planner
	r        *Resolver
	paths    []BaselinePath
	at       map[pathKey]int
	expected map[pathKey]string
}

// expect notes every path the project's own tests expect open over TCP, by
// the first test that does. It reads what a test says, not what was planned
// for it: a policy test's port may have no listener in the lab, and a test a
// profile skips still says what's meant. A test that pins a condition (when)
// speaks only for devices that meet it, so it doesn't count.
func (b *baselineBuilder) expect(tests []Planned) {
	b.expected = map[pathKey]string{}
	for _, t := range tests {
		if t.Expect != Allow || t.Port == 0 || len(t.When) > 0 || !slices.Contains(t.Protocols, "tcp") {
			continue
		}
		for _, pair := range b.pairs(t.From, t.To) {
			if k := (pathKey{pair, t.Port}); b.expected[k] == "" {
				b.expected[k] = t.Name
			}
		}
	}
}

// pairs are the lab's device pairs for a from and a to, or none.
func (b *baselineBuilder) pairs(from, to string) []Pair {
	f, err1 := b.r.Resolve(from)
	t, err2 := b.r.Resolve(to)
	if err1 != nil || err2 != nil {
		return nil
	}
	return b.r.Pairs(f, t)
}

// traffic plans every pair and port of a check, each a path.
func (b *baselineBuilder) traffic(t Test) []int {
	var out []int
	for _, pair := range b.pairs(t.From, t.To) {
		for _, port := range t.Ports {
			out = append(out, b.path(pair, port))
		}
	}
	return out
}

// path plans one path over TCP, once, to the listener lab.yaml declares on
// the port or else to a stand-in.
func (b *baselineBuilder) path(pair Pair, port int) int {
	k := pathKey{pair, port}
	if i, ok := b.at[k]; ok {
		return i
	}
	l, declared := b.listener(pair.To, port)
	if !declared {
		l = project.Listen{Proto: "tcp", Port: port}
	}
	path := BaselinePath{Cell: b.pl.cell(pair, l), StandIn: !declared, ExpectedBy: b.expected[k]}
	path.Service, _ = AdminPort(path.Protocol, port)
	b.at[k] = len(b.paths)
	b.paths = append(b.paths, path)
	return b.at[k]
}

// listener is what lab.yaml declares on a device's TCP port.
func (b *baselineBuilder) listener(device string, port int) (project.Listen, bool) {
	for _, l := range b.p.Lab.Devices[device].Listen {
		if l.Port == port && ProtocolOf(l.Proto) == "tcp" {
			return l, true
		}
	}
	return project.Listen{}, false
}

// wildcards plans the check for rules with a wildcard source: for each
// device a rule certainly opens a TCP port on, the paths to it from every
// other device.
func (b *baselineBuilder) wildcards(c *BaselineCheck) {
	rules, cause := b.p.Tailnet.Policy.WildcardRules()
	c.Unreadable = cause
	for _, r := range rules {
		c.Rules = append(c.Rules, b.rule(r))
	}
}

func (b *baselineBuilder) rule(r policy.WildcardRule) BaselineRule {
	out := BaselineRule{Rule: r.Rule}
	// What isn't covered, the first problem found: it's why the rule isn't
	// proven when no traffic settles it.
	problem := func(cause, reason string) {
		if out.Cause == "" {
			out.Cause, out.Reason = cause, reason
		}
	}
	switch r.Cause {
	case policy.CausePorts:
		problem(r.Cause, "tailsuite can't read every port of it")
	case policy.CauseNull:
		// Its source may not be every device, so no traffic could settle it.
		problem(r.Cause, "it has a null where a value belongs")
		return out
	}
	if out.LeftOut = b.pl.whyLeftOut(r.Rule); out.LeftOut != "" {
		return out
	}
	open := map[string][]policy.Opening{} // by device
	other := map[string]policy.Opening{}  // by device: opened, but not over TCP
	for _, o := range r.Opens {
		m, err := b.r.Resolve(o.Dst)
		if err != nil || m.Self {
			problem("no-device", "tailsuite can't match one of its destinations to a device in the lab")
			continue
		}
		for _, d := range m.Devices {
			if o.Protocol == "" || o.Protocol == "tcp" {
				open[d] = append(open[d], o)
			} else {
				other[d] = o
			}
		}
	}
	if len(r.Opens) == 0 {
		problem("no-listener", "it opens no port that tailsuite can probe")
	}
	for _, d := range slices.Sorted(maps.Keys(b.p.Lab.Devices)) {
		if len(open[d]) == 0 {
			if o, ok := other[d]; ok {
				problem("no-listener", "it opens no TCP port on "+d+", and tailsuite has no "+o.Protocol+" probe here")
			}
			continue
		}
		port := b.portFor(d, open[d])
		if port == 0 {
			first := max(1, slices.MinFunc(open[d], func(x, y policy.Opening) int { return x.First - y.First }).First)
			problem("no-listener", fmt.Sprintf("the lab listens on none of the ports it opens on %s; `listen: [{ tcp: %d }]` under devices.%s in lab.yaml would let tailsuite try it", d, first, d))
			continue
		}
		t := BaselineTarget{To: d, Port: port}
		for _, from := range slices.Sorted(maps.Keys(b.p.Lab.Devices)) {
			if from != d {
				t.Paths = append(t.Paths, b.path(Pair{From: from, To: d}, port))
			}
		}
		if len(t.Paths) == 0 {
			problem("no-device", "the lab has no other device to try it from")
			continue
		}
		out.Targets = append(out.Targets, t)
	}
	return out
}

// portFor picks the port to probe on a device a rule opens ports on: the
// lowest that lab.yaml declares, or else the lowest admin port, or 0.
func (b *baselineBuilder) portFor(device string, open []policy.Opening) int {
	var declared, admin []int
	for _, l := range b.p.Lab.Devices[device].Listen {
		if ProtocolOf(l.Proto) == "tcp" {
			declared = append(declared, l.Port)
		}
	}
	for port := range adminPorts {
		admin = append(admin, port)
	}
	for _, ports := range [][]int{declared, admin} {
		slices.Sort(ports)
		for _, port := range ports {
			if slices.ContainsFunc(open, func(o policy.Opening) bool { return o.First <= port && port <= o.Last }) {
				return port
			}
		}
	}
	return 0
}

// sorted puts the paths in the matrix's order, and moves the checks' indexes
// with them.
func (b *baselineBuilder) sorted(checks []BaselineCheck) []BaselinePath {
	order := make([]int, len(b.paths))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(x, y int) int { return compareCells(b.paths[x].Cell, b.paths[y].Cell) })
	out := make([]BaselinePath, len(order))
	now := make([]int, len(order))
	for i, was := range order {
		out[i], now[was] = b.paths[was], i
	}
	move := func(paths []int) {
		for i := range paths {
			paths[i] = now[paths[i]]
		}
		slices.Sort(paths)
	}
	for _, c := range checks {
		move(c.Paths)
		for _, r := range c.Rules {
			for _, t := range r.Targets {
				move(t.Paths)
			}
		}
	}
	return out
}
