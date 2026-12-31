package suite

import (
	_ "embed" // the pack
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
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
	// Beyond is the matrix's: the pack leaves out the same paths.
	Beyond bool
}

// BaselineCheck is one check of the pack, planned.
type BaselineCheck struct {
	// Name, labels, and why it's skipped. It has no pairs of its own.
	Planned
	// Check is what it is: admin-ports, wildcard-sources or funnel.
	Check string
	// Paths are an admin port check's paths, as indexes in Baseline.Paths.
	Paths []int
	// Rules are those with * or autogroup:danger-all as a source, and those
	// nobody can say that of.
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

// BaselineRule is one rule with a wildcard source, or one nobody can say that
// of.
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
	// LeftOutCause is the cause code for it: engine, or unclear-name.
	LeftOutCause string
	// Cause and Reason say what of the rule no path stands for: ports, null,
	// form, no-device, no-listener or no-probe. They're empty when every destination has a
	// target.
	Cause, Reason string
}

// BaselineTarget is a device and port a rule opens, with the paths to it.
type BaselineTarget struct {
	To string
	// Protocol is what the paths are probed over: tcp, or udp when the rule
	// opens no TCP port the lab can listen on.
	Protocol string
	Port     int
	Paths    []int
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
	out := &Baseline{Beyond: p.Lab.Beyond()}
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

// pathKey is one path. TCP and UDP on one port are two: neither listens,
// answers or is expected for the other.
type pathKey struct {
	Pair
	protocol string
	port     int
}

type baselineBuilder struct {
	p        *project.Project
	pl       *Planner
	r        *Resolver
	paths    []BaselinePath
	at       map[pathKey]int
	expected map[pathKey]string
}

// expect notes every path the project's own tests expect open, by the first
// test that does, for each protocol the test is about. A ping has no port, so
// it expects none. It reads what a test says, not what was planned
// for it: a policy test's port may have no listener in the lab, and a test a
// profile skips still says what's meant. A test that pins a condition (when)
// speaks only for devices that meet it, so it doesn't count, and nor does one
// nobody can say the meaning of (Unread).
func (b *baselineBuilder) expect(tests []Planned) {
	b.expected = map[pathKey]string{}
	for _, t := range tests {
		if t.Expect != Allow || t.Port == 0 || len(t.When) > 0 || t.Unread.Why != "" {
			continue
		}
		for _, pair := range b.pairs(t.Test) {
			for _, proto := range t.Protocols {
				if k := (pathKey{pair, proto, t.Port}); b.expected[k] == "" {
					b.expected[k] = t.Name
				}
			}
		}
	}
}

// pairs are the lab's device pairs that a test's from and to surely name, or
// none.
func (b *baselineBuilder) pairs(t Test) []Pair {
	from, err1 := b.r.resolveFor(t, t.From, AsSource)
	to, err2 := b.r.resolveFor(t, t.To, AsDestination)
	if err1 != nil || err2 != nil {
		return nil
	}
	var out []Pair
	for _, j := range b.r.Pairs(from, to) {
		if j.Sure {
			out = append(out, j.Pair)
		}
	}
	return out
}

// traffic plans every pair and port of a check, each a path over TCP.
func (b *baselineBuilder) traffic(t Test) []int {
	var out []int
	for _, pair := range b.pairs(t) {
		for _, port := range t.Ports {
			out = append(out, b.path(pair, "tcp", port))
		}
	}
	return out
}

// path plans one path, once, to the listener lab.yaml declares on the port
// for the protocol, or else to a stand-in. Every stand-in is TCP: portFor
// picks a UDP port only where lab.yaml declares one.
func (b *baselineBuilder) path(pair Pair, protocol string, port int) int {
	k := pathKey{pair, protocol, port}
	if i, ok := b.at[k]; ok {
		return i
	}
	l, declared := b.listener(pair.To, protocol, port)
	if !declared {
		l = project.Listen{Proto: protocol, Port: port}
	}
	path := BaselinePath{Cell: b.pl.cell(pair, l), StandIn: !declared, ExpectedBy: b.expected[k]}
	path.Service, _ = AdminPort(path.Protocol, port)
	b.at[k] = len(b.paths)
	b.paths = append(b.paths, path)
	return b.at[k]
}

// listener is what lab.yaml declares on a device's port for a protocol, tcp
// or udp. Its SSH server is one.
func (b *baselineBuilder) listener(device, protocol string, port int) (project.Listen, bool) {
	for _, l := range b.p.Lab.Devices[device].Listeners() {
		if l.Port == port && l.Transport() == protocol {
			return l, true
		}
	}
	return project.Listen{}, false
}

// wildcards plans the check for rules with a wildcard source: for each
// device a rule certainly opens a TCP or UDP port on, the paths to it from
// every other device.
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
	// Its source may not be every device, or it may not accept, so no traffic
	// could settle these two.
	case policy.CauseNull:
		problem(r.Cause, "it has a null where a value belongs")
		return out
	case policy.CauseForm:
		problem(r.Cause, "part of it, or of what it names, is missing or isn't in a form Tailscale's docs give there")
		return out
	}
	if out.LeftOut, out.LeftOutCause = b.pl.whyLeftOut(r.Rule); out.LeftOut != "" {
		return out
	}
	open := map[string][]policy.Opening{} // by device
	other := map[string]policy.Opening{}  // by device: opened, but over neither TCP nor UDP
	var behind []string                   // the machines behind routers it leads to, or may
	internet := false                     // it leads to the internet, or may
	for _, o := range r.Opens {
		m, err := b.r.resolveAsWritten(o.Dst, AsDestination)
		var unclear *ResolveError
		switch {
		case errors.As(err, &unclear) && unclear.Kind == ResolveUnclear:
			problem("no-device", "its destination "+unclear.Error())
			continue
		case err == nil && m.Self:
			problem("no-device", "its destination autogroup:self is each person's own devices, and this check looks only for a device that every other one reaches")
			continue
		case err != nil:
			problem("no-device", "tailsuite can't match one of its destinations to a device in the lab")
			continue
		}
		// The devices it surely names are tried, and one it may name keeps the
		// rule from ever being clean (0056).
		if len(m.Unclear) > 0 {
			problem("no-device", whether("it names "+quoteOdd(o.Dst)+" as a destination", m.Unclear[0].Device, m.Unclear[0].Why))
		}
		behind = slices.Concat(behind, m.Machines, devicesOf(m.UnclearMachines))
		internet = internet || m.internet().Naming != NamesNot
		for _, d := range m.Devices {
			if o.Protocol == "" || o.Protocol == "tcp" || o.Protocol == "udp" {
				open[d] = append(open[d], o)
			} else if was, ok := other[d]; !ok || ping(was.Protocol) {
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
				problem("no-probe", notTried(d, o.Protocol))
			}
			continue
		}
		protocol, port := b.portFor(d, open[d])
		if port == 0 {
			problem("no-listener", noListener(d, open[d]))
			continue
		}
		t := BaselineTarget{To: d, Protocol: protocol, Port: port}
		for _, from := range slices.Sorted(maps.Keys(b.p.Lab.Devices)) {
			if from != d {
				t.Paths = append(t.Paths, b.path(Pair{From: from, To: d}, protocol, port))
			}
		}
		if len(t.Paths) == 0 {
			problem("no-device", "the lab has no other device to try it from")
			continue
		}
		out.Targets = append(out.Targets, t)
	}
	if len(behind) > 0 { // last: what would have a device tried says more
		problem("no-device", "it leads to "+behind[0]+", behind a subnet router, and these checks try devices alone (#173)")
	}
	if internet {
		problem("no-device", "it leads to the internet, behind an exit node, and these checks try devices alone (#173)")
	}
	return out
}

// notTried says why a rule that opens neither TCP nor UDP on a device has no
// path there. A ping that got through would say nothing of the rule: any
// other rule between the two lets it in (0049).
func notTried(device, protocol string) string {
	if ping(protocol) {
		return "it opens only pings on " + device + ", and a ping can't show what this rule does: Tailscale lets one through when any rule opens anything between two devices"
	}
	return "it opens no TCP or UDP port on " + device + ", and tailsuite has " + NoProbe(protocol)
}

// NoProbe says that tailsuite can't send a protocol, which a rule or a policy
// test may give by number.
func NoProbe(protocol string) string {
	if _, err := strconv.Atoi(protocol); err == nil {
		protocol = "protocol " + protocol
	}
	return "no probe for " + protocol
}

// ping says whether a rule's protocol is ICMP, by name or by number.
func ping(protocol string) bool { return protocol == "icmp" || protocol == "1" }

// noListener says what the lab would have to listen on for a rule to be
// tried on a device: the lowest port it opens over TCP, or else over UDP.
func noListener(device string, open []policy.Opening) string {
	lowest := func(protocol string) int {
		first := 0
		for _, o := range open {
			if at := max(1, o.First); opens(o, protocol) && (first == 0 || at < first) {
				first = at
			}
		}
		return first
	}
	tcp, udp := lowest("tcp"), lowest("udp")
	kind, protocol, port := "", "tcp", tcp
	switch {
	case tcp == 0:
		kind, protocol, port = "UDP ", "udp", udp
	case udp == 0:
		kind = "TCP "
	}
	return fmt.Sprintf("the lab listens on none of the %sports it opens on %s; `listen: [{ %s: %d }]` under devices.%s in lab.yaml would let tailsuite try it", kind, device, protocol, port, device)
}

// opens says whether an opening is about a protocol, tcp or udp. One that
// names none is about both.
func opens(o policy.Opening, protocol string) bool {
	return o.Protocol == "" || o.Protocol == protocol
}

// portFor picks what to probe on a device a rule opens ports on: the lowest
// TCP port that lab.yaml declares, or else the lowest admin port, on a
// stand-in, or else the lowest UDP port that lab.yaml declares. The port is 0
// when there's none.
func (b *baselineBuilder) portFor(device string, open []policy.Opening) (protocol string, port int) {
	declared := map[string][]int{}
	for _, l := range b.p.Lab.Devices[device].Listeners() {
		declared[l.Transport()] = append(declared[l.Transport()], l.Port)
	}
	for _, try := range []struct {
		protocol string
		ports    []int
	}{{"tcp", declared["tcp"]}, {"tcp", slices.Collect(maps.Keys(adminPorts))}, {"udp", declared["udp"]}} {
		slices.Sort(try.ports)
		for _, port := range try.ports {
			if slices.ContainsFunc(open, func(o policy.Opening) bool {
				return opens(o, try.protocol) && o.First <= port && port <= o.Last
			}) {
				return try.protocol, port
			}
		}
	}
	return "", 0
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
