package suite

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// Planned is a test as a run sees it, before anything is probed.
type Planned struct {
	Test
	// AllLabels are the user's labels and tailsuite's (source:, probe:,
	// needs:), sorted.
	AllLabels []string `json:"labels"`
	// Skipped says why a profile or flag left the test out; empty when
	// it runs. A skipped test is counted, never dropped (0015).
	Skipped string `json:"skipped,omitempty"`
	// SkippedBy is the same reason as fields, for the page to say in
	// plain words.
	SkippedBy *Skip `json:"skippedBy,omitempty"`
	// Unknown is set when the whole test can't be proven in this lab,
	// such as a policy test naming no lab device.
	Unknown string `json:"unknown,omitempty"`
	// Cause is why a test can't be run, as a code for the page: unresolved,
	// no-port, same-device or no-listener. Identity is a ResolveError's kind
	// for an unresolved side, named by Side ("from" or "to").
	Cause    string        `json:"cause,omitempty"`
	Identity string        `json:"identity,omitempty"`
	Side     string        `json:"side,omitempty"`
	Pairs    []PlannedPair `json:"pairs,omitempty"`
}

// Skip is the profile or flag that left a test out.
type Skip struct {
	Flag  string `json:"flag"` // run, only, skip or test
	Value string `json:"value"`
}

// PlannedPair is one device pair of a test.
type PlannedPair struct {
	Pair
	// Probe is the protocol to probe with: the test's, or what listens
	// on the port in lab.yaml.
	Probe string `json:"probe"`
	Needs Needs  `json:"-"`
}

// LoadError is a suite that can't run: exit 3 (0015). It lists every
// problem found.
type LoadError struct{ Problems []error }

func (e *LoadError) Error() string {
	msgs := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		msgs[i] = p.Error()
	}
	return "the suite can't load:\n  " + strings.Join(msgs, "\n  ")
}

// Build plans every test against the project and one engine: it resolves
// identities, picks each pair's probe, computes needs, and labels. Tests
// from tests/ that can't be resolved are load errors; the policy's own
// are UNKNOWN instead, since the user didn't write them for the lab.
func Build(p *project.Project, tests []Test, caps engine.Capabilities, low engine.Lowering) ([]Planned, error) {
	r := NewResolver(p.Tailnet)
	pl := NewPlanner(p.Tailnet, caps, low)
	var out []Planned
	var problems []error
	seen := map[string]string{}
	for _, t := range tests {
		if first, dup := seen[t.Name]; dup {
			problems = append(problems, fmt.Errorf("%s: test %q: the name is taken, by the test at %s; names are unique in a suite", t.Where, t.Name, first))
			continue
		}
		seen[t.Name] = t.Where
		pt := Planned{Test: t}
		fail := func(err error) {
			if t.Source == SourcePolicy {
				if pt.Unknown == "" {
					pt.Unknown = err.Error()
				}
				return
			}
			problems = append(problems, fmt.Errorf("%s: test %q: %w", t.Where, t.Name, err))
		}
		from, errFrom := r.Resolve(t.From)
		to, errTo := r.Resolve(t.To)
		switch {
		case errFrom != nil:
			pt.Cause, pt.Identity, pt.Side = "unresolved", resolveKind(errFrom), "from"
			fail(fmt.Errorf("from %w", errFrom))
		case errTo != nil:
			pt.Cause, pt.Identity, pt.Side = "unresolved", resolveKind(errTo), "to"
			fail(fmt.Errorf("to %w", errTo))
		case t.Port == 0:
			pt.Cause = "no-port"
			fail(fmt.Errorf("its port can't be probed: a test needs one port"))
		default:
			pairs := r.Pairs(from, to)
			if len(pairs) == 0 {
				pt.Cause = "same-device"
				fail(errors.New("its source and destination are the same device, whose traffic to itself never meets a filter"))
			}
			for _, pair := range pairs {
				probe, err := probeFor(p.Lab, t, pair.To)
				if err != nil {
					pt.Cause = "no-listener"
					fail(err)
					continue
				}
				pt.Pairs = append(pt.Pairs, PlannedPair{Pair: pair, Probe: probe, Needs: pl.Needs(t, pair)})
			}
		}
		pt.AllLabels = labels(pt)
		out = append(out, pt)
	}
	if len(problems) > 0 {
		return nil, &LoadError{Problems: problems}
	}
	return out, nil
}

// resolveKind is a ResolveError's kind, for a planned test's Cause fields.
func resolveKind(err error) string {
	var re *ResolveError
	if errors.As(err, &re) {
		return re.Kind
	}
	return ResolveUnknownIdentity
}

// probeFor picks a pair's probe: the test's own, or the protocol of what
// lab.yaml says listens on the port. A port where nothing listens can't
// tell a deny from a dead service.
func probeFor(lab project.Lab, t Test, device string) (string, error) {
	if t.SSH != "" {
		return "ssh", nil
	}
	for _, l := range lab.Devices[device].Listen {
		if l.Port == t.Port {
			if t.Probe != "" {
				return t.Probe, nil
			}
			return l.Proto, nil
		}
	}
	return "", fmt.Errorf("nothing listens on %s port %d in the lab; add it to lab.yaml, such as `listen: [{ tcp: %d }]` under devices.%s", device, t.Port, t.Port, device)
}

func labels(pt Planned) []string {
	set := map[string]bool{"source:" + pt.Source: true}
	for _, l := range pt.Labels {
		set[l] = true
	}
	for _, p := range pt.Pairs {
		set["probe:"+p.Probe] = true
		for _, c := range p.Needs.All {
			set["needs:"+string(c)] = true
		}
	}
	out := make([]string, 0, len(set))
	for l := range set {
		out = append(out, l)
	}
	slices.Sort(out)
	return out
}

// Options choose what runs (0015). Flags override the profile.
type Options struct {
	Profile string
	Engine  string
	Only    []string
	Skip    []string
	Run     string
	// Test selects one test by exact name, alone; the page's "Run this test".
	// There is no CLI flag for it. It ignores only, skip and run so a
	// profile's skip can't turn a one-test run into a run of nothing; the
	// profile still sets the engine and strictness.
	Test     string
	Strict   bool
	Unproven string // report or fail
	// Findings says whether a baseline finding fails the run: report or fail
	// (0053).
	Findings string
}

// Resolve applies a profile from lab.yaml under flags. With no profile
// named, or one named default that lab.yaml doesn't define, the implicit
// default applies: headscale, every test, and unproven: report.
func Resolve(lab project.Lab, flags Options) (Options, error) {
	name := flags.Profile
	if name == "" {
		name = "default"
	}
	prof, ok := profilesOf(lab)[name]
	if !ok {
		return Options{}, fmt.Errorf("no profile %q in lab.yaml", name)
	}
	o := Options{Profile: name, Engine: prof.Engine, Only: prof.Only, Skip: prof.Skip, Unproven: prof.Unproven, Findings: prof.Findings}
	if flags.Engine != "" {
		o.Engine = flags.Engine
	}
	if len(flags.Only) > 0 {
		o.Only = flags.Only
	}
	if len(flags.Skip) > 0 {
		o.Skip = flags.Skip
	}
	o.Run = flags.Run
	o.Test = flags.Test
	if o.Engine == "" {
		o.Engine = "headscale"
	}
	if o.Unproven == "" {
		o.Unproven = "report"
	}
	if o.Findings == "" {
		o.Findings = "report"
	}
	o.Strict = flags.Strict || o.Unproven == "fail"
	return o, nil
}

// profilesOf is lab.yaml's profiles plus the implicit default, consistent
// with Resolve and the page's profile list. The map is a copy: the implicit
// default isn't added to the lab.
func profilesOf(lab project.Lab) map[string]project.Profile {
	profiles := make(map[string]project.Profile, len(lab.Profiles)+1)
	for name, p := range lab.Profiles {
		profiles[name] = p
	}
	if _, ok := profiles["default"]; !ok {
		profiles["default"] = project.Profile{}
	}
	return profiles
}

// Select marks what the options leave out. An --only label or a --run
// pattern that matches no test is an error (exit 3): a typo would
// otherwise run nothing. A --skip label no test has is only a warning.
func Select(tests []Planned, o Options) (warnings []string, err error) {
	if o.Test != "" {
		if !slices.ContainsFunc(tests, func(t Planned) bool { return t.Name == o.Test }) {
			return nil, &LoadError{Problems: []error{fmt.Errorf("test %q matches no test in the suite", o.Test)}}
		}
		for i := range tests {
			t := &tests[i]
			if t.Name != o.Test {
				t.Skipped = "test " + o.Test
				t.SkippedBy = &Skip{Flag: "test", Value: o.Test}
			}
		}
		return nil, nil
	}
	var re *regexp.Regexp
	if o.Run != "" {
		if re, err = regexp.Compile(o.Run); err != nil {
			return nil, &LoadError{Problems: []error{fmt.Errorf("--run %q: %w", o.Run, err)}}
		}
	}
	has := func(label string) bool {
		return slices.ContainsFunc(tests, func(t Planned) bool { return slices.Contains(t.AllLabels, label) })
	}
	var problems []error
	for _, l := range o.Only {
		if !has(l) {
			problems = append(problems, fmt.Errorf("only %q matches no test (profile %s, or --only)", l, o.Profile))
		}
	}
	for _, l := range o.Skip {
		if !has(l) {
			warnings = append(warnings, fmt.Sprintf("skip %q matches no test", l))
		}
	}
	if re != nil && !slices.ContainsFunc(tests, func(t Planned) bool { return re.MatchString(t.Name) }) {
		problems = append(problems, fmt.Errorf("--run %q matches no test name", o.Run))
	}
	if len(problems) > 0 {
		return warnings, &LoadError{Problems: problems}
	}
	for i := range tests {
		t := &tests[i]
		switch {
		case re != nil && !re.MatchString(t.Name):
			t.Skipped = "--run " + o.Run
			t.SkippedBy = &Skip{Flag: "run", Value: o.Run}
		case len(o.Only) > 0 && !slices.ContainsFunc(o.Only, func(l string) bool { return slices.Contains(t.AllLabels, l) }):
			t.Skipped = "only " + strings.Join(o.Only, ", ")
			t.SkippedBy = &Skip{Flag: "only", Value: strings.Join(o.Only, ", ")}
		}
		for _, l := range o.Skip {
			if slices.Contains(t.AllLabels, l) {
				t.Skipped = "skip " + l // --skip wins over --only
				t.SkippedBy = &Skip{Flag: "skip", Value: l}
			}
		}
	}
	return warnings, nil
}

// Warnings are 0015's: a test that no profile ever runs, and a test that
// every profile's engine refuses, so nothing ever proves it. Needs were
// computed for one engine, so the second is said only when every profile
// uses that engine.
func Warnings(tests []Planned, lab project.Lab, engineName string) []string {
	profiles := profilesOf(lab)
	sameEngine := true
	for _, p := range profiles {
		e := p.Engine
		if e == "" {
			e = "headscale"
		}
		if e != engineName {
			sameEngine = false
		}
	}
	var out []string
	for _, t := range tests {
		runs := false
		for _, p := range profiles {
			if selects(t, p.Only, p.Skip) {
				runs = true
			}
		}
		if !runs {
			out = append(out, fmt.Sprintf("test %q: no profile in lab.yaml runs it", t.Name))
			continue
		}
		if sameEngine && len(t.Pairs) > 0 && !slices.ContainsFunc(t.Pairs, func(p PlannedPair) bool { return len(p.Needs.Refused) == 0 }) {
			out = append(out, fmt.Sprintf("test %q: every profile's engine (%s) refuses it, so nothing ever proves it", t.Name, engineName))
		}
	}
	return out
}

func selects(t Planned, only, skip []string) bool {
	for _, l := range skip {
		if slices.Contains(t.AllLabels, l) {
			return false
		}
	}
	return len(only) == 0 || slices.ContainsFunc(only, func(l string) bool { return slices.Contains(t.AllLabels, l) })
}
