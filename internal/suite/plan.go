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
	// Cause is why a test can't be run, as a code for the page: two-spellings,
	// incomplete, unresolved, no-port, same-device, own-lan, own-exit, no-listener,
	// no-ssh-server, or unclear-name for a login that can't be told. Identity is a
	// ResolveError's kind for an unresolved side, named by Side ("from" or "to").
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

// PlannedPair is one device pair of a test, or a device and a machine behind
// another, or a device and the internet.
type PlannedPair struct {
	Pair
	// Through is how the path gets to a machine behind a subnet router, or to the
	// internet, or nil when To is a device.
	Through *Through `json:"through,omitempty"`
	// NoRoute is why nobody could get there, whatever the policy says:
	// the route to it isn't on. The pair is then UNKNOWN on any engine.
	NoRoute string `json:"-"`
	// Probe is the protocol to probe with: the test's, or what listens
	// on the port in lab.yaml, which is ssh for Tailscale's SSH server. In a test of two protocols it's the first
	// one's that something listens for; UDP is always probed as udp, and a
	// ping as icmp. It's empty when there's no probe for what the test names.
	Probe string `json:"probe"`
	// NoListener are the test's protocols that nothing listens for on the
	// port in lab.yaml. They can't be probed: silence there couldn't tell a
	// deny from a service that isn't running.
	NoListener []string `json:"-"`
	Needs      Needs    `json:"-"`
}

// ProbeFor is what one of the test's protocols is probed with, or "" when
// it can't be: nothing listens for it, or there's no probe for it. Each
// protocol has its own, so a listener on one never answers for another.
func (pp PlannedPair) ProbeFor(protocol string) string {
	switch {
	case slices.Contains(pp.NoListener, protocol):
		return ""
	case protocol == "udp" || protocol == "icmp":
		return protocol
	case protocol == "tcp" && slices.Contains([]string{"tcp", "http", "ssh"}, pp.Probe):
		return pp.Probe
	}
	return ""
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
// identities, picks each pair's probe, computes needs, and labels. A
// pair the test only may be about is planned as REFUSED (0056). A test
// without a probe: is about what listens on its port. Tests
// from tests/ that can't be resolved are load errors; the policy's own
// are UNKNOWN instead, since the user didn't write them for the lab.
//
// A LAN changes nothing of a test that isn't about it (0066). A machine that
// "*" or a range takes in has pairs of its own, and no say in the test's
// protocol, its labels or whether the suite loads. Nor does an exit node, or the
// internet behind it (0071).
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
		from, errFrom := r.resolveFor(t, t.From, AsSource)
		to, errTo := r.resolveFor(t, t.To, AsDestination)
		switch {
		case t.Unread.Why != "":
			pt.Cause = t.Unread.Cause
			fail(errors.New(t.Unread.Why))
		case errFrom != nil:
			pt.Cause, pt.Identity, pt.Side = "unresolved", resolveKind(errFrom), "from"
			fail(fmt.Errorf("from %w", errFrom))
		case errTo != nil:
			pt.Cause, pt.Identity, pt.Side = "unresolved", resolveKind(errTo), "to"
			fail(fmt.Errorf("to %w", errTo))
		case t.SSH != "" && loginProblem(t.SSH) != "":
			pt.Cause = CauseUnclearName
			fail(errors.New(loginProblem(t.SSH)))
		case t.Port == 0 && needsPort(t):
			pt.Cause = "no-port"
			fail(fmt.Errorf("its port can't be probed: a test needs one port"))
		default:
			machines, ownLAN := r.MachinePairs(from, to)
			internet, ownExit := r.InternetPairs(from, to)
			devices := r.Pairs(from, to)
			pairs := slices.Concat(devices, machines, internet)
			byItself := r.oneMachine(to) || to.onlyInternet()
			switch {
			case len(pairs) == 0 && ownLAN != "":
				pt.Cause = CauseOwnLAN
				fail(errors.New(ownLAN))
			case len(pairs) == 0 && ownExit != "":
				pt.Cause = CauseOwnExit
				fail(errors.New(ownExit))
			case len(pairs) == 0:
				pt.Cause = "same-device"
				fail(errors.New("its source and destination are the same device, whose traffic to itself never meets a filter"))
			}
			if len(t.Protocols) == 0 {
				about := devices
				if len(devices) == 0 {
					about = machines
				}
				proto, err := settle(p.Lab, t.Port, about)
				switch {
				case err == nil:
					t.Protocols = []string{proto}
				case len(devices) == 0 && !byItself:
					// Another LAN in the range may be all that differs, so it's
					// about both, each for the machines that listen for it.
					t.Protocols = []string{"tcp", "udp"}
				default:
					fail(err)
				}
				if err != nil && t.Protocols == nil {
					break
				}
				pt.Test = t
			}
			for _, pair := range pairs {
				through, noRoute := r.through(pair.To)
				probe, noListener, err := probeFor(p.Lab, t, pair.To, through)
				if !pair.Sure {
					// It's never probed, so it needs no listener.
					n := pl.Needs(t, pair.Pair)
					pl.refuseUnclear(&n, "", pair.Why)
					pt.Pairs = append(pt.Pairs, PlannedPair{Pair: pair.Pair, Through: through, NoRoute: noRoute, Probe: probe, Needs: n})
					continue
				}
				if err != nil && through != nil && !byItself {
					err = nil // UNKNOWN on any engine that gets there
					if t.SSH == "" {
						noListener = t.Protocols
					}
				}
				if err != nil {
					if pt.Cause = "no-listener"; t.SSH != "" {
						pt.Cause = CauseNoSSHServer
					}
					fail(err)
					continue
				}
				pt.Pairs = append(pt.Pairs, PlannedPair{Pair: pair.Pair, Through: through, NoRoute: noRoute, Probe: probe, NoListener: noListener, Needs: pl.Needs(t, pair.Pair)})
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

// transport is what carries a probe: tcp for http, and otherwise itself.
func transport(probe string) string { return project.Listen{Proto: probe}.Transport() }

// needsPort says whether a test can't be probed without a port. A ping has
// none, and nor may a protocol there's no probe for.
func needsPort(t Test) bool {
	return len(t.Protocols) == 0 || slices.ContainsFunc(t.Protocols, func(p string) bool { return p == "tcp" || p == "udp" })
}

// CauseNoSSHServer: a login on a device that runs no SSH server, or on a machine
// behind a router, which can't run Tailscale's, as a cause code.
const CauseNoSSHServer = "no-ssh-server"

// NoServerBehind is why there's no login to test on a machine behind a router.
// No line in lab.yaml can give it one.
func NoServerBehind(machine string, by Through) string {
	if by.Internet {
		return fmt.Sprintf("the internet is behind %s, and no Tailscale SSH server is there to log in to", by.Router)
	}
	return fmt.Sprintf("%s is behind %s and runs no Tailscale, so it has no Tailscale SSH server to log in to", machine, by.Router)
}

// listenersOn are what lab.yaml says listens on a port of a device, its SSH
// server included, or of a machine behind one: at most one on each transport.
func listenersOn(lab project.Lab, device string, port int) []project.Listen {
	var out []project.Listen
	for _, l := range lab.Listeners(device) {
		if l.Port == port {
			out = append(out, l)
		}
	}
	return out
}

// forced is the probe: a test gives for what listens on a port. Tailscale's SSH
// server has none of its own: over TCP it's reached as whatever listens there.
func forced(l project.Listen) string {
	if l.Proto == "ssh" {
		return l.Transport()
	}
	return l.Proto
}

// settle works out which protocol a test without a probe: is about, from
// what listens on its port. It never picks between two: a deny proven for
// one protocol would seem to say something about the other.
func settle(lab project.Lab, port int, pairs []Joined) (string, error) {
	proto, on := "", ""
	for _, p := range pairs {
		if !p.Sure {
			continue // never probed
		}
		found := listenersOn(lab, p.To, port)
		if len(found) > 1 {
			return "", fmt.Errorf("%s listens on port %d over both TCP and UDP; say which the test is about, with `probe: %s` or `probe: %s`", p.To, port, forced(found[0]), forced(found[1]))
		}
		if len(found) == 0 {
			continue // probeFor says so
		}
		switch got := found[0].Transport(); {
		case proto == "":
			proto, on = got, p.To
		case got != proto:
			return "", fmt.Errorf("port %d is %s on %s and %s on %s; say which the test is about, with a `probe:`", port, strings.ToUpper(proto), on, strings.ToUpper(got), p.To)
		}
	}
	if proto == "" {
		return "tcp", nil
	}
	return proto, nil
}

// probeFor picks a pair's probe: the test's own, or the protocol of what
// lab.yaml says listens on the port, for the first of the test's protocols
// that something listens for. A port where nothing listens can't tell a
// deny from a dead service, and a TCP listener says nothing about UDP, nor
// a UDP one about TCP. So the protocols nothing listens for are returned
// too, and it's an error if that's all of them. Pings need no listener:
// every device's own kernel answers them.
//
// A login needs the device's SSH server, and never any other listener. Without
// a login, port 22 of such a device is probed as ssh too: only that server can
// answer there, and it says who it is before anyone logs in. A machine behind a
// router, which through is for, has no such server and no probe for a login, and nor
// has the internet, where something listens on whatever the tests ask for.
func probeFor(lab project.Lab, t Test, device string, through *Through) (probe string, noListener []string, err error) {
	found := listenersOn(lab, device, t.Port)
	if t.SSH != "" {
		if through != nil {
			return "", nil, errors.New(NoServerBehind(device, *through) + "; name a device, or test who reaches its port 22, with no login")
		}
		if !slices.ContainsFunc(found, func(l project.Listen) bool { return l.Proto == "ssh" }) {
			return "ssh", nil, fmt.Errorf("%s runs no Tailscale SSH server in the lab, so nobody can log in there; add `ssh: true` under devices.%s in lab.yaml", device, device)
		}
		return "ssh", nil, nil
	}
	if through != nil && through.Internet {
		return internetProbe(t), nil, nil
	}
	for _, proto := range t.Protocols {
		use := ""
		switch proto {
		case "icmp":
			use = "icmp"
		case "tcp", "udp":
			i := slices.IndexFunc(found, func(l project.Listen) bool { return l.Transport() == proto })
			if i < 0 {
				noListener = append(noListener, proto)
				continue
			}
			use = found[i].Proto
			switch {
			case use == "ssh" && t.Probe != "" && t.Probe != forced(found[i]):
				return "", nil, fmt.Errorf("port %d on %s is its Tailscale SSH server, which doesn't speak %s; take out `probe: %s`, or write `ssh:` with a login", t.Port, device, strings.ToUpper(t.Probe), t.Probe)
			case use != "ssh" && t.Probe != "":
				use = t.Probe
			}
		default:
			continue // no probe for it, as the run says
		}
		if probe == "" {
			probe = use
		}
	}
	if len(noListener) < len(t.Protocols) {
		return probe, noListener, nil
	}
	var names, entries []string
	for _, proto := range noListener {
		names = append(names, strings.ToUpper(proto))
		entries = append(entries, fmt.Sprintf("{ %s: %d }", proto, t.Port))
	}
	return "", nil, fmt.Errorf("nothing listens on %s port %d over %s in the lab; add it to lab.yaml, such as `listen: [%s]` under %s", device, t.Port, strings.Join(names, " or "), strings.Join(entries, ", "), lab.ListenField(device))
}

func labels(pt Planned) []string {
	set := map[string]bool{"source:" + pt.Source: true}
	for _, l := range pt.Labels {
		set[l] = true
	}
	for _, p := range pt.devicePairs() {
		for _, proto := range pt.Protocols {
			if probe := p.ProbeFor(proto); probe != "" {
				set["probe:"+probe] = true
			}
		}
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

// devicePairs are the test's paths between devices, which describing a LAN must
// change nothing of (0066), or all its paths when it's about machines alone.
func (pt Planned) devicePairs() []PlannedPair {
	pairs := slices.DeleteFunc(slices.Clone(pt.Pairs), func(p PlannedPair) bool { return p.Through != nil })
	if len(pairs) == 0 {
		return pt.Pairs
	}
	return pairs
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
	// profile still sets the engine, strictness and whether findings fail.
	Test     string
	Strict   bool
	Unproven string // report or fail
	// Findings says whether a baseline finding fails the run: report or fail
	// (0053).
	Findings string
}

// Resolve applies a profile from lab.yaml under flags. With no profile
// named, or one named default that lab.yaml doesn't define, the implicit
// default applies: headscale, every test, unproven: report and findings:
// report.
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
// uses that engine. A name nobody can tell is the same on every engine (0056).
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
		if len(t.Pairs) == 0 {
			continue
		}
		// Whom the test is about is asked of its devices alone, so a LAN takes no
		// warning away.
		unsure := !slices.ContainsFunc(t.devicePairs(), func(p PlannedPair) bool { return !p.Needs.unclear() })
		pairs, unclear := 0, 0
		for _, p := range t.Pairs {
			if p.Needs.unclear() {
				unclear++
			}
			if len(p.Needs.Refused) > 0 {
				pairs++
			}
		}
		switch {
		case unsure:
			out = append(out, fmt.Sprintf("test %q: tailsuite can't tell who it, or a rule it depends on, is about, so no engine ever proves it", t.Name))
		case !sameEngine || pairs < len(t.Pairs):
		case unclear > 0:
			out = append(out, fmt.Sprintf("test %q: every path in it is REFUSED, for what every profile's engine (%s) can't do or for a name tailsuite can't tell, so nothing ever proves it", t.Name, engineName))
		default:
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
