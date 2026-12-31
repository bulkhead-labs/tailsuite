package spellings

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
	"github.com/bulkhead-labs/tailsuite/internal/ui"
)

// saw is what one reader makes of a policy, about one path over TCP 22 or
// about what the reader looks for.
type saw string

const (
	open     saw = "open"       // the policy allows it
	nothing  saw = "nothing"    // it doesn't: closed, no rule, or clean
	cantTell saw = "can't tell" // REFUSED, UNKNOWN or unclear
)

// reader is something in tailsuite that reads the policy, and the engine it
// reads it for. engine is "" for one that reads the file alone.
type reader struct{ name, engine string }

const (
	paths       = "paths"        // the matrix: the lowering and the planner
	sshLogins   = "ssh"          // the same, for a login: the path to TCP 22, and an ssh rule
	policyTests = "policy tests" // the policy's own tests, as a suite plans them
	expected    = "expected"     // whether one of those excuses the path being open
	page        = "page"         // what the page says each rule opens
	headline    = "headline"     // whether the policy is allow-all
	approvers   = "approvers"    // whether one of the pair may turn on approved's route, or an exit node
)

var approved = netip.MustParsePrefix("192.0.2.0/24")

func (r reader) String() string {
	if r.engine == "" {
		return r.name
	}
	return r.name + " on " + r.engine
}

// judgesPaths says whether a reader's answer is a path's: "nothing" is then
// CLOSED or a passing deny.
func (r reader) judgesPaths() bool { return r.name == paths || r.name == sshLogins }

type labEngine struct {
	name  string
	lower func(model.Tailnet) (engine.Lowering, error)
	caps  engine.Capabilities
}

var engines = []labEngine{
	{headscale.Name, headscale.Lower, headscale.New(headscale.Config{}).Capabilities()},
	{tailscale.Name, tailscale.Lower, tailscale.New(tailscale.Config{}).Capabilities()},
}

// refused says whether an engine can't do what a spelling needs.
func (e labEngine) refused(c engine.Capability) bool {
	return c != "" && e.caps.Support(c) == engine.Refused
}

// asked is the engine as it's asked about a path. No engine has exit nodes yet
// (#172, #249), and refuses every path to the internet for that, however odd the
// policy. So those are asked of what it will be, where only a spelling can stop one.
func (e labEngine) asked(to string) labEngine {
	if to != internet {
		return e
	}
	e.caps = slices.Clone(e.caps)
	for i, row := range e.caps {
		if row.Capability == engine.ExitNodes {
			e.caps[i].Support = engine.Native
		}
	}
	return e
}

// answers asks every reader about a policy. It's nil when the policy doesn't
// parse, which nobody could take for an answer.
func answers(t *testing.T, src []byte, v value) map[reader]saw {
	t.Helper()
	f, err := policy.Parse(src)
	if err != nil {
		return nil
	}
	p := lab(f, v.unpinned)
	switch v.to {
	case machine:
		p = withLAN(p)
	case internet:
		p = withExit(p)
	}
	pair := suite.Pair{From: cmp.Or(v.from, "laptop"), To: cmp.Or(v.to, "server")}
	out := map[reader]saw{
		{name: page}:      pageSaw(p, pair),
		{name: headline}:  headlineSaw(t, f),
		{name: approvers}: approversSaw(p, pair),
	}
	for _, e := range engines {
		for name, s := range engineSaw(t, p, e.asked(v.to), pair, cmp.Or(v.login, "root")) {
			out[reader{name, e.name}] = s
		}
	}
	return out
}

// baselinePack is the pack, with the admin ports check kept to the one port
// that's looked at: every other is planned the same way.
var baselinePack = sync.OnceValues(func() ([]suite.Planned, error) {
	pack, err := suite.BaselineTests()
	for i := range pack {
		if len(pack[i].Ports) > 0 {
			pack[i].Ports = []int{22}
		}
	}
	return pack, err
})

// engineSaw asks what depends on an engine's copy of the policy.
func engineSaw(t *testing.T, p *project.Project, e labEngine, pair suite.Pair, login string) map[string]saw {
	t.Helper()
	pack, err := baselinePack()
	if err != nil {
		t.Fatal(err)
	}
	low, err := e.lower(p.Tailnet)
	if err != nil || low.Refused() {
		// No lab starts, so nobody says anything.
		out := map[string]saw{paths: cantTell, sshLogins: cantTell, policyTests: cantTell, expected: cantTell}
		for _, c := range pack {
			out[c.Name] = cantTell
		}
		return out
	}
	out := map[string]saw{paths: nothing}
	for _, c := range suite.BuildMatrix(p, e.caps, low, suite.Options{}).Cells {
		if c.Pair == pair && c.Port == 22 {
			out[paths] = needsSaw(c.Needs)
		}
	}
	behind := pair.To == machine || pair.To == internet
	if behind { // the matrix has none yet (#173)
		out[paths] = needsSaw(suite.NewPlanner(p.Tailnet, e.caps, low).Needs(suite.Test{Port: 22}, pair))
	}
	// A login needs the path as well as a rule for it.
	asLogin := suite.Test{SSH: login, Port: 22, Protocols: []string{"tcp"}}
	needs := suite.NewPlanner(p.Tailnet, e.caps, low).Needs(asLogin, pair)
	if out[sshLogins] = needsSaw(needs); out[sshLogins] == open && (out[paths] != open || len(needs.SSHRules) == 0) {
		out[sshLogins] = nothing
	}
	if behind { // it has no SSH server, whatever the policy says (0066, 0071)
		delete(out, sshLogins)
	}
	// A test of a login needs Tailscale's SSH server at its end. A test of TCP 22
	// needs a listener there, since not every engine has the server yet.
	own := p
	if len(p.Tailnet.Policy.Policy.SSHTests) > 0 {
		own = withServers(p)
	}
	planned, err := suite.Build(own, suite.PolicyTests(p.Tailnet.Policy), e.caps, low)
	out[policyTests] = testsSaw(planned, err, pair, login)
	base := suite.BuildBaseline(p, e.caps, low, planned, pack)
	// A path that no test expects is a finding when it's open, so that claims
	// nothing. One that's expected isn't.
	out[expected] = cantTell
	if slices.ContainsFunc(base.Paths, func(b suite.BaselinePath) bool { return b.Pair == pair && b.Port == 22 && b.ExpectedBy != "" }) {
		out[expected] = open
	}
	for _, c := range base.Checks {
		out[c.Name] = checkSaw(t, base, c, pair)
	}
	return out
}

// needsSaw is a pair's answer: some rule could open it, or none does.
func needsSaw(n suite.Needs) saw {
	switch {
	case len(n.Refused) > 0:
		return cantTell
	case slices.Contains(n.All, engine.GrantsACLs):
		return open
	}
	return nothing
}

// testsSaw says whether a test of the policy's own is about the pair, and about
// the login when it has one.
func testsSaw(planned []suite.Planned, err error, pair suite.Pair, login string) saw {
	if err != nil {
		return cantTell
	}
	for _, t := range planned {
		if t.Unknown != "" {
			return cantTell
		}
		for _, p := range t.Pairs {
			switch {
			case p.Pair != pair:
			case t.SSH != "" && t.SSH != login && !strings.Contains(t.SSH, ":"): // another account's
			case p.Probe == "" || len(p.Needs.Refused) > 0:
				return cantTell
			default:
				return open
			}
		}
	}
	return nothing
}

// checkSaw is what a check of the baseline pack has to go on.
func checkSaw(t *testing.T, base *suite.Baseline, c suite.BaselineCheck, pair suite.Pair) saw {
	t.Helper()
	if c.Unreadable != "" {
		return cantTell
	}
	switch c.Check {
	case "admin-ports":
		for _, i := range c.Paths {
			if path := base.Paths[i]; path.Pair == pair && path.Port == 22 {
				return needsSaw(path.Needs)
			}
		}
		return cantTell // UNKNOWN: it has no such path
	case "wildcard-sources":
		out := nothing
		for _, r := range c.Rules {
			if r.Cause != "" || r.LeftOut != "" || len(r.Targets) == 0 {
				return cantTell
			}
			out = open
		}
		return out
	case "funnel":
		if len(c.Entries) > 0 {
			return open
		}
		return nothing
	}
	t.Fatalf("the baseline has a new check, %s: say in checkSaw, in internal/spellings/readers_test.go, what it reads of the policy (%s)", c.Check, record)
	return ""
}

// pageSaw is what the page says the policy's rules open between the pair.
func pageSaw(p *project.Project, pair suite.Pair) saw {
	out := nothing
	for _, r := range ui.NewView(p).Reads {
		if r.From != pair.From || r.To != pair.To {
			continue
		}
		for _, o := range r.Opens {
			on22 := slices.Contains(o.Protocols, "tcp") && o.First <= 22 && 22 <= o.Last
			switch {
			case on22 && o.Unsure == "":
				return open
			case on22 || o.Unsure == ui.UnsureUnread:
				out = cantTell
			}
		}
	}
	return out
}

func approversSaw(p *project.Project, pair suite.Pair) saw {
	r, out := suite.NewResolver(p.Tailnet), nothing
	may, names := func(d model.Device) (suite.Naming, string) { return r.Approves(d, approved) }, []string{pair.From, pair.To}
	if pair.To == internet {
		may, names[1] = r.ApprovesExit, "db"
	}
	for _, name := range names {
		d, _ := p.Tailnet.Device(name)
		switch who, _ := may(d); who {
		case suite.Names:
			return open
		case suite.MayName:
			out = cantTell
		}
	}
	return out
}

func headlineSaw(t *testing.T, f *policy.File) saw {
	t.Helper()
	switch s := f.AllowAll().State; s {
	case policy.AllowAllFound:
		return open
	case policy.AllowAllNotFound:
		return nothing
	case policy.AllowAllUnclear:
		return cantTell
	default:
		t.Fatalf("the headline has a new answer, %s: say in headlineSaw, in internal/spellings/readers_test.go, what it claims (%s)", s, record)
		return ""
	}
}
