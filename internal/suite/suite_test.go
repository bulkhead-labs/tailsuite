package suite

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// Everything here is synthetic.

func startup(t *testing.T) (*project.Project, engine.Lowering) {
	t.Helper()
	p, err := project.Load("testdata/startup")
	if err != nil {
		t.Fatal(err)
	}
	low, err := headscale.Lower(p.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	return p, low
}

func build(t *testing.T) []Planned {
	t.Helper()
	p, low := startup(t)
	tests, err := ReadDir(p.Dir)
	if err != nil {
		t.Fatal(err)
	}
	tests = append(tests, PolicyTests(p.Tailnet.Policy)...)
	planned, err := Build(p, tests, headscale.New(headscale.Config{}).Capabilities(), low)
	if err != nil {
		t.Fatal(err)
	}
	return planned
}

func byName(t *testing.T, ps []Planned, name string) Planned {
	t.Helper()
	i := slices.IndexFunc(ps, func(p Planned) bool { return p.Name == name })
	if i < 0 {
		t.Fatalf("no test %q", name)
	}
	return ps[i]
}

func TestReadFileRefusesWhatDoesntMakeSense(t *testing.T) {
	for name, src := range map[string]string{
		"unknown key":    "version: 1\ntests:\n  - {name: a, from: x, to: y, port: 1, expect: allow, colour: red}\n",
		"no version":     "tests:\n  - {name: a, from: x, to: y, port: 1, expect: allow}\n",
		"two documents":  "version: 1\ntests: []\n---\nversion: 1\n",
		"no name":        "version: 1\ntests:\n  - {from: x, to: y, port: 1, expect: allow}\n",
		"bad port":       "version: 1\ntests:\n  - {name: a, from: x, to: y, port: 70000, expect: allow}\n",
		"check, not SSH": "version: 1\ntests:\n  - {name: a, from: x, to: y, port: 22, expect: check}\n",
		"later probe":    "version: 1\ntests:\n  - {name: a, from: x, to: y, port: 443, probe: https, expect: allow}\n",
		"no such probe":  "version: 1\ntests:\n  - {name: a, from: x, to: y, port: 53, probe: sctp, expect: allow}\n",
		"udp, no port":   "version: 1\ntests:\n  - {name: a, from: x, to: y, probe: udp, expect: allow}\n",
		"ping on a port": "version: 1\ntests:\n  - {name: a, from: x, to: y, port: 53, probe: icmp, expect: allow}\n",
		"ping over SSH":  "version: 1\ntests:\n  - {name: a, from: x, to: y, ssh: root, probe: icmp, expect: allow}\n",
		"posture when":   "version: 1\ntests:\n  - {name: a, from: x, to: y, port: 1, expect: allow, when: {custom:tier: gold}}\n",
		"SSH port":       "version: 1\ntests:\n  - {name: a, from: x, to: y, port: 2222, ssh: root, expect: allow}\n",
		"empty login":    "version: 1\ntests:\n  - {name: a, from: x, to: y, port: 22, ssh: \"\", expect: allow}\n",
		"blank login":    "version: 1\ntests:\n  - {name: a, from: x, to: y, port: 22, ssh: \" \", expect: allow}\n",
		"null login":     "version: 1\ntests:\n  - {name: a, from: x, to: y, port: 22, ssh: null, expect: allow}\n",
		"login unsaid":   "version: 1\ntests:\n  - name: a\n    from: x\n    to: y\n    port: 22\n    expect: allow\n    ssh:\n",
		"our label":      "version: 1\ntests:\n  - {name: a, from: x, to: y, port: 1, expect: allow, labels: [needs:ssh]}\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadFile([]byte(src), "tests/x.yaml"); err == nil || !strings.Contains(err.Error(), "tests/x.yaml") {
				t.Fatalf("got %v", err)
			}
		})
	}
	ts, err := ReadFile([]byte("version: 1\ntests:\n  - {name: a, from: x, to: y, port: 22, ssh: root, expect: check}\n"), "tests/x.yaml")
	if err != nil || ts[0].Where != "tests/x.yaml:3" || ts[0].Source != SourceTests {
		t.Fatalf("%+v %v", ts, err)
	}
}

func TestPolicyTests(t *testing.T) {
	p, _ := startup(t)
	ts := PolicyTests(p.Tailnet.Policy)
	if len(ts) != 3 {
		t.Fatalf("%d tests: %+v", len(ts), ts)
	}
	a := ts[0]
	if a.Name != "policy tests[0]: alice@example.com → tag:prod:80" || a.To != "tag:prod" || a.Port != 80 || a.Expect != Allow || a.Where != "/tests/0/accept/0" {
		t.Errorf("%+v", a)
	}
	// An omitted proto is TCP and UDP, as Tailscale reads it.
	if !slices.Equal(a.Protocols, []string{"tcp", "udp"}) {
		t.Errorf("protocols %v", a.Protocols)
	}
	if ts[1].Expect != Deny || ts[1].To != "tag:db" {
		t.Errorf("%+v", ts[1])
	}
}

// A null for a policy test, or for its destinations, asserts nothing anybody can
// read. The test is UNKNOWN then, and never left out without a word.
func TestPolicyTestsWithANull(t *testing.T) {
	f, err := policy.Parse([]byte(`{"tests": [{"src": "alice@example.com", "accept": null, "deny": null}, {"src": "alice@example.com", "accept": []}, null]}`))
	if err != nil {
		t.Fatal(err)
	}
	tests := PolicyTests(f)
	var names []string
	for _, pt := range tests {
		names = append(names, pt.Name)
	}
	if want := []string{
		"policy tests[0]: alice@example.com → nobody named, in its accept",
		"policy tests[0]: alice@example.com → nobody named, in its deny",
		"policy tests[1]: alice@example.com → nobody named",
		"policy tests[2]: nobody named → nobody named",
	}; !slices.Equal(names, want) {
		t.Fatalf("%q, want %q", names, want)
	}
	p, _ := startup(t)
	planned, err := Build(p, tests, nil, engine.Lowering{})
	if err != nil {
		t.Fatal(err)
	}
	for i, pt := range planned {
		why := []string{"its accept is null", "its deny is null", "it has no accept or deny", "it's null"}[i]
		if !strings.Contains(pt.Unknown, why) || pt.Cause != CauseIncomplete || len(pt.Pairs) > 0 {
			t.Errorf("%s: %+v, want %q", pt.Name, pt, why)
		}
	}
}

// Nothing in the policy's tests and sshTests vanishes, becomes another test or
// stops the suite for being null, empty or given twice (0065).
func TestSSHTestsNullsAndTwins(t *testing.T) {
	p, low := startup(t)
	runsSSH(p, "server")
	caps := headscale.New(headscale.Config{}).Capabilities()
	const (
		plain      = `"src": "alice@example.com", "dst": ["tag:prod"], `
		ssh        = "policy sshTests[0]: alice@example.com → tag:prod as "
		incomplete = " | incomplete"
		unclear    = " | unclear-name"
		unresolved = " | unresolved"
		runs       = " | " // no cause: it can be planned
	)
	for src, want := range map[string][]string{
		// The control: each login in each list is a test of its own.
		`"sshTests": [{` + plain + `"accept": ["root"], "check": ["ops"], "deny": ["deploy"]}]`: {ssh + "root" + runs, ssh + "ops" + runs, ssh + "deploy" + runs},
		// Nothing at all.
		`"sshTests": [null]`: {"policy sshTests[0]: nobody named → nobody named as nobody named" + incomplete},
		`"sshTests": [{}]`:   {"policy sshTests[0]: nobody named → nobody named as nobody named" + incomplete},
		`"sshTests": [{"src": "alice@example.com", "accept": ["root"]}]`:                       {"policy sshTests[0]: alice@example.com → nobody named as nobody named" + incomplete},
		`"sshTests": [{"src": "alice@example.com", "dst": null, "accept": ["root"]}]`:          {"policy sshTests[0]: alice@example.com → nobody named as nobody named" + incomplete},
		`"sshTests": [{"src": "alice@example.com", "dst": [], "accept": ["root"]}]`:            {"policy sshTests[0]: alice@example.com → nobody named as nobody named" + incomplete},
		`"sshTests": [{` + plain + `"accept": [], "deny": []}]`:                                {"policy sshTests[0]: alice@example.com → nobody named as nobody named" + incomplete},
		`"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod"]}]`:                      {"policy sshTests[0]: alice@example.com → nobody named as nobody named" + incomplete},
		`"sshTests": [{"dst": ["tag:prod"], "accept": ["root"]}]`:                              {"policy sshTests[0]: nobody named → tag:prod as root" + unresolved},
		`"sshTests": [{"src": null, "dst": ["tag:prod"], "accept": ["root"]}]`:                 {"policy sshTests[0]: nobody named → tag:prod as root" + unresolved},
		`"sshTests": [{"src": "alice@example.com", "dst": [null, "tag:prod"], "deny": ["x"]}]`: {"policy sshTests[0]: alice@example.com → nobody named as x" + unresolved, ssh + "x" + runs},
		// A null or empty login was a test of plain TCP 22.
		`"sshTests": [{` + plain + `"accept": [null]}]`:                       {ssh + "nobody named, in its accept" + incomplete},
		`"sshTests": [{` + plain + `"deny": ["root", ""]}]`:                   {ssh + "root" + runs, ssh + "nobody named, in its deny" + incomplete},
		`"sshTests": [{` + plain + `"check": [" "]}]`:                         {ssh + "nobody named, in its check" + incomplete},
		`"sshTests": [{` + plain + `"accept": null, "deny": ["root"]}]`:       {ssh + "nobody named, in its accept" + incomplete, ssh + "root" + runs},
		`"sshTests": [{` + plain + `"accept": [null], "deny": [null, null]}]`: {ssh + "nobody named, in its accept" + incomplete, ssh + "nobody named, in its deny" + incomplete},
		// Twins, which took one name twice.
		`"sshTests": [{` + plain + `"deny": ["root", "root"]}]`:                                                        {ssh + "root" + runs},
		`"sshTests": [{` + plain + `"accept": ["root", "ops"], "deny": ["root"]}]`:                                     {ssh + "root, in its accept" + runs, ssh + "ops" + runs, ssh + "root, in its deny" + runs},
		`"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod", "tag:prod"], "deny": ["root"]}]`:                {ssh + "root" + runs},
		`"sshTests": [{` + plain + `"accept": ["root", "root, in its accept"], "deny": ["root"]}]`:                     {ssh + "root, in its accept" + runs, ssh + "root, in its accept (2)" + unclear, ssh + "root, in its deny" + runs},
		`"tests": [{"src": "alice@example.com", "accept": ["tag:prod:80", "tag:prod:80"]}]`:                            {"policy tests[0]: alice@example.com → tag:prod:80" + runs},
		`"tests": [{"src": "alice@example.com", "accept": ["tag:prod:80"], "deny": ["tag:prod:80", "tag:prod:9000"]}]`: {"policy tests[0]: alice@example.com → tag:prod:80, in its accept" + runs, "policy tests[0]: alice@example.com → tag:prod:80, in its deny" + runs, "policy tests[0]: alice@example.com → tag:prod:9000" + runs},
		`"tests": [{"src": "alice@example.com", "accept": [null, null]}]`:                                              {"policy tests[0]: alice@example.com → nobody named, in its accept" + unresolved},
		`"tests": [{}, {"src": "alice@example.com"}]`:                                                                  {"policy tests[0]: nobody named → nobody named" + incomplete, "policy tests[1]: alice@example.com → nobody named" + incomplete},
		`"tests": [null]`: {"policy tests[0]: nobody named → nobody named" + incomplete},
		`"tests": [{"src": "alice@example.com", "accept": null, "deny": ["tag:prod:80"]}]`:                                            {"policy tests[0]: alice@example.com → nobody named, in its accept" + incomplete, "policy tests[0]: alice@example.com → tag:prod:80" + runs},
		`"tests": [{"src": "alice@example.com", "deny": []}]`:                                                                         {"policy tests[0]: alice@example.com → nobody named" + incomplete},
		`"tests": [{"src": "alice@example.com", "accept": ["tag:prod:80"]}, {"src": "alice@example.com", "accept": ["tag:prod:80"]}]`: {"policy tests[0]: alice@example.com → tag:prod:80" + runs, "policy tests[1]: alice@example.com → tag:prod:80" + runs},
	} {
		f, err := policy.Parse([]byte("{" + src + "}"))
		if err != nil {
			t.Fatalf("%v\n%s", err, src)
		}
		planned, err := Build(p, PolicyTests(f), caps, low)
		if err != nil {
			t.Errorf("%s stops the suite: %v", src, err)
			continue
		}
		var got []string
		for _, pt := range planned {
			got = append(got, pt.Name+" | "+pt.Cause)
			if (pt.Unknown != "") != (pt.Cause != "") || pt.Unknown != "" && len(pt.Pairs) > 0 {
				t.Errorf("%s: %s: unknown %q, with %d pairs", src, pt.Name, pt.Unknown, len(pt.Pairs))
			}
			if pt.SSH == "" && strings.Contains(pt.Name, "sshTests") && pt.Unknown == "" {
				t.Errorf("%s: %s is a test of port 22 alone", src, pt.Name)
			}
			section, entry, _ := strings.Cut(strings.TrimPrefix(pt.Where, "/"), "/")
			if !strings.Contains(pt.Name, section+"["+entry[:1]+"]") {
				t.Errorf("%s: %s is at %s", src, pt.Name, pt.Where)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n%s\nwant\n%s", src, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

// A policy test with a field in both its spellings is UNKNOWN, as an ACL with
// both is: nobody says which one counts (0063). The rest of it still runs.
func TestPolicyTestsWithBothSpellings(t *testing.T) {
	p, low := startup(t)
	const from, allowed = "its source as both src and user", "its allowed destinations as both accept and allow"
	// What each test it makes says, and "" for one that runs.
	for src, want := range map[string][]string{
		`{"src": "alice@example.com", "user": "bob@example.com", "accept": ["tag:prod:80"], "deny": ["tag:db:5432"]}`:   {from, from},
		`{"src": "alice@example.com", "user": "alice@example.com", "deny": ["tag:db:5432"]}`:                            {from},
		`{"src": "alice@example.com", "user": null, "deny": ["tag:db:5432"]}`:                                           {from},
		`{"src": "", "user": "alice@example.com", "deny": ["tag:db:5432"]}`:                                             {from},
		`{"src": "alice@example.com", "accept": ["tag:prod:80"], "allow": ["tag:prod:443"], "deny": ["tag:db:5432"]}`:   {allowed, allowed, ""},
		`{"src": "alice@example.com", "accept": [], "allow": ["tag:prod:80"]}`:                                          {allowed},
		`{"src": "alice@example.com", "user": "bob@example.com", "accept": ["tag:prod:80"], "allow": ["tag:prod:443"]}`: {from, from},
		`{"user": "alice@example.com", "allow": ["tag:prod:80"], "deny": ["tag:db:5432"]}`:                              {"", ""},
	} {
		f, err := policy.Parse([]byte(`{"tests": [` + src + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		planned, err := Build(p, PolicyTests(f), headscale.New(headscale.Config{}).Capabilities(), low)
		if err != nil {
			t.Fatal(err)
		}
		if len(planned) != len(want) {
			t.Errorf("%s: %d tests, want %d", src, len(planned), len(want))
			continue
		}
		for i, why := range want {
			pt, cause := planned[i], ""
			if why != "" {
				cause = "two-spellings"
			}
			if pt.Cause != cause || !strings.Contains(pt.Unknown, why) || (pt.Unknown == "") != (why == "") || (len(pt.Pairs) == 0) != (why != "") {
				t.Errorf("%s: test %d is %q, %q, with %d pairs; want %q", src, i, pt.Cause, pt.Unknown, len(pt.Pairs), why)
			}
		}
	}
}

func TestResolve(t *testing.T) {
	p, _ := startup(t)
	r := NewResolver(p.Tailnet)
	for id, want := range map[string][]string{
		"laptop":            {"laptop"},
		"group:eng":         {"bobs-laptop", "laptop"},
		"alice@example.com": {"laptop"},
		"tag:prod":          {"server"},
		"*":                 {"bobs-laptop", "db", "laptop", "server"},
		"autogroup:member":  {"bobs-laptop", "laptop"},
		"autogroup:tagged":  {"db", "server"},
		"autogroup:admin":   {"laptop"},
	} {
		m, err := r.Resolve(id, AsDestination)
		got := slices.Clone(m.Devices)
		slices.Sort(got)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v, %v; want %v", id, got, err, want)
		}
	}
	for _, id := range []string{"carol@example.com", "group:ops", "autogroup:internet", "tag:none", "somewhere"} {
		var re *ResolveError
		if _, err := r.Resolve(id, AsDestination); !errors.As(err, &re) {
			t.Errorf("%s resolved: %v", id, err)
		}
	}
}

func TestBuild(t *testing.T) {
	planned := build(t)

	// The deny between devices no rule could touch runs.
	d := byName(t, planned, "laptops can't reach the database")
	if len(d.Pairs) != 1 || len(d.Pairs[0].Needs.Refused) != 0 || d.Pairs[0].Probe != "tcp" {
		t.Errorf("%+v", d)
	}
	// group:eng is two laptops. Bob's could be touched by the rule
	// headscale's copy leaves out (its IP set might hold the server, as
	// far as the planner can tell), so that pair is REFUSED; Alice's runs.
	e := byName(t, planned, "engineers reach the web tier")
	if len(e.Pairs) != 2 {
		t.Fatalf("pairs %+v", e.Pairs)
	}
	for _, pp := range e.Pairs {
		refused := len(pp.Needs.Refused) > 0
		if refused != (pp.From == "bobs-laptop") {
			t.Errorf("%s: refused %v: %v", pp.From, refused, pp.Needs.Refused)
		}
		if pp.Probe != "http" {
			t.Errorf("probe %s", pp.Probe)
		}
	}
	if !slices.Contains(e.AllLabels, "needs:users-groups") || !slices.Contains(e.AllLabels, "probe:http") || !slices.Contains(e.AllLabels, "source:tests") || !slices.Contains(e.AllLabels, "smoke") {
		t.Errorf("labels %v", e.AllLabels)
	}
	// A policy test naming no lab device is UNKNOWN, not a load error.
	c := byName(t, planned, "policy tests[1]: carol@example.com → tag:prod:80")
	if !strings.Contains(c.Unknown, "carol@example.com") {
		t.Errorf("%+v", c)
	}
}

func TestBuildLoadErrors(t *testing.T) {
	p, low := startup(t)
	caps := headscale.New(headscale.Config{}).Capabilities()
	for name, tst := range map[string]Test{
		"no listener":   {Name: "a", From: "laptop", To: "db", Port: 6543, Expect: Deny, Source: SourceTests},
		"no device":     {Name: "a", From: "carol@example.com", To: "db", Port: 5432, Expect: Deny, Source: SourceTests},
		"same device":   {Name: "a", From: "db", To: "tag:db", Port: 5432, Expect: Deny, Source: SourceTests},
		"no such group": {Name: "a", From: "group:ops", To: "db", Port: 5432, Expect: Deny, Source: SourceTests},
	} {
		t.Run(name, func(t *testing.T) {
			tst.Protocols = []string{"tcp"}
			_, err := Build(p, []Test{tst}, caps, low)
			var le *LoadError
			if !errors.As(err, &le) {
				t.Fatalf("got %v", err)
			}
		})
	}
	dup := Test{Name: "a", From: "laptop", To: "db", Port: 5432, Expect: Deny, Source: SourceTests, Protocols: []string{"tcp"}}
	if _, err := Build(p, []Test{dup, dup}, caps, low); err == nil || !strings.Contains(err.Error(), "taken") {
		t.Errorf("duplicate names: %v", err)
	}
	// The error says which listen: entry to add.
	_, err := Build(p, []Test{{Name: "a", From: "laptop", To: "db", Port: 6543, Expect: Deny, Source: SourceTests, Protocols: []string{"tcp"}}}, caps, low)
	if err == nil || !strings.Contains(err.Error(), "listen: [{ tcp: 6543 }]") {
		t.Errorf("%v", err)
	}
}

// A UDP listener says nothing about TCP: it never picks a TCP test's probe,
// and a port with nothing else can't be tested over TCP.
func TestAUDPListenerIsNoTCPListener(t *testing.T) {
	p, low := startup(t)
	caps := headscale.New(headscale.Config{}).Capabilities()
	db := p.Lab.Devices["db"]
	db.Listen = []project.Listen{{Proto: "udp", Port: 5432}, {Proto: "tcp", Port: 5432}, {Proto: "udp", Port: 53}}
	p.Lab.Devices["db"] = db
	tcp := func(port int, source string) []Test {
		return []Test{{Name: "a", From: "laptop", To: "db", Port: port, Expect: Deny, Source: source, Protocols: []string{"tcp"}}}
	}
	planned, err := Build(p, tcp(5432, SourceTests), caps, low)
	if err != nil || len(planned[0].Pairs) != 1 || planned[0].Pairs[0].Probe != "tcp" {
		t.Errorf("a port with both: %+v, %v; want a tcp probe", planned, err)
	}
	if _, err := Build(p, tcp(53, SourceTests), caps, low); err == nil || !strings.Contains(err.Error(), "listen: [{ tcp: 53 }]") {
		t.Errorf("a port with UDP only: %v, want a load error saying what to add", err)
	}
	planned, err = Build(p, tcp(53, SourcePolicy), caps, low)
	if err != nil || planned[0].Cause != "no-listener" || len(planned[0].Pairs) != 0 {
		t.Errorf("a policy test of a port with UDP only: %+v, %v; want no-listener, and nothing to probe", planned, err)
	}
}

func TestOptionsAndSelect(t *testing.T) {
	p, _ := startup(t)
	o, err := Resolve(p.Lab, Options{})
	if err != nil || o.Profile != "default" || o.Engine != "headscale" || o.Unproven != "report" || o.Strict {
		t.Fatalf("%+v %v", o, err)
	}
	o, err = Resolve(p.Lab, Options{Profile: "nightly", Engine: "headscale"})
	if err != nil || o.Engine != "headscale" || !o.Strict {
		t.Fatalf("nightly: %+v %v", o, err)
	}
	if _, err := Resolve(p.Lab, Options{Profile: "nightlee"}); err == nil {
		t.Error("a misspelt profile ran")
	}
	// A lab that defines profiles but no default still has the implicit
	// default, whether named or omitted.
	noDefault := project.Lab{Profiles: map[string]project.Profile{"pr": {Engine: "headscale", Skip: []string{"slow"}}}}
	for _, opts := range []Options{{}, {Profile: "default"}} {
		o, err := Resolve(noDefault, opts)
		if err != nil || o.Profile != "default" || o.Engine != "headscale" || o.Unproven != "report" || o.Strict {
			t.Errorf("implicit default with %+v: %+v %v", opts, o, err)
		}
	}
	o, err = Resolve(project.Lab{}, Options{Profile: "default"})
	if err != nil || o.Profile != "default" || o.Engine != "headscale" {
		t.Errorf("explicit default with no profiles: %+v %v", o, err)
	}

	planned := build(t)
	o, _ = Resolve(p.Lab, Options{Profile: "pr"})
	warn, err := Select(planned, o)
	if err != nil || len(warn) != 0 {
		t.Fatal(err, warn)
	}
	if p := byName(t, planned, "the web tier reaches the database"); p.Skipped != "skip slow" ||
		p.SkippedBy == nil || p.SkippedBy.Flag != "skip" || p.SkippedBy.Value != "slow" {
		t.Errorf("skipped %q by %+v", p.Skipped, p.SkippedBy)
	}
	planned = build(t)
	if _, err := Select(planned, Options{Only: []string{"smoke"}}); err != nil {
		t.Fatal(err)
	}
	if p := byName(t, planned, "the web tier reaches the database"); p.SkippedBy == nil || p.SkippedBy.Flag != "only" || !strings.Contains(p.SkippedBy.Value, "smoke") {
		t.Errorf("only skippedBy %+v", p.SkippedBy)
	}
	planned = build(t)
	if _, err := Select(planned, Options{Run: "^engineers"}); err != nil {
		t.Fatal(err)
	}
	if p := byName(t, planned, "the web tier reaches the database"); p.SkippedBy == nil || p.SkippedBy.Flag != "run" || p.SkippedBy.Value != "^engineers" {
		t.Errorf("run skippedBy %+v", p.SkippedBy)
	}

	planned = build(t)
	if _, err := Select(planned, Options{Only: []string{"smok"}}); err == nil {
		t.Error("an --only typo ran nothing, silently")
	}
	if _, err := Select(planned, Options{Run: "^nothing$"}); err == nil {
		t.Error("a --run that matches nothing ran nothing, silently")
	}
	if warn, err := Select(planned, Options{Skip: []string{"slwo"}}); err != nil || len(warn) != 1 {
		t.Errorf("a --skip typo: %v %v", warn, err)
	}
	planned = build(t)
	if _, err := Select(planned, Options{Only: []string{"smoke"}, Skip: []string{"smoke"}}); err != nil {
		t.Fatal(err)
	}
	if byName(t, planned, "engineers reach the web tier").Skipped != "skip smoke" {
		t.Error("--skip didn't win over --only")
	}
}

func TestSelectByTestExactName(t *testing.T) {
	p, _ := startup(t)
	planned := build(t)
	// A profile's skip doesn't apply to an exact-name run: the profile only
	// sets the engine and strictness.
	o, err := Resolve(p.Lab, Options{Profile: "pr", Test: "the web tier reaches the database"})
	if err != nil || o.Test != "the web tier reaches the database" || o.Profile != "pr" {
		t.Fatalf("resolve: %+v %v", o, err)
	}
	warn, err := Select(planned, o)
	if err != nil || len(warn) != 0 {
		t.Fatal(err, warn)
	}
	chosen := byName(t, planned, "the web tier reaches the database")
	if chosen.Skipped != "" || chosen.SkippedBy != nil {
		t.Errorf("the named test was skipped: %+v", chosen)
	}
	for _, pt := range planned {
		if pt.Name == chosen.Name {
			continue
		}
		if pt.SkippedBy == nil || pt.SkippedBy.Flag != "test" || pt.SkippedBy.Value != chosen.Name {
			t.Errorf("%s: skippedBy %+v, want the test flag", pt.Name, pt.SkippedBy)
		}
	}
	// Quotes and regex characters are matched literally, never as a pattern.
	weird := `a "quoted" [regex] (test)*? + name`
	planned = append(planned[:0:0], planned...)
	planned = append(planned, Planned{Test: Test{Name: weird}})
	if _, err := Select(planned, Options{Test: weird}); err != nil {
		t.Errorf("exact name with quotes and regex characters: %v", err)
	}
	planned = build(t)
	if _, err := Select(planned, Options{Test: "the web tier"}); err == nil || !strings.Contains(err.Error(), "matches no test") {
		t.Errorf("a partial name: %v", err)
	}
	if _, err := Select(planned, Options{Test: "no such test"}); err == nil || !strings.Contains(err.Error(), `"no such test"`) {
		t.Errorf("an unknown name: %v", err)
	}
}

func TestWarnings(t *testing.T) {
	p, _ := startup(t)
	planned := build(t)

	t.Run("only non-default profiles leave the implicit default running everything", func(t *testing.T) {
		lab := p.Lab
		lab.Profiles = map[string]project.Profile{"pr": {Engine: "headscale", Skip: []string{"slow"}}}
		if w := Warnings(planned, lab, "headscale"); len(w) != 0 {
			t.Errorf("warnings = %v", w)
		}
	})
	t.Run("a non-default profile's only doesn't hide tests from the implicit default", func(t *testing.T) {
		lab := p.Lab
		lab.Profiles = map[string]project.Profile{"smoke": {Engine: "headscale", Only: []string{"smoke"}}}
		if w := Warnings(planned, lab, "headscale"); len(w) != 0 {
			t.Errorf("warnings = %v", w)
		}
	})
	t.Run("an explicit default counts once and its selection applies", func(t *testing.T) {
		lab := p.Lab
		lab.Profiles = map[string]project.Profile{
			"default": {Engine: "headscale", Skip: []string{"slow"}},
			"pr":      {Engine: "headscale", Skip: []string{"slow"}},
		}
		w := Warnings(planned, lab, "headscale")
		if len(w) != 1 || !strings.Contains(w[0], "the web tier reaches the database") || !strings.Contains(w[0], "no profile") {
			t.Errorf("warnings = %v", w)
		}
	})
	t.Run("a test no profile runs still warns", func(t *testing.T) {
		lab := p.Lab
		lab.Profiles = map[string]project.Profile{
			"default": {Engine: "headscale", Only: []string{"smoke"}},
			"pr":      {Engine: "headscale", Only: []string{"smoke"}},
		}
		w := Warnings(planned, lab, "headscale")
		if slices.ContainsFunc(w, func(s string) bool {
			return strings.Contains(s, "engineers reach the web tier") && strings.Contains(s, "no profile")
		}) {
			t.Errorf("a smoke test warned: %v", w)
		}
		for _, pt := range planned {
			if pt.Name == "engineers reach the web tier" {
				continue
			}
			if !slices.ContainsFunc(w, func(s string) bool {
				return strings.Contains(s, fmt.Sprintf("test %q", pt.Name)) && strings.Contains(s, "no profile in lab.yaml runs it")
			}) {
				t.Errorf("no never-run warning for %q: %v", pt.Name, w)
			}
		}
		if len(w) != len(planned)-1 {
			t.Errorf("warnings = %v", w)
		}
	})
	t.Run("refused everywhere warns when the implicit default shares the engine", func(t *testing.T) {
		tst := byName(t, planned, "engineers reach the web tier")
		for i := range tst.Pairs {
			tst.Pairs[i].Needs.Refused = []string{"synthetic refusal"}
		}
		lab := project.Lab{Profiles: map[string]project.Profile{"pr": {Engine: "headscale"}}}
		w := Warnings([]Planned{tst}, lab, "headscale")
		if len(w) != 1 || !strings.Contains(w[0], "every profile's engine (headscale) refuses it") {
			t.Errorf("warnings = %v", w)
		}
		lab.Profiles = map[string]project.Profile{"nightly": {Engine: "tailscale"}}
		if w := Warnings([]Planned{tst}, lab, "headscale"); len(w) != 0 {
			t.Errorf("warnings with another implicit default engine = %v", w)
		}
	})
	// Nor does a LAN's machine take that warning away (0066).
	t.Run("a machine behind a router doesn't hide a name nobody can tell", func(t *testing.T) {
		tst := byName(t, planned, "engineers reach the web tier")
		unclear := PlannedPair{Needs: Needs{Refused: []string{"synthetic"}, Refusals: []Refusal{{Capability: UnclearName}}}}
		machine := PlannedPair{Through: &Through{}, Needs: Needs{Refused: []string{"synthetic"}, Refusals: []Refusal{{Capability: engine.SubnetRoutes}}}}
		for _, e := range []string{"headscale", "tailscale"} {
			lab := project.Lab{Profiles: map[string]project.Profile{"nightly": {Engine: e}}}
			without := Warnings([]Planned{{Test: tst.Test, Pairs: []PlannedPair{unclear}}}, lab, "headscale")
			with := Warnings([]Planned{{Test: tst.Test, Pairs: []PlannedPair{unclear, machine}}}, lab, "headscale")
			if len(without) != 1 || !strings.Contains(without[0], "no engine ever proves it") || !slices.Equal(with, without) {
				t.Errorf("%s: warnings = %v with a LAN, and %v without", e, with, without)
			}
		}
	})
	// A name nobody can tell isn't the engine's doing, and another engine
	// wouldn't prove it (0056).
	t.Run("a name nobody can tell warns whatever the engines are", func(t *testing.T) {
		tst := byName(t, planned, "engineers reach the web tier")
		two := Planned{Test: tst.Test, AllLabels: tst.AllLabels, Pairs: []PlannedPair{{}, {}}}
		refuse := func(i int, c engine.Capability) {
			two.Pairs[i].Needs = Needs{Refused: []string{"synthetic"}, Refusals: []Refusal{{Capability: c}}}
		}
		one := project.Lab{Profiles: map[string]project.Profile{"pr": {Engine: "headscale"}}}
		both := project.Lab{Profiles: map[string]project.Profile{"nightly": {Engine: "tailscale"}}}
		for _, c := range []struct {
			caps      [2]engine.Capability
			lab       project.Lab
			want, not string
		}{
			{[2]engine.Capability{UnclearName, UnclearName}, one, "tailsuite can't tell who it, or a rule it depends on, is about", "headscale"},
			{[2]engine.Capability{UnclearName, UnclearName}, both, "tailsuite can't tell who it, or a rule it depends on, is about", "headscale"},
			{[2]engine.Capability{UnclearName, engine.IPSets}, one, "every path in it is REFUSED, for what every profile's engine (headscale) can't do or for a name tailsuite can't tell", "refuses it"},
			{[2]engine.Capability{UnclearName, engine.IPSets}, both, "", ""},
			{[2]engine.Capability{engine.IPSets, engine.IPSets}, one, "every profile's engine (headscale) refuses it", "a name"},
		} {
			refuse(0, c.caps[0])
			refuse(1, c.caps[1])
			w := strings.Join(Warnings([]Planned{two}, c.lab, "headscale"), "; ")
			if (w == "") != (c.want == "") || !strings.Contains(w, c.want) || c.not != "" && strings.Contains(w, c.not) {
				t.Errorf("%v: %q, want %q and not %q", c.caps, w, c.want, c.not)
			}
		}
		// The control: one pair that runs, and no warning.
		refuse(0, UnclearName)
		two.Pairs[1].Needs = Needs{}
		if w := Warnings([]Planned{two}, one, "headscale"); len(w) != 0 {
			t.Errorf("a test with a pair that runs warns: %v", w)
		}
	})
}

func TestNeedsOverApproximate(t *testing.T) {
	p, low := startup(t)
	pl := NewPlanner(p.Tailnet, headscale.New(headscale.Config{}).Capabilities(), low)
	tst := Test{Name: "x", From: "laptop", To: "server", Port: 80, Expect: Allow}
	n := pl.Needs(tst, Pair{From: "laptop", To: "server"})
	if len(n.Refused) != 0 || !slices.Contains(n.All, engine.UsersGroups) {
		t.Errorf("%+v", n)
	}
	// A login needs SSH, which headscale has. One with a condition is refused.
	tst.SSH = "root"
	if n := pl.Needs(tst, Pair{From: "laptop", To: "server"}); !slices.Contains(n.All, engine.SSH) || len(n.Refused) != 0 {
		t.Errorf("ssh %+v", n)
	}
	tst.SSH, tst.When = "", map[string]string{"os": "windows"}
	if n := pl.Needs(tst, Pair{From: "laptop", To: "server"}); !slices.Contains(n.All, engine.Posture) || len(n.Refused) == 0 {
		t.Errorf("when %+v", n)
	}
}

func TestNeedsRefuseWhatTheLoweringChanged(t *testing.T) {
	// autogroup:admin in a rule, with a user whose roles lab.yaml doesn't
	// list: headscale's lowering can't be exact, and removes the rule.
	// Role autogroups are lowered on headscale, so only the change
	// refuses the pair.
	p, _ := startup(t)
	p.Tailnet.Users = append(p.Tailnet.Users, model.User{Login: "dave@example.com"})
	f, err := policy.Parse([]byte(`{"tagOwners": {"tag:prod": []}, "grants": [{"src": ["autogroup:admin"], "dst": ["tag:prod"], "ip": ["tcp:80"]}, {"src": ["*"], "dst": ["*"], "ip": ["tcp:9000"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	p.Tailnet.Policy = f
	low, err := headscale.Lower(p.Tailnet)
	if err != nil || len(low.Changes) != 1 {
		t.Fatalf("%+v %v", low.Changes, err)
	}
	pl := NewPlanner(p.Tailnet, headscale.New(headscale.Config{}).Capabilities(), low)
	n := pl.Needs(Test{Name: "x", From: "laptop", To: "server", Port: 80, Expect: Allow}, Pair{From: "laptop", To: "server"})
	if len(n.Refused) != 1 || !strings.Contains(n.Refused[0], "leaves out") {
		t.Errorf("%+v", n)
	}
	// The same reason as fields, for the UI.
	if len(n.Refusals) != 1 || n.Refusals[0].Rule != low.Changes[0].Pointer || n.Refusals[0].Change != "leaves out" ||
		n.Refusals[0].Capability != UnclearName || n.Refusals[0].Engine != "" || !strings.HasPrefix(n.Refusals[0].Reason, "names autogroup:admin, and lab.yaml doesn't list every user's roles") {
		t.Errorf("refusals = %+v", n.Refusals)
	}
	// A pair the removed rule can't touch still runs.
	n = pl.Needs(Test{Name: "y", From: "server", To: "db", Port: 9000, Expect: Allow}, Pair{From: "server", To: "db"})
	if len(n.Refused) != 0 {
		t.Errorf("%+v", n)
	}
}

func TestSSHPortDefaultsTo22(t *testing.T) {
	// 0015's own example has no port.
	ts, err := ReadFile([]byte("version: 1\ntests:\n  - {name: root on prod, from: group:eng, to: tag:prod, ssh: root, expect: check}\n"), "tests/x.yaml")
	if err != nil || ts[0].Port != 22 {
		t.Fatalf("%+v %v", ts, err)
	}
}

func TestTestComments(t *testing.T) {
	entry := `version: 1
tests:
  # Above the entry.
  - name: a
    from: x
    to: y
    port: 1
    expect: allow
`
	key := `version: 1
tests:
  -
    # Above the first key.
    name: a
    from: x
    to: y
    port: 1
    expect: allow
`
	cut := `version: 1
tests:
  # An older block.

  # The last block counts.
  - name: a
    from: x
    to: y
    port: 1
    expect: allow
`
	for name, c := range map[string]struct{ src, want string }{
		"above the entry": {entry, "Above the entry."},
		"above the key":   {key, "Above the first key."},
		"blank line cuts": {cut, "The last block counts."},
	} {
		t.Run(name, func(t *testing.T) {
			ts, err := ReadFile([]byte(c.src), "tests/x.yaml")
			if err != nil {
				t.Fatal(err)
			}
			if len(ts) != 1 || ts[0].Comment != c.want {
				t.Fatalf("comment = %q, want %q", ts[0].Comment, c.want)
			}
		})
	}
}

func TestPolicyTestComments(t *testing.T) {
	f, err := policy.Parse([]byte(`{
		"tests": [
			// Above the test object.
			{
				"src": "alice@example.com",
				"accept": [
					// Above the entry.
					"tag:prod:80"
				],
				"deny": [
					"tag:db:5432"
				]
			},
			{"src": "bob@example.com", "accept": ["tag:prod:80"]}
		],
		"sshTests": [
			// Above the SSH test.
			{"src": "alice@example.com", "dst": ["tag:prod"], "accept": ["root"]}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	ts := PolicyTests(f)
	if len(ts) != 4 {
		t.Fatalf("%d tests: %+v", len(ts), ts)
	}
	by := func(where string) Test {
		for _, x := range ts {
			if x.Where == where {
				return x
			}
		}
		t.Fatalf("no test at %s", where)
		return Test{}
	}
	if c := by("/tests/0/accept/0").Comment; c != "Above the entry." {
		t.Errorf("entry comment = %q", c)
	}
	if c := by("/tests/0/deny/0").Comment; c != "Above the test object." {
		t.Errorf("test object comment fallback = %q", c)
	}
	if c := by("/tests/1/accept/0").Comment; c != "" {
		t.Errorf("a test without a comment = %q", c)
	}
	if c := by("/sshTests/0/dst/0").Comment; c != "Above the SSH test." {
		t.Errorf("ssh comment fallback = %q", c)
	}
}

func TestResolveKinds(t *testing.T) {
	p, _ := startup(t)
	r := NewResolver(p.Tailnet)
	for id, want := range map[string]string{
		"carol@example.com":  ResolveNoDevice,
		"group:ops":          ResolveNotAGroup,
		"autogroup:internet": ResolveUnbuildable,
		"ipset:office":       ResolveUnbuildable,
		"somewhere":          ResolveUnknownIdentity,
	} {
		var re *ResolveError
		if _, err := r.Resolve(id, AsDestination); !errors.As(err, &re) || re.Kind != want {
			t.Errorf("%s: %v, want kind %s", id, err, want)
		}
	}
}

func TestBuildCauses(t *testing.T) {
	p, low := startup(t)
	caps := headscale.New(headscale.Config{}).Capabilities()
	base := Test{Source: SourcePolicy, Protocols: []string{"tcp"}}
	tests := []Test{
		func() Test {
			x := base
			x.Name, x.From, x.To, x.Port, x.Expect = "no device", "carol@example.com", "db", 5432, Deny
			return x
		}(),
		func() Test {
			x := base
			x.Name, x.From, x.To, x.Port, x.Expect = "no group", "laptop", "group:ops", 5432, Deny
			return x
		}(),
		func() Test {
			x := base
			x.Name, x.From, x.To, x.Port, x.Expect = "unbuildable", "autogroup:internet", "db", 5432, Deny
			return x
		}(),
		func() Test { x := base; x.Name, x.From, x.To, x.Expect = "no port", "laptop", "db", Deny; return x }(),
		func() Test {
			x := base
			x.Name, x.From, x.To, x.Port, x.Expect = "same", "db", "tag:db", 5432, Deny
			return x
		}(),
		func() Test {
			x := base
			x.Name, x.From, x.To, x.Port, x.Expect = "no listener", "laptop", "db", 6543, Deny
			return x
		}(),
	}
	planned, err := Build(p, tests, caps, low)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct{ cause, identity, side string }{
		"no device":   {"unresolved", ResolveNoDevice, "from"},
		"no group":    {"unresolved", ResolveNotAGroup, "to"},
		"unbuildable": {"unresolved", ResolveUnbuildable, "from"},
		"no port":     {"no-port", "", ""},
		"same":        {"same-device", "", ""},
		"no listener": {"no-listener", "", ""},
	}
	for _, pt := range planned {
		w := want[pt.Name]
		if pt.Cause != w.cause || pt.Identity != w.identity || pt.Side != w.side {
			t.Errorf("%s: cause %q identity %q side %q, want %+v", pt.Name, pt.Cause, pt.Identity, pt.Side, w)
		}
		if pt.Unknown == "" {
			t.Errorf("%s: a policy test with a problem has no Unknown text", pt.Name)
		}
	}
}

func TestDefaultSrcPostureIsANeed(t *testing.T) {
	p, low := startup(t)
	f, err := policy.Parse([]byte(`{"postures": {"posture:a": ["node:os == 'linux'"]}, "defaultSrcPosture": ["posture:a"], "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	p.Tailnet.Policy = f
	pl := NewPlanner(p.Tailnet, headscale.New(headscale.Config{}).Capabilities(), low)
	n := pl.Needs(Test{Name: "x", From: "laptop", To: "db", Port: 5432, Expect: Deny}, Pair{From: "laptop", To: "db"})
	if !slices.Contains(n.All, engine.Posture) || !slices.ContainsFunc(n.Refused, func(r string) bool { return strings.Contains(r, "refuses posture") }) {
		t.Errorf("%+v", n)
	}
}

// A test never quietly covers fewer devices than its from and to name. The
// ones it surely names run; any other it may name is REFUSED, so the test
// can't pass. When none is sure it's an error, or UNKNOWN for a policy's own.
func TestATestNeverCoversFewerDevicesThanItNames(t *testing.T) {
	const pol = `{"tagOwners": {"tag:prod": [], "tag:db": []}, "hosts": {"net": "100.64.0.0/24"},
		"groups": {"group:odd": ["alice@example.com", "user:*@example.com"], "group:case": ["Alice@example.com"], "group:plain": ["alice@example.com"]},
		"grants": [{"src": ["alice@example.com"], "dst": ["tag:prod", "tag:db"], "ip": ["tcp:80"]}]}`
	caps := headscale.New(headscale.Config{}).Capabilities()
	// Only server listens on 80, so a pair to another device that isn't
	// REFUSED is a load error that says so.
	plan := func(from, to, source string, edit func(*project.Project)) ([]Planned, error) {
		t.Helper()
		p := writeProject(t, pol, noTests)
		if edit != nil {
			edit(p)
		}
		low, err := headscale.Lower(p.Tailnet)
		if err != nil {
			t.Fatal(err)
		}
		return Build(p, []Test{{Name: "a", From: from, To: to, Port: 80, Expect: Deny, Source: source, Protocols: []string{"tcp"}}}, caps, low)
	}
	device := func(p *project.Project, name string) *model.Device {
		i := slices.IndexFunc(p.Tailnet.Devices, func(d model.Device) bool { return d.Name == name })
		return &p.Tailnet.Devices[i]
	}
	pin := func(pins ...string) func(*project.Project) {
		return func(p *project.Project) {
			for i := 0; i < len(pins); i += 2 {
				device(p, pins[i]).IPv4 = pins[i+1]
			}
		}
	}
	noRoles := func(p *project.Project) {
		for i := range p.Tailnet.Users {
			if p.Tailnet.Users[i].Login == "bob@example.com" {
				p.Tailnet.Users[i].Roles = nil
			}
		}
	}
	for name, c := range map[string]struct {
		from, to string
		edit     func(*project.Project)
		want     []string // each pair, with ! when it's REFUSED
		why      string
	}{
		"a range with one device pinned": {"laptop", "100.64.0.0/24", pin("server", "100.64.0.10"),
			[]string{"laptop>bobs-laptop!", "laptop>db!", "laptop>server"}, "the test's to is 100.64.0.0/24, and tailsuite can't tell whether that's db: lab.yaml gives db no ip:"},
		"a host for one": {"laptop", "net", pin("server", "100.64.0.10"),
			[]string{"laptop>bobs-laptop!", "laptop>db!", "laptop>server"}, "the test's to is net, and"},
		"a range with every device pinned": {"laptop", "100.64.0.0/24", pin("server", "100.64.0.10", "db", "100.64.1.11", "laptop", "100.64.0.12", "bobs-laptop", "100.64.1.13"),
			[]string{"laptop>server"}, ""},
		"a group with an odd member": {"group:odd", "server", nil,
			[]string{"bobs-laptop>server!", "db>server!", "laptop>server"}, `the test's from is group:odd, and tailsuite can't tell whether that's bobs-laptop: group:odd has the member "user:*@example.com"`},
		"a group of plain logins":           {"group:plain", "server", nil, []string{"laptop>server"}, ""},
		"a role one user's roles don't say": {"autogroup:admin", "server", noRoles, []string{"bobs-laptop>server!", "laptop>server"}, "lab.yaml lists no roles for bob@example.com"},
		"a role with every user's listed":   {"autogroup:admin", "server", nil, []string{"laptop>server"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			planned, err := plan(c.from, c.to, SourceTests, c.edit)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, pp := range planned[0].Pairs {
				s := pp.From + ">" + pp.To
				if len(pp.Needs.Refused) > 0 {
					s += "!"
					last := pp.Needs.Refusals[len(pp.Needs.Refusals)-1]
					if last.Capability != UnclearName || last.Rule != "" || last.Reason != pp.Needs.Refused[len(pp.Needs.Refused)-1] || pp.Needs.OpenProvable {
						t.Errorf("%s: %+v", s, pp.Needs)
					}
				}
				got = append(got, s)
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("pairs %v, want %v", got, c.want)
			}
			if all := fmt.Sprint(planned[0].Pairs); !strings.Contains(all, c.why) {
				t.Errorf("no pair says %q: %s", c.why, all)
			}
		})
	}

	// A full range names every device, each of which then needs a listener.
	if _, err := plan("laptop", "100.64.0.0/10", SourceTests, pin("server", "100.64.0.10")); err == nil || !strings.Contains(err.Error(), "nothing listens on db port 80") {
		t.Errorf("a full range with one device pinned: %v, want db's missing listener", err)
	}
	if planned, err := plan("laptop", "100.64.0.0/10", SourceTests, func(p *project.Project) {
		listen(p, "db", project.Listen{Proto: "tcp", Port: 80})
		listen(p, "bobs-laptop", project.Listen{Proto: "tcp", Port: 80})
	}); err != nil || len(planned[0].Pairs) != 3 {
		t.Errorf("a full range: %+v, %v; want three pairs", planned, err)
	}

	// None sure.
	for id, why := range map[string]string{
		"100.64.0.0/24":      "lab.yaml gives bobs-laptop no ip:",
		"user:*@example.com": "Tailscale reads it as the tailnet's members in that domain",
		"group:case":         "it differs only in case from alice@example.com",
		"fd7a:115c:a1e0::1":  "the lab's probes are IPv4",
		"autogroup:Member":   "it isn't a form tailsuite can read",
	} {
		var le *LoadError
		if _, err := plan(id, "server", SourceTests, nil); !errors.As(err, &le) || !strings.Contains(err.Error(), "from "+id+": names no device for sure") || !strings.Contains(err.Error(), why) {
			t.Errorf("from %s: %v, want a load error with %q", id, err, why)
		}
		planned, err := plan(id, "server", SourcePolicy, nil)
		if err != nil || planned[0].Cause != "unresolved" || planned[0].Identity != ResolveUnclear || planned[0].Side != "from" || !strings.Contains(planned[0].Unknown, why) || len(planned[0].Pairs) != 0 {
			t.Errorf("a policy test from %s: %+v, %v; want UNKNOWN with %q", id, planned, err, why)
		}
	}

	// autogroup:self, for two devices whose users differ only in case.
	planned, err := plan("laptop", "autogroup:self", SourceTests, func(p *project.Project) {
		device(p, "server").Tags, device(p, "server").User = nil, "alice@example.com"
		device(p, "bobs-laptop").User = "Alice@example.com"
	})
	if err != nil || len(planned[0].Pairs) != 2 || !strings.Contains(fmt.Sprint(planned[0].Pairs[0].Needs.Refused), "its user is Alice@example.com") || strings.Contains(fmt.Sprint(planned[0].Pairs[1].Needs.Refused), "the test's to") {
		t.Errorf("autogroup:self: %+v, %v", planned, err)
	}
}
