package suite

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshforms"
	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// sshLab is the startup project with a policy of its own, lowered by an
// engine's real lowering. Its devices are laptop (alice's), bobs-laptop, server
// (tag:prod) and db.
func sshLab(t *testing.T, engineName string, src []byte) (*project.Project, engine.Capabilities, engine.Lowering) {
	t.Helper()
	p, _ := startup(t)
	f, err := policy.Parse(src)
	if err != nil {
		t.Fatalf("%v\n%s", err, src)
	}
	p.Tailnet.Policy, p.Tailnet.Users = f, sshforms.Users()
	listen(p, "server", project.Listen{Proto: "tcp", Port: 22})
	lower, caps := headscale.Lower, headscale.New(headscale.Config{}).Capabilities()
	if engineName == tailscale.Name {
		lower, caps = tailscale.Lower, tailscale.New(tailscale.Config{}).Capabilities()
	}
	low, err := lower(p.Tailnet)
	if err != nil {
		t.Fatalf("%v\n%s", err, src)
	}
	return p, caps, low
}

// networkResults is everything a run plans that isn't a login: the matrix, the
// baseline, the policy's own tests, and the need of every pair and probe.
func networkResults(t *testing.T, engineName string, src []byte) string {
	t.Helper()
	p, caps, low := sshLab(t, engineName, src)
	if low.Refused() {
		return "the run is refused: " + low.Err().Error()
	}
	planned, err := Build(p, PolicyTests(p.Tailnet.Policy), caps, low)
	if err != nil {
		t.Fatal(err)
	}
	pack, err := BaselineTests()
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, c := range BuildMatrix(p, caps, low, Options{}).Cells {
		fmt.Fprintf(&b, "%+v\n", c)
	}
	base := BuildBaseline(p, caps, low, planned, pack)
	fmt.Fprintf(&b, "%+v\n%+v\n%+v\n", base.Paths, base.Checks, planned)
	pl := NewPlanner(p.Tailnet, caps, low)
	for _, from := range p.Tailnet.Devices {
		for _, to := range p.Tailnet.Devices {
			for _, port := range []int{0, 22, 80} {
				fmt.Fprintf(&b, "%s to %s on %d: %+v\n", from.Name, to.Name, port, pl.Needs(Test{Port: port}, Pair{From: from.Name, To: to.Name}))
			}
		}
	}
	return b.String()
}

// An ssh rule refuses the run before a lab starts, for a form in 0065's table of
// refusals, or it changes only logins: everything else is planned as if it weren't
// there. Tailscale's own default rule is the first.
func TestSSHRulesNeverChangeANetworkResult(t *testing.T) {
	for _, e := range bothEngines {
		plain := networkResults(t, e, sshforms.Policy())
		if !strings.Contains(plain, "laptop to server on 22: ") || strings.Contains(plain, "refused") {
			t.Fatalf("the control: %s", plain)
		}
		for _, c := range sshforms.Forms() {
			t.Run(c.Name+" on "+e, func(t *testing.T) {
				got := networkResults(t, e, sshforms.Policy(c.Rule))
				if c.Refused() {
					if !strings.HasPrefix(got, "the run is refused: REFUSED on "+e+": the ssh rule") || !strings.Contains(got, "(at /ssh/0") {
						t.Errorf("%s: %s", c.Rule, got)
					}
					return
				}
				if got != plain {
					a, b := strings.Split(plain, "\n"), strings.Split(got, "\n")
					for i := range min(len(a), len(b)) {
						if a[i] != b[i] {
							t.Errorf("%s changes\n%s\nto\n%s", c.Rule, a[i], b[i])
						}
					}
					if len(a) != len(b) {
						t.Errorf("%s: %d lines, not %d", c.Rule, len(b), len(a))
					}
				}
			})
		}
	}
}

// Each engine tries every login that no rule refuses, and which rules do is its own
// (0065, 0067). A test of port 22 of an SSH server is about reaching it, so no ssh rule
// refuses that.
func TestWhichLoginsEachEngineTries(t *testing.T) {
	rule := func(action, src, users string) string {
		return `{"action": "` + action + `", "src": ["` + src + `"], "dst": ["tag:prod"], "users": ["` + users + `"]}`
	}
	pair := Pair{From: "laptop", To: "server"}
	for _, c := range []struct {
		rule    string
		refuses engine.Capability // or "", when the engines try the login
		only    string            // the one engine that refuses it, or "" for both
	}{
		{rule("accept", "alice@example.com", "root"), "", ""},
		{rule("accept", "group:eng", "autogroup:nonroot"), "", ""},
		{rule("accept", "*", "deploy"), "", ""}, // no copy has it, and it isn't about root
		{sshforms.Default, "", ""},              // it says nothing of a tagged server
		{rule("accept", "*", "root"), engine.SSH, ""},
		{rule("check", "alice@example.com", "root"), engine.SSHCheck, tailscale.Name},
		// It asks for no check, and neither copy has it as it's written.
		{strings.TrimSuffix(rule("accept", "alice@example.com", "root"), "}") + `, "checkPeriod": "1h"}`, engine.SSH, ""},
		{rule("accept", "alice@example.com", "localpart:*@example.com"), engine.SSHLocalpart, ""},
		{rule("accept", "autogroup:member", "root"), engine.AutogroupMember, tailscale.Name},
	} {
		for _, e := range []string{headscale.Name, tailscale.Name} {
			p, caps, low := sshLab(t, e, sshforms.Policy(c.rule))
			runsSSH(p, "server")
			pl := NewPlanner(p.Tailnet, caps, low)
			var refuses []engine.Capability
			for _, r := range pl.Needs(Test{SSH: "root", Port: 22, Expect: Deny}, pair).Refusals {
				if r.Rule != "/ssh/0" {
					t.Errorf("%s on %s: refused by %s", c.rule, e, r.Rule)
				}
				refuses = append(refuses, r.Capability)
			}
			var want []engine.Capability
			if c.refuses != "" && (c.only == "" || c.only == e) {
				want = []engine.Capability{c.refuses}
			}
			if got := slices.Compact(refuses); !slices.Equal(got, want) {
				t.Errorf("%s on %s: refused for %q, want %q", c.rule, e, got, want)
			}
			if n := pl.Needs(Test{Port: 22, Protocols: []string{"tcp"}, Expect: Allow}, pair); len(n.Refused) != 0 || !n.OpenProvable {
				t.Errorf("%s on %s: port 22 of the server: %+v", c.rule, e, n)
			}
		}
	}
}

// A tagged device can't be in check mode, and the Tailscale engine has no others. So
// there a check is REFUSED twice over, for what the test expects and for the rule, and
// so are both logins that Tailscale's default rule is about (0075). On headscale
// neither is.
func TestTailscaleRefusesEveryCheck(t *testing.T) {
	const check = `{"action": "check", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"]}`
	own, theirs := Pair{From: "laptop", To: "desk"}, Pair{From: "laptop", To: "studio"}
	refusals := func(e, rule, login, expect string, pair Pair) []string {
		p, caps, low := sshLab(t, e, sshforms.Policy(rule))
		if rule == sshforms.Default {
			m, err := project.Load("testdata/members")
			if err != nil {
				t.Fatal(err)
			}
			m.Tailnet.Policy, err = policy.Parse([]byte(`{"tagOwners": {"tag:kiosk": [], "tag:prod": []}, "ssh": [` + rule + `]}`))
			if err != nil {
				t.Fatal(err)
			}
			lower := headscale.Lower
			if e == tailscale.Name {
				lower = tailscale.Lower
			}
			if low, err = lower(m.Tailnet); err != nil || low.Refused() {
				t.Fatal(err, low.Err())
			}
			p = m
		}
		var out []string
		for _, r := range NewPlanner(p.Tailnet, caps, low).Needs(Test{SSH: login, Port: 22, Expect: expect}, pair).Refusals {
			if r.Capability == engine.SSHCheck {
				out = append(out, r.Rule)
			}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	for _, c := range []struct {
		name, rule, login, expect string
		pair                      Pair
		want                      []string // where the Tailscale engine's refusals for a check are from: "" is the test
	}{
		{"the rule alone", check, "root", Allow, Pair{From: "laptop", To: "server"}, []string{"/ssh/0"}},
		{"the test alone", check, "deploy", Check, Pair{From: "laptop", To: "server"}, []string{""}},
		{"both", check, "root", Check, Pair{From: "laptop", To: "server"}, []string{"", "/ssh/0"}},
		{"neither", check, "deploy", Allow, Pair{From: "laptop", To: "server"}, nil},
		{"the default rule", sshforms.Default, "root", Allow, own, []string{"/ssh/0"}},
		{"the default rule, expected", sshforms.Default, "deploy", Check, own, []string{"", "/ssh/0"}},
		// Its copy leaves the rule out, so there autogroup:self is everybody's device (0072).
		{"the default rule, to another's", sshforms.Default, "deploy", Check, theirs, []string{"", "/ssh/0"}},
	} {
		if got := refusals(tailscale.Name, c.rule, c.login, c.expect, c.pair); !slices.Equal(got, c.want) {
			t.Errorf("%s: refused for a check by %q, want %q", c.name, got, c.want)
		}
		if got := refusals(headscale.Name, c.rule, c.login, c.expect, c.pair); len(got) != 0 {
			t.Errorf("%s on headscale: refused for a check by %q", c.name, got)
		}
	}
}

// able is an engine's capabilities when it can do everything, so that only what its
// copy of the policy leaves out, and what nobody can read, refuses a pair.
func able(caps engine.Capabilities) engine.Capabilities {
	caps = slices.Clone(caps)
	for i := range caps {
		caps[i].Support = engine.Native
	}
	return caps
}

// Where an engine can try a login, a rule its copy leaves out, or changes, still
// refuses every login it could be about, and the result says which rule. A login
// that gets in past a rule left out is proven, unless the rule demands a check, or
// could: Tailscale reads those first, so the copy lets in what the policy holds up.
func TestAChangedSSHRuleRefusesItsLogins(t *testing.T) {
	login, laptop, bobs := Test{SSH: "root", Port: 22, Expect: Allow}, Pair{From: "laptop", To: "server"}, Pair{From: "bobs-laptop", To: "server"}
	const accept = `{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"]}`
	for _, e := range bothEngines {
		for _, c := range sshforms.Forms() {
			left := c.Headscale
			if e == tailscale.Name {
				left = c.Tailscale
			}
			if c.Refused() || left == "" {
				continue
			}
			p, caps, low := sshLab(t, e, sshforms.Policy(accept, c.Rule))
			f := p.Tailnet.Policy
			r := f.Policy.SSH[1]
			pl := NewPlanner(p.Tailnet, able(caps), low)
			n := pl.Needs(login, laptop)
			about := pl.side(pl.entries("/ssh/1", "src", r.Src, "", nil), AsSource, "laptop").Naming != NamesNot &&
				pl.side(pl.entries("/ssh/1", "dst", r.Dst, "", nil), AsDestination, "server").Naming != NamesNot
			if said := strings.Contains(strings.Join(n.Refused, "; "), "/ssh/1"); said != about {
				t.Errorf("%s on %s: the login is refused for %q; the rule could be about it: %v", c.Name, e, n.Refused, about)
			}
			if want := !about || strings.TrimSpace(r.Action) == "accept" && r.CheckPeriod == ""; n.OpenProvable != want {
				t.Errorf("%s on %s: a login that gets in is proof: %v, want %v (%q)", c.Name, e, n.OpenProvable, want, n.Refused)
			}
		}
		// The control: a rule that's kept refuses nobody, and one for alice
		// refuses only hers.
		p, caps, low := sshLab(t, e, sshforms.Policy(accept))
		if n := NewPlanner(p.Tailnet, able(caps), low).Needs(login, laptop); len(n.Refused) != 0 {
			t.Errorf("%s: %q", e, n.Refused)
		}
		p, caps, low = sshLab(t, e, sshforms.Policy(accept, strings.TrimSuffix(accept, "}")+`, "recorder": ["tag:db"]}`))
		pl := NewPlanner(p.Tailnet, able(caps), low)
		if n := pl.Needs(login, laptop); len(n.Refused) != 1 || n.OpenProvable {
			t.Errorf("a recorder on %s: %+v", e, n)
		}
		if n := pl.Needs(login, bobs); len(n.Refused) != 0 {
			t.Errorf("a recorder on %s, for bob: %q", e, n.Refused)
		}
	}
}

// A group as an ssh rule's destination is left out of both copies, and refuses
// the logins into its members' devices, no others (0065).
func TestAGroupAsAnSSHDestinationRefusesItsLogins(t *testing.T) {
	const rule = `{"action": "accept", "src": ["bob@example.com"], "dst": ["group:eng"], "users": ["root"]}`
	login := Test{SSH: "root", Port: 22, Expect: Allow}
	for _, e := range bothEngines {
		p, caps, low := sshLab(t, e, sshforms.Policy(rule))
		pl := NewPlanner(p.Tailnet, able(caps), low)
		// alice is in group:eng, and laptop is hers.
		if n := pl.Needs(login, Pair{From: "bobs-laptop", To: "laptop"}); !strings.Contains(strings.Join(n.Refused, "; "), "/ssh/0") {
			t.Errorf("%s: a login the rule is about: %+v", e, n)
		}
		if n := pl.Needs(login, Pair{From: "bobs-laptop", To: "server"}); len(n.Refused) != 0 {
			t.Errorf("%s: a login it isn't about: %q", e, n.Refused)
		}
	}
}
