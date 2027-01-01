package suite

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
)

// loginsOf plans the table of testdata/logins, after an edit, as headscale runs it.
func loginsOf(t *testing.T, o Options, edit func(*project.Project), tests ...Test) *Logins {
	t.Helper()
	p, err := project.Load("testdata/logins")
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(p)
	}
	low, err := headscale.Lower(p.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	caps := headscale.New(headscale.Config{}).Capabilities()
	planned, err := Build(p, tests, caps, low)
	if err != nil {
		t.Fatal(err)
	}
	return BuildLogins(p, caps, low, o, Accounts(p.Tailnet.Policy, planned))
}

func setPolicy(t *testing.T, src string) func(*project.Project) {
	t.Helper()
	f, err := policy.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return func(p *project.Project) { p.Tailnet.Policy = f }
}

func TestLoginTableAccounts(t *testing.T) {
	sshTest := func(as string) Test {
		return Test{Name: as, From: "laptop", To: "server", Port: 22, SSH: as, Expect: Allow, Source: SourceTests, Where: "test", Protocols: []string{"tcp"}}
	}
	policyWith := func(users string) func(*project.Project) {
		return setPolicy(t, `{"tagOwners": {"tag:prod": []}, "ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": [`+users+`]}]}`)
	}
	for name, c := range map[string]struct {
		edit     func(*project.Project)
		tests    []Test
		accounts string
		ordinary string
	}{
		"the policy's own":           {nil, nil, "root tailsuite-user admin alice deploy ops", "tailsuite-user"},
		"nobody is named":            {setPolicy(t, `{}`), nil, "root tailsuite-user", "tailsuite-user"},
		"a rule for nobody by name":  {policyWith(`"autogroup:nonroot"`), nil, "root tailsuite-user", "tailsuite-user"},
		"root is always there, once": {policyWith(`"root"`), []Test{sshTest("root")}, "root tailsuite-user", "tailsuite-user"},
		"a test names one":           {policyWith(`"root"`), []Test{sshTest("web")}, "root tailsuite-user web", "tailsuite-user"},
		"a rule names the ordinary":  {policyWith(`"tailsuite-user", "web"`), nil, "root tailsuite-user web", ""},
		"a test names the ordinary":  {policyWith(`"web"`), []Test{sshTest("tailsuite-user")}, "root tailsuite-user web", ""},
		"no account has such a name": {policyWith(`"Root", "123", "localpart:*@example.com"`), nil, "root tailsuite-user", "tailsuite-user"},
	} {
		l := loginsOf(t, Options{}, c.edit, c.tests...)
		if got := strings.Join(l.Accounts, " "); got != c.accounts || l.Ordinary != c.ordinary {
			t.Errorf("%s: %s, ordinary %q; want %s, %q", name, got, l.Ordinary, c.accounts, c.ordinary)
		}
		// Each account has every server and every other device, once, in order.
		var want []string
		for _, to := range []string{"db", "desk", "server", "vault"} {
			for _, as := range l.Accounts {
				for _, from := range []string{"db", "desk", "kiosk", "laptop", "phone", "server", "vault"} {
					if from != to {
						want = append(want, from+">"+to+" "+as)
					}
				}
			}
		}
		var got []string
		for _, c := range l.Cells {
			got = append(got, c.From+">"+c.To+" "+c.As)
			if c.Probe != "ssh" {
				t.Errorf("%s: %+v", name, c)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: the logins are\n%s\nwant\n%s", name, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

// Each login has the needs that a test of it has: the rules that let it in, and
// those that demand a check.
func TestLoginTableNeeds(t *testing.T) {
	l := loginsOf(t, Options{}, nil)
	checks, ruled := []string{}, map[string]string{}
	for _, c := range l.Cells {
		at := c.From + ">" + c.To + " " + c.As
		if len(c.Needs.Refused) > 0 {
			t.Errorf("%s is REFUSED: %+v", at, c.Needs)
		}
		if len(c.Needs.SSHChecks) > 0 {
			checks = append(checks, at)
			if !slices.Equal(c.Needs.SSHChecks, []string{"/ssh/4"}) {
				t.Errorf("%s: %+v", at, c.Needs)
			}
		}
		if len(c.Needs.SSHRules) > 0 {
			ruled[at] = strings.Join(c.Needs.SSHRules, " ")
		}
	}
	if want := []string{"desk>server ops", "laptop>server ops"}; !slices.Equal(checks, want) {
		t.Errorf("a check is demanded of %q, want %q", checks, want)
	}
	// Seven rules of a source, a destination and an account: autogroup:nonroot lets
	// in the account that nobody named too.
	want := map[string]string{"server>db root": "/ssh/2", "laptop>desk alice": "/ssh/3", "desk>server ops": "/ssh/4", "laptop>server ops": "/ssh/4"}
	for _, from := range []string{"laptop", "desk"} {
		for _, as := range []string{"root", "admin"} {
			want[from+">server "+as], want[from+">db "+as] = "/ssh/0", "/ssh/0"
		}
	}
	for _, as := range []string{"tailsuite-user", "admin", "alice", "deploy", "ops"} {
		want["phone>server "+as] = "/ssh/1"
	}
	if !maps.Equal(ruled, want) {
		t.Errorf("the rules are\n%v\nwant\n%v", ruled, want)
	}
}

// No server, no second device, or a run narrowed to some tests: then there's no
// login to try, and the plan says which it is.
func TestLoginTableIsPlannedOnlyWhenThereIsOne(t *testing.T) {
	noServer := func(p *project.Project) {
		p.Lab.Devices = maps.Clone(p.Lab.Devices)
		for name, d := range p.Lab.Devices {
			d.SSH = false
			p.Lab.Devices[name] = d
		}
	}
	noRules := setPolicy(t, `{"ssh": []}`)
	alone := func(p *project.Project) {
		p.Lab.Devices = map[string]project.LabDevice{"server": {SSH: true}}
	}
	both := func(edits ...func(*project.Project)) func(*project.Project) {
		return func(p *project.Project) {
			for _, e := range edits {
				e(p)
			}
		}
	}
	run := &Logins{Skipped: "--run web", SkippedBy: &Skip{Flag: "run", Value: "web"}}
	for name, c := range map[string]struct {
		o    Options
		edit func(*project.Project)
		want *Logins
	}{
		"no server":                         {Options{}, noServer, &Logins{NoServer: true}},
		"no server, in a narrowed run":      {Options{Run: "web"}, noServer, &Logins{NoServer: true}},
		"no server and no rules":            {Options{}, both(noServer, noRules), nil},
		"one device":                        {Options{}, alone, nil},
		"one device, in a narrowed run":     {Options{Run: "web"}, alone, nil},
		"--run":                             {Options{Run: "web"}, nil, run},
		"--run, and no rules":               {Options{Run: "web"}, noRules, run},
		"--only":                            {Options{Only: []string{"a", "b"}}, nil, &Logins{Skipped: "only a, b", SkippedBy: &Skip{Flag: "only", Value: "a, b"}}},
		"one test, from the page":           {Options{Test: "x"}, nil, &Logins{Skipped: "test x", SkippedBy: &Skip{Flag: "test", Value: "x"}}},
		"--skip leaves out tests, no login": {Options{Skip: []string{"slow"}}, nil, loginsOf(t, Options{}, nil)},
	} {
		got := loginsOf(t, c.o, c.edit)
		if g, w := fmt.Sprintf("%+v", deref(got)), fmt.Sprintf("%+v", deref(c.want)); g != w {
			t.Errorf("%s: %.300s, want %.300s", name, g, w)
		}
	}
}

// deref shows a table with its skip.
func deref(l *Logins) []any {
	if l == nil {
		return nil
	}
	var by Skip
	if l.SkippedBy != nil {
		by = *l.SkippedBy
	}
	return []any{l.Accounts, l.Ordinary, l.Cells, l.Skipped, by, l.NoServer}
}

// An engine without SSH logins refuses every one of them, and says so.
func TestLoginTableNeedsAnEngineWithSSH(t *testing.T) {
	p, err := project.Load("testdata/logins")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []engine.Engine{headscale.New(headscale.Config{}), tailscale.New(tailscale.Config{})} {
		low, err := e.Lower(p.Tailnet)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range BuildLogins(p, withoutSSH(e.Capabilities()), low, Options{}, nil).Cells {
			if !slices.ContainsFunc(c.Needs.Refused, func(why string) bool { return strings.HasPrefix(why, e.Name()+" refuses ssh: it's an SSH login") }) {
				t.Errorf("%s: %s → %s as %s: %q", e.Name(), c.From, c.To, c.As, c.Needs.Refused)
			}
		}
	}
}
