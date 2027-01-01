package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// The table of SSH logins on the scripted lab (0074): what the runner makes of each
// answer, and what it says of the whole. TestTheLoginTable is the evidence, on a
// real one.

// table is a planned table of these logins, "laptop>server root", with the rules of
// ruledIn. Its accounts are in the order they're first named.
func table(logins ...string) *suite.Logins {
	l := &suite.Logins{}
	for _, at := range logins {
		pt := loginTest(at, "")
		l.Cells = append(l.Cells, suite.Login{PlannedPair: pt.Pairs[0], As: pt.SSH})
		if !slices.Contains(l.Accounts, pt.SSH) {
			l.Accounts = append(l.Accounts, pt.SSH)
		}
	}
	if slices.Contains(l.Accounts, suite.OrdinaryAccount) {
		l.Ordinary = suite.OrdinaryAccount
	}
	return l
}

// sshTable is the whole table of sshScript's lab, where only laptop gets in, as root.
func sshTable() *suite.Logins {
	return table("kiosk>server root", "laptop>server root", "phone>server root",
		"kiosk>server tailsuite-user", "laptop>server tailsuite-user", "phone>server tailsuite-user")
}

func withTable(s *scripted, l *suite.Logins, cells ...suite.Cell) Config {
	cfg := s.config(cells...)
	cfg.Logins = l
	return cfg
}

// cameTo is each login's state, where it stopped and its cause, on one line each.
func cameTo(l *Logins) []string {
	var out []string
	for _, c := range l.Cells {
		s := fmt.Sprintf("%s>%s %s: %s", c.From, c.To, c.Login, c.State)
		for _, more := range []string{c.StoppedAt, c.Cause} {
			if more != "" {
				s += " " + more
			}
		}
		out = append(out, s)
	}
	return out
}

func expectTable(t *testing.T, name string, l *Logins, want ...string) {
	t.Helper()
	if l == nil {
		t.Fatalf("%s: no table", name)
	}
	if got := cameTo(l); !slices.Equal(got, want) {
		t.Errorf("%s: the logins are\n%s\nwant\n%s", name, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A login is denied only when everything that a passing deny test needs holds. Each
// condition is broken here on its own, on a login that would otherwise be denied, and
// none may leave it accepted or denied. Each also has a twin that must stay proven.
func TestLoginState(t *testing.T) {
	const atTheRule, atTheNetwork = "phone>server root", "kiosk>server root"
	reply := func(from string, res agent.ProbeResult) func(*scripted) {
		return func(s *scripted) { answerLogins(s, from, res) }
	}
	for name, c := range map[string]struct {
		login string
		edit  func(*scripted)
		cause string
	}{
		"the policy may let it in": {atTheRule, func(s *scripted) {
			ownPolicy(s, func(got *engine.SSHServer) {
				got.Policy.Rules = []engine.SSHRule{{Principals: []map[string]any{{"nodeIP": s.addr("phone").String()}}, Users: map[string]string{"*": "="}, Action: &engine.SSHAction{Accept: true}}}
			})
		}, "ssh-may-accept"},
		"the policy can't be read":       {atTheRule, func(s *scripted) { s.server = func(string) (*engine.SSHServer, error) { return nil, errScripted } }, "ssh-unreadable"},
		"the policy isn't this run's":    {atTheRule, func(s *scripted) { ownPolicy(s, func(got *engine.SSHServer) { got.Current = false }) }, "ssh-unreadable"},
		"another device has the address": {atTheRule, func(s *scripted) { s.holds = map[string]string{"server": "100.64.0.99"} }, "other-peer"},
		"nobody says who has it":         {atTheRule, func(s *scripted) { s.holds = map[string]string{"server": ""} }, "probe-error"},
		"the account can't be made":      {atTheRule, func(s *scripted) { s.unmade = []string{"server root"} }, "no-account"},
		"the account is gone":            {atTheRule, reply("phone", agent.ProbeResult{Outcome: agent.NoAccount, Connected: true}), "no-account"},
		"a check, and no rule says so":   {atTheRule, reply("phone", agent.ProbeResult{Outcome: agent.Check, Connected: true}), "ssh-rules-differ"},
		"let in, and no rule says so":    {atTheRule, reply("phone", agent.ProbeResult{Outcome: agent.Success, Connected: true}), "ssh-rules-differ"},
		"the server says nothing":        {atTheRule, reply("phone", agent.ProbeResult{Outcome: agent.Timeout, Connected: true}), "silent"},
		"an answer nobody knows":         {atTheRule, reply("phone", agent.ProbeResult{Outcome: "postponed", Connected: true}), "probe-error"},
		"the filter may admit it": {atTheNetwork, func(s *scripted) {
			s.filter = func(string) (*engine.Filter, error) {
				return &engine.Filter{Rules: []engine.FilterRule{{SrcIPs: []string{"*"}, DstPorts: []engine.DstPort{{IP: "*", Ports: engine.PortRange{First: 0, Last: 65535}}}}}}, nil
			}
		}, "filter-may-admit"},
		"the filter can't be read": {atTheNetwork, func(s *scripted) { s.filter = func(string) (*engine.Filter, error) { return nil, errScripted } }, "filter-unreadable"},
		"nobody shows that the server runs": {atTheNetwork, func(s *scripted) {
			s.open = nil
			ownPolicy(s, func(got *engine.SSHServer) { got.On = false })
		}, "control-dead"},
	} {
		where := map[string]string{atTheRule: "ssh", atTheNetwork: "network"}[c.login]
		expectTable(t, name+", before the edit", execute(t, withTable(sshScript(), table(c.login))).Logins, c.login+": denied "+where)
		s := sshScript()
		c.edit(s)
		run := execute(t, withTable(s, table(c.login)))
		expectTable(t, name, run.Logins, c.login+": UNKNOWN "+c.cause)
		if l := run.Logins.Cells[0]; l.Reason == "" {
			t.Errorf("%s: %+v", name, l)
		}
		if *run.Logins.Summary != (LoginSummary{Unknown: 1}) {
			t.Errorf("%s: %+v", name, *run.Logins.Summary)
		}
	}

	// A check with its rule, and the same with a piece of its evidence gone.
	for name, c := range map[string]struct {
		edit func(*scripted)
		want string
	}{
		"a check": {func(*scripted) {}, "check"},
		"a check, and the policy isn't this run's":     {func(s *scripted) { ownPolicy(s, func(got *engine.SSHServer) { got.Current = false }) }, "UNKNOWN ssh-unreadable"},
		"a check, and another device has the address":  {func(s *scripted) { s.holds = map[string]string{"server": "100.64.0.99"} }, "UNKNOWN other-peer"},
		"no check, where a rule demands one: let in":   {reply("phone", agent.ProbeResult{Outcome: agent.Success, Connected: true}), "UNKNOWN ssh-rules-differ"},
		"no check, where a rule demands one: refused":  {reply("phone", agent.ProbeResult{Outcome: agent.Denied, Connected: true}), "UNKNOWN ssh-rules-differ"},
		"no check, where a rule demands one: no words": {reply("phone", agent.ProbeResult{Outcome: agent.Timeout, Connected: true}), "UNKNOWN silent"},
	} {
		s := sshScript()
		checked(s)
		c.edit(s)
		l := table(atTheRule)
		l.Cells[0].Needs = demandsACheck
		run := execute(t, withTable(s, l))
		expectTable(t, name, run.Logins, atTheRule+": "+c.want)
		want := LoginSummary{Unknown: 1}
		if c.want == "check" {
			want = LoginSummary{Check: 1}
			if got := run.Logins.Cells[0]; got.Control == nil || *got.Control != (Control{From: "phone", Alive: true}) || got.Outcome.Outcome != agent.Check || got.Reason != "" {
				t.Errorf("%s: %+v", name, got)
			}
		}
		if *run.Logins.Summary != want {
			t.Errorf("%s: %+v", name, *run.Logins.Summary)
		}
	}

	// What holds, with its evidence.
	run := execute(t, withTable(sshScript(), sshTable()))
	expectTable(t, "the whole table", run.Logins,
		"kiosk>server root: denied network", "laptop>server root: accepted", "phone>server root: denied ssh",
		"kiosk>server tailsuite-user: denied network", "laptop>server tailsuite-user: denied ssh", "phone>server tailsuite-user: denied ssh")
	if want := (LoginSummary{Accepted: 1, DeniedAtSSH: 3, DeniedAtNetwork: 2}); *run.Logins.Summary != want {
		t.Errorf("%+v, want %+v", *run.Logins.Summary, want)
	}
	for _, l := range run.Logins.Cells {
		switch {
		case l.Outcome == nil || l.Outcome.Connected == (l.StoppedAt == stoppedAtNetwork):
			t.Errorf("the outcome of %+v is %+v", l, l.Outcome)
		case l.State == LoginDenied && (l.Control == nil || !l.Control.Alive):
			t.Errorf("no control for %+v", l)
		}
	}
}

// settle never takes a half for more than it shows, whatever the half is.
func TestALoginIsDeniedOnlyWithItsEvidence(t *testing.T) {
	alive := &Control{From: "laptop", Alive: true}
	for name, c := range map[string]struct {
		half HalfResult
		late string
		want string
	}{
		"at the rule":             {HalfResult{Saw: sawBlocked, StoppedAt: stoppedAtSSH, Control: alive}, "", "denied ssh"},
		"at the network":          {HalfResult{Saw: sawBlocked, StoppedAt: stoppedAtNetwork, Control: alive}, "", "denied network"},
		"with its evidence, late": {HalfResult{Saw: sawBlocked, StoppedAt: stoppedAtSSH, Control: alive}, "late", "denied ssh"},
		"accepted, late":          {HalfResult{Saw: sawReached}, "late", "accepted"},
		"nowhere":                 {HalfResult{Saw: sawBlocked, Control: alive}, "", "UNKNOWN control-dead"},
		"elsewhere":               {HalfResult{Saw: sawBlocked, StoppedAt: "x", Control: alive}, "", "UNKNOWN control-dead"},
		"no control":              {HalfResult{Saw: sawBlocked, StoppedAt: stoppedAtSSH}, "", "UNKNOWN control-dead"},
		"a dead control":          {HalfResult{Saw: sawBlocked, StoppedAt: stoppedAtNetwork, Control: &Control{}}, "", "UNKNOWN control-dead"},
		"a dead control, late":    {HalfResult{Saw: sawUnknown, Cause: "control-dead", Control: &Control{}}, "late", "UNKNOWN out-of-time"},
		"a check":                 {HalfResult{Saw: sawCheck, Control: alive}, "", "check"},
		"a check, late":           {HalfResult{Saw: sawCheck, Control: alive}, "late", "check"},
		"a check, no control":     {HalfResult{Saw: sawCheck}, "", "UNKNOWN control-dead"},
		"nothing":                 {HalfResult{}, "", "UNKNOWN"},
	} {
		l := LoginResult{From: "a", To: "b", Login: "c"}
		l.settle(c.half, c.late)
		if got := cameTo(&Logins{Cells: []LoginResult{l}})[0]; got != "a>b c: "+c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	// Nor does a count, of a state this version doesn't know or one that says too
	// little.
	l := &Logins{Cells: []LoginResult{{State: "postponed"}, {State: LoginDenied}, {State: LoginDenied, StoppedAt: "x"}, {State: LoginRefused}, {}, {State: LoginCheck}}}
	if l.count(); *l.Summary != (LoginSummary{Check: 1, Unknown: 4, Refused: 1}) {
		t.Errorf("%+v", *l.Summary)
	}
}

// The table is one more thing a run says. The tests, their summary, the matrix, what
// the headline says of paths, and the exit code are the same with it and without.
func TestLoginTableNeverChangesTheRun(t *testing.T) {
	cells := []suite.Cell{path("laptop>server:22"), path("kiosk>server:22")}
	for i := range cells {
		cells[i].Probe = "ssh"
	}
	for name, tests := range map[string][]suite.Planned{
		"passing": {loginTest("laptop>server root", suite.Allow), loginTest("phone>server root", suite.Deny)},
		"failing": {loginTest("phone>server root", suite.Allow)},
		"none":    nil,
	} {
		var said []string
		for _, l := range []*suite.Logins{nil, sshTable()} {
			run := execute(t, withTable(sshScript(), l, cells...), tests...)
			if (run.Logins != nil) != (l != nil) || (run.Headline.Logins != "") != (l != nil) {
				t.Fatalf("%s: %+v %q", name, run.Logins, run.Headline.Logins)
			}
			run.Logins, run.Headline.Logins = nil, ""
			b, err := json.Marshal(run)
			if err != nil {
				t.Fatal(err)
			}
			said = append(said, string(b))
		}
		if said[0] != said[1] {
			t.Errorf("%s: without the table\n%s\nwith it\n%s", name, said[0], said[1])
		}
	}
}

// Nor does what goes wrong while the logins are tried, or the time they take, with the
// baseline checks deciding the exit code: they're all done by then (0074).
func TestLoginTableNeverChangesTheBaseline(t *testing.T) {
	p := loadTemplate(t, "wide-open", nil)
	var logins []string
	for i := range 30 {
		logins = append(logins, fmt.Sprintf("laptop>server user%d", i), fmt.Sprintf("db>server user%d", i))
	}
	for name, c := range map[string]struct {
		limit  time.Duration // the run's own, as a page run has
		breaks func(*packRun)
	}{
		"nothing": {},
		"logins that take all the time there is": {6 * time.Minute, func(r *packRun) {
			var trying atomic.Bool
			r.cfg.matrixParallel = 1
			r.cfg.LoginsStart = func(int, time.Duration) { trying.Store(true) }
			r.cfg.BaselineStarts = func(int, time.Duration) { trying.Store(false) }
			r.lab.slow = func(_, op string) time.Duration {
				if trying.Load() && op == agent.OpProbe {
					return 12 * time.Second
				}
				return 0
			}
		}},
		"an agent that stops answering": {0, func(r *packRun) {
			r.lab.accounts = func(node string, _ []string) ([]agent.Account, string) { r.lab.stop(node); return nil, "" }
		}},
		"a policy replaced meanwhile": {0, func(r *packRun) {
			replaced := false
			r.cfg.LoginsStart = func(int, time.Duration) { replaced = true }
			r.cfg.Holds = func(context.Context) error {
				if replaced {
					return errors.New("another process applied its policy")
				}
				return nil
			}
		}},
		"listeners moved meanwhile": {0, func(r *packRun) {
			r.cfg.LoginsStart = func(int, time.Duration) { r.lab.moveListeners("server") }
		}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				runs := map[bool]*Run{}
				for _, with := range []bool{false, true} {
					r := newPackRun(t, p, headscale.Name, suite.Options{Findings: "fail"}, everything)
					r.lab.ssh = []string{"server"}
					if c.breaks != nil {
						c.breaks(r)
					}
					if with {
						r.cfg.Logins = table(logins...)
					}
					ctx := t.Context()
					if c.limit > 0 {
						var cancel context.CancelFunc
						ctx, cancel = context.WithTimeout(ctx, c.limit)
						defer cancel()
					}
					run, err := Execute(ctx, r.cfg, r.planned)
					if err != nil || ctx.Err() != nil {
						t.Fatalf("%s: %v %v", name, err, ctx.Err())
					}
					if run.Exit != 1 || run.Baseline.Summary.Findings != 2 {
						t.Errorf("%s, with the table %v: exit %d, %+v", name, with, run.Exit, run.Baseline.Summary)
					}
					if with != (run.Logins != nil) {
						t.Fatalf("%s: %+v", name, run.Logins)
					}
					if with && (run.Logins.Summary.Unknown > 0) != (name != "nothing") {
						t.Errorf("%s: %+v", name, *run.Logins.Summary)
					}
					// What the table says itself, its warnings included.
					run.Logins, run.Headline.Logins, run.Warnings = nil, "", nil
					runs[with] = run
				}
				if diffs := Compare(runs[false], runs[true]); diffs != nil {
					t.Errorf("%s: the table changes the run:\n%s", name, strings.Join(diffs, "\n"))
				}
			})
		})
	}
}

// The pack closes its own listeners before the logins, and a server isn't taken for
// one that another process changed.
func TestLoginsAfterTheBaselinesOwnListeners(t *testing.T) {
	r := newPackRun(t, loadTemplate(t, "wide-open", nil), headscale.Name, suite.Options{}, everything)
	r.lab.ssh, r.lab.logins = []string{"server"}, []string{"laptop>server root"}
	r.cfg.Logins = table("laptop>server root")
	r.cfg.LoginsStart = func(int, time.Duration) {
		if sets := r.lab.sets["server"]; len(sets) != 3 || !slices.Equal(sets[0], sets[2]) {
			t.Errorf("when the logins start, server was given %+v", sets)
		}
	}
	expectTable(t, "after the pack", r.run(t).Logins, "laptop>server root: accepted")

	// A policy that the pack found replaced proves no login, and none is tried.
	r = newPackRun(t, loadTemplate(t, "wide-open", nil), headscale.Name, suite.Options{}, everything)
	r.lab.ssh, r.lab.logins = []string{"server"}, []string{"laptop>server root"}
	r.cfg.Logins = table("laptop>server root")
	r.cfg.LoginsStart = func(int, time.Duration) { t.Error("logins are tried under another policy") }
	r.failHolds(4)
	expectTable(t, "replaced under the pack", r.run(t).Logins, "laptop>server root: UNKNOWN unproved")
}

// A table too long for a job's page costs it no baseline check.
func TestALongLoginTableLeavesThePageItsChecks(t *testing.T) {
	r := newPackRun(t, loadTemplate(t, "wide-open", nil), headscale.Name, suite.Options{}, everything)
	run := r.run(t)
	run.Logins = &Logins{Accounts: []string{"root"}}
	for i := range 9000 {
		run.Logins.Cells = append(run.Logins.Cells, LoginResult{From: "laptop", To: fmt.Sprintf("server-%d", i), Login: "root", State: LoginAccepted})
	}
	run.Logins.count()
	page := runPage(t, run)
	if !strings.Contains(page, "**This page is cut: ") || !strings.Contains(page, "Funnel (read from the policy file, no traffic)") {
		t.Errorf("cut: %v, and the last check is there: %v", strings.Contains(page, "**This page is cut: "), strings.Contains(page, "Funnel (read"))
	}
}

// The accounts are made after the tests, and only those the tests didn't need. What
// goes wrong then costs the logins as those accounts, and never the run.
func TestLoginTableAccountsAtStart(t *testing.T) {
	test := loginTest("laptop>server root", suite.Allow)
	s := sshScript()
	execute(t, withTable(s, sshTable()), test)
	if first, table := s.count("accounts server root"), s.count("accounts server tailsuite-user"); first != 1 || table != 1 || s.count("accounts") != 2 {
		t.Errorf("asked %d times for root and %d for the ordinary account:\n%s", first, table, strings.Join(s.log, "\n"))
	}
	// One that can't be made.
	s = sshScript()
	s.unmade = []string{"server tailsuite-user"}
	run := execute(t, withTable(s, sshTable()), test)
	expectTable(t, "unmade", run.Logins,
		"kiosk>server root: denied network", "laptop>server root: accepted", "phone>server root: denied ssh",
		"kiosk>server tailsuite-user: UNKNOWN no-account", "laptop>server tailsuite-user: UNKNOWN no-account", "phone>server tailsuite-user: UNKNOWN no-account")
	if want := []string{"the lab couldn't make the account tailsuite-user on server, so no login as it is tried there: adduser: a scripted failure"}; !slices.Equal(run.Warnings, want) {
		t.Errorf("warnings %q, want %q", run.Warnings, want)
	}
	if run.Exit != 0 || run.Summary.Pass != 1 {
		t.Errorf("exit %d, %+v", run.Exit, run.Summary)
	}
	// An agent that doesn't say, when no test needs an account.
	s = sshScript()
	s.accounts = func(string, []string) ([]agent.Account, string) { return nil, "a scripted failure" }
	run = execute(t, withTable(s, sshTable()), portTest("laptop>server", suite.Allow))
	if *run.Logins.Summary != (LoginSummary{Unknown: 6}) || run.Exit != 0 || run.Summary.Pass != 1 {
		t.Errorf("%v, exit %d %+v", cameTo(run.Logins), run.Exit, run.Summary)
	}
	if len(run.Warnings) != 1 || !strings.HasPrefix(run.Warnings[0], "the lab couldn't say whether server has the accounts root, tailsuite-user, so no login as them is tried there: ") {
		t.Errorf("warnings %q", run.Warnings)
	}
	if r := run.Logins.Cells[0].Reason; !strings.HasPrefix(r, "the lab couldn't say whether server has the account root, so no login as it was tried: ") {
		t.Error(r)
	}
	for _, p := range s.probes() {
		if p.spec.User != "" {
			t.Errorf("tried %+v", p)
		}
	}
	// One account alone, since a test needed the other.
	one := sshScript()
	one.accounts = func(_ string, names []string) ([]agent.Account, string) {
		if slices.Contains(names, suite.OrdinaryAccount) {
			return nil, "a scripted failure"
		}
		return []agent.Account{{Name: "root", Exists: true}}, ""
	}
	run = execute(t, withTable(one, sshTable()), test)
	if len(run.Warnings) != 1 || !strings.HasPrefix(run.Warnings[0], "the lab couldn't say whether server has the account tailsuite-user, so no login as it is tried there: ") {
		t.Errorf("warnings %q", run.Warnings)
	}
	// The control: with a test that needs one, it's an error, as it was.
	if _, err := Execute(t.Context(), withTable(s, sshTable()), []suite.Planned{test}); err == nil {
		t.Error("a test's own account that nobody made is no error")
	}
}

// Nothing is tried on an engine without SSH logins, or where a rule can't be shown.
func TestLoginTableWhenAllIsRefused(t *testing.T) {
	l := sshTable()
	for i := range l.Cells {
		l.Cells[i].Needs = suite.Needs{Refused: []string{"scripted refuses ssh: it's an SSH login"}, Refusals: []suite.Refusal{{Engine: "scripted", Capability: engine.SSH}}}
	}
	s := sshScript()
	cfg := withTable(s, l)
	cfg.LoginsStart = func(int, time.Duration) { t.Error("said that logins start") }
	run := execute(t, cfg)
	tofu := RefuseAll("scripted", "scripted 0", suite.Options{}, nil, &suite.Matrix{}, l, nil, "tofu/ applies more")
	for cause, run := range map[string]*Run{"engine": run, "tofu": tofu} {
		if *run.Logins.Summary != (LoginSummary{Refused: 6}) {
			t.Errorf("%s: %+v", cause, *run.Logins.Summary)
		}
		for _, c := range run.Logins.Cells {
			if c.State != LoginRefused || c.Cause != cause || c.Reason == "" || (len(c.Refusals) == 1) != (cause == "engine") {
				t.Errorf("%s: %+v", cause, c)
			}
		}
		if want := "SSH logins: none of the 6 could be proven accepted or refused."; run.Headline.Logins != want {
			t.Errorf("%s: %q, want %q", cause, run.Headline.Logins, want)
		}
	}
	if len(s.probes()) != 0 || s.count("accounts") != 0 {
		t.Errorf("sent %+v, and asked for accounts %d times", s.probes(), s.count("accounts"))
	}
	// One that's refused beside others that are tried.
	l = sshTable()
	l.Cells[1].Needs = conditionRemoved
	run = execute(t, withTable(sshScript(), l))
	if want := (LoginSummary{DeniedAtSSH: 3, DeniedAtNetwork: 2, Refused: 1}); *run.Logins.Summary != want {
		t.Errorf("%+v", *run.Logins.Summary)
	}
}

// A lab that no longer holds this run's policy, or a server that another process
// changed, proves no login.
func TestLoginTableIsTakenBack(t *testing.T) {
	other := errors.New("another process applied its own policy")
	all := func(want string) []string {
		var out []string
		for _, l := range cameTo(newLogins(sshTable())) {
			at, _, _ := strings.Cut(l, ":")
			out = append(out, at+": "+want)
		}
		return out
	}
	// The matrix asks whether the policy still holds, after the tests did.
	for name, c := range map[string]struct {
		from  int // which question finds another policy: 1 after the tests, 2 after the matrix, 3 after the logins
		tried bool
	}{"after the tests": {1, false}, "after the matrix": {2, false}, "after the logins": {3, true}} {
		s := sshScript()
		asked := 0
		cfg := withTable(s, sshTable(), path("laptop>server:22"))
		cfg.Holds = func(context.Context) error {
			if asked++; asked >= c.from {
				return other
			}
			return nil
		}
		run := execute(t, cfg)
		expectTable(t, name, run.Logins, all("UNKNOWN unproved")...)
		if want := "SSH logins: none of the 6 could be proven accepted or refused."; run.Headline.Logins != want {
			t.Errorf("%s: %q", name, run.Headline.Logins)
		}
		tried := slices.ContainsFunc(s.probes(), func(p sentProbe) bool { return p.spec.User != "" })
		if tried != c.tried || (s.count("accounts") > 0) != c.tried {
			t.Errorf("%s: logins tried: %v, want %v", name, tried, c.tried)
		}
		for _, l := range run.Logins.Cells {
			if l.StoppedAt != "" || l.Control != nil || !strings.Contains(l.Reason, other.Error()) {
				t.Errorf("%s: %+v", name, l)
			}
		}
	}

	// A check goes with the rest, for each way that a run can lose its proof.
	for want, edit := range map[string]func(*scripted, *Config){
		"check": func(*scripted, *Config) {},
		"UNKNOWN unproved": func(s *scripted, cfg *Config) {
			cfg.Holds = func(context.Context) error {
				if s.count("probe") == 0 {
					return nil
				}
				return other
			}
		},
		"UNKNOWN moved": func(s *scripted, cfg *Config) {
			cfg.LoginsStart = func(int, time.Duration) { s.moveListeners("server") }
		},
	} {
		s := sshScript()
		checked(s)
		l := table("phone>server root")
		l.Cells[0].Needs = demandsACheck
		cfg := withTable(s, l)
		edit(s, &cfg)
		run := execute(t, cfg)
		expectTable(t, "a check that's "+want, run.Logins, "phone>server root: "+want)
		if got := run.Logins.Cells[0]; want != "check" && (got.Control != nil || run.Logins.Summary.Check != 0 || strings.Contains(run.Headline.Logins, "check")) {
			t.Errorf("%s: %+v %q", want, got, run.Headline.Logins)
		}
		if run.Unprove("the policy changed"); run.Logins.Cells[0].State != LoginUnknown || run.Logins.Summary.Check != 0 {
			t.Errorf("Unprove after %s: %+v", want, run.Logins.Cells[0])
		}
	}

	// Another process on the server takes back its logins, and only those.
	s := sshScript()
	s.ssh, s.open = []string{"server", "laptop"}, append(s.open, "server>laptop:22")
	s.logins = append(s.logins, "server>laptop root")
	cfg := withTable(s, table("laptop>server root", "phone>server root", "server>laptop root"))
	cfg.LoginsStart = func(int, time.Duration) { s.moveListeners("server") }
	run := execute(t, cfg)
	expectTable(t, "moved", run.Logins, "laptop>server root: UNKNOWN moved", "phone>server root: UNKNOWN moved", "server>laptop root: accepted")

	// Unprove takes back what's proven, and the headline with it.
	run = execute(t, withTable(sshScript(), sshTable()))
	run.Unprove("the policy changed")
	expectTable(t, "Unprove", run.Logins, all("UNKNOWN unproved")...)
	if run.Logins.Summary.Unknown != 6 || !strings.Contains(run.Headline.Logins, "none of the 6 could be proven") {
		t.Errorf("%+v %q", *run.Logins.Summary, run.Headline.Logins)
	}
}

// Time that runs out leaves what was proven, root before the others, and never holds
// up the run.
func TestLoginTableOutOfTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := sshScript()
		s.hang = []string{"phone>server:22"}
		cfg := withTable(s, table("laptop>server root", "phone>server root", "laptop>server deploy"))
		cfg.matrixTimeout, cfg.matrixParallel = time.Second, 2
		var told []string
		cfg.LoginsStart = func(n int, limit time.Duration) { told = append(told, fmt.Sprintf("%d in %s", n, limit)) }
		run := execute(t, cfg, portTest("laptop>server", suite.Allow))
		expectTable(t, "one hangs", run.Logins, "laptop>server root: accepted", "phone>server root: UNKNOWN out-of-time", "laptop>server deploy: denied ssh")
		if want := "the login table ran out of time (1s for all of it)"; run.Logins.Cells[1].Reason != want {
			t.Errorf("%q, want %q", run.Logins.Cells[1].Reason, want)
		}
		if !slices.Equal(told, []string{"3 in 1s"}) || run.Exit != 0 {
			t.Errorf("told %q, exit %d", told, run.Exit)
		}

		// A check that was shown by then stays.
		s = sshScript()
		s.hang = []string{"laptop>server:22"}
		checked(s)
		l := table("phone>server root", "laptop>server root")
		l.Cells[0].Needs = demandsACheck
		cfg = withTable(s, l)
		cfg.matrixTimeout, cfg.matrixParallel = time.Second, 2
		expectTable(t, "one hangs, beside a check", execute(t, cfg).Logins, "phone>server root: check", "laptop>server root: UNKNOWN out-of-time")

		// One at a time, the first takes all of it: root on every server comes first.
		s = sshScript()
		s.hang = []string{"phone>server:22"}
		cfg = withTable(s, table("laptop>server root", "laptop>server deploy", "phone>server root"))
		cfg.matrixTimeout, cfg.matrixParallel = time.Second, 1
		run = execute(t, cfg)
		expectTable(t, "one at a time", run.Logins, "laptop>server root: accepted", "laptop>server deploy: UNKNOWN out-of-time", "phone>server root: UNKNOWN out-of-time")

		// No time at all: nothing is sent, and nobody is told that logins start.
		s = sshScript()
		cfg = withTable(s, sshTable())
		cfg.LoginsStart = func(int, time.Duration) { t.Error("said that logins start") }
		ctx, cancel := context.WithTimeout(t.Context(), matrixSave)
		defer cancel()
		run, err := Execute(ctx, cfg, nil)
		if err != nil || run.Logins.Summary.Unknown != 6 || run.Logins.Cells[0].Reason != "the run's own time limit left no time for the login table" || len(s.probes()) != 0 {
			t.Errorf("%v %v %+v", err, cameTo(run.Logins), s.probes())
		}

		// Checks that never finish vouch for no login.
		s = sshScript()
		cfg = withTable(s, table("laptop>server root", "phone>server root"))
		cfg.Holds = func(ctx context.Context) error {
			if s.count("probe") == 0 {
				return nil
			}
			<-ctx.Done()
			return ctx.Err()
		}
		run = execute(t, cfg)
		expectTable(t, "unchecked", run.Logins, "laptop>server root: UNKNOWN out-of-time", "phone>server root: UNKNOWN out-of-time")
		if want := "the checks after the login table didn't finish in 1m0s, so its logins can't be vouched for"; run.Logins.Cells[0].Reason != want {
			t.Errorf("%q", run.Logins.Cells[0].Reason)
		}
	})
}

// A server that stops answering refuses nobody, and costs no other server a login.
func TestASilentServerInTheLoginTable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := sshScript()
		s.ssh, s.open = []string{"server", "laptop"}, append(s.open, "server>laptop:22", "phone>laptop:22")
		cfg := withTable(s, table("laptop>server root", "phone>server root", "kiosk>server root", "phone>laptop root", "kiosk>laptop root"))
		cfg.LoginsStart = func(int, time.Duration) { s.stop("server") }
		began := time.Now()
		run := execute(t, cfg)
		for _, l := range run.Logins.Cells {
			if l.To == "server" && l.State != LoginUnknown || l.To == "laptop" && l.State != LoginDenied {
				t.Errorf("%+v", l)
			}
		}
		if took := time.Since(began); took > time.Minute {
			t.Errorf("it took %s", took)
		}
	})
}

// Progress counts every login, tried or not, and ends at the total.
func TestLoginTableProgress(t *testing.T) {
	l := sshTable()
	l.Cells[0].Needs = conditionRemoved
	cfg := withTable(sshScript(), l, path("laptop>server:22"))
	done, total := 0, 0
	cfg.Progress = func(d, n int) { done, total = d, n }
	execute(t, cfg)
	if done != 7 || total != 7 {
		t.Errorf("progress ended at %d of %d, want 7 of 7", done, total)
	}
}

// loginsAs is a finished table: a login for each letter, "a" accepted, "c" a check, "s" refused at
// the SSH rule, "n" at the network, "u" UNKNOWN and "r" REFUSED, as root and then as
// deploy.
func loginsAs(root, deploy string) *Logins {
	l := &Logins{Accounts: []string{"root", "deploy"}}
	for n, states := range []string{root, deploy} {
		as := l.Accounts[n]
		for i, s := range states {
			c := LoginResult{From: fmt.Sprintf("n%d", i), To: "server", Login: as, Reason: "why"}
			switch s {
			case 'a':
				c.State = LoginAccepted
			case 'c':
				c.State = LoginCheck
			case 's':
				c.State, c.StoppedAt = LoginDenied, stoppedAtSSH
			case 'n':
				c.State, c.StoppedAt = LoginDenied, stoppedAtNetwork
			case 'u':
				c.State = LoginUnknown
			case 'r':
				c.State = LoginRefused
			}
			l.Cells = append(l.Cells, c)
		}
	}
	l.count()
	return l
}

func TestLoginHeadline(t *testing.T) {
	for _, c := range []struct{ root, deploy, want string }{
		{"aaa", "aaa", "all 6 tried were accepted. As root: 3 accepted."},
		{"a", "a", "both of the 2 tried were accepted. As root: 1 accepted (n0 → server)."},
		{"s", "n", "neither of the 2 tried was accepted."},
		{"snn", "sss", "none of the 6 tried was accepted."},
		{"ssn", "asn", "1 of the 6 tried was accepted. As root: none accepted."},
		{"sas", "asn", "2 of the 6 tried were accepted. As root: 1 accepted (n1 → server)."},
		{"u", "r", "neither of the 2 could be proven accepted or refused."},
		{"uuu", "rrr", "none of the 6 could be proven accepted or refused."},
		{"sss", "uur", "3 of 6 couldn't be proven. The other 3 were refused."},
		{"sus", "sur", "3 of 6 couldn't be proven. The other 3 were refused. As root: 1 not proven, and the other 2 were refused."},
		{"us", "uu", "3 of 4 couldn't be proven. The other one was refused. As root: 1 not proven, and the other one was refused."},
		{"uu", "ss", "2 of 4 couldn't be proven. The other 2 were refused. As root: 2 not proven."},
		{"aur", "aau", "3 of 6 were accepted, and 3 couldn't be proven. As root: 1 accepted (n0 → server), 2 not proven."},
		{"uu", "au", "1 of 4 was accepted, and 3 couldn't be proven. As root: 2 not proven."},
		{"aas", "asu", "3 of 6 were accepted, 2 were refused, and 1 couldn't be proven. As root: 2 accepted."},
		{"ss", "au", "1 of 4 was accepted, 2 were refused, and 1 couldn't be proven. As root: none accepted."},
		{"ass", "ccs", "1 of the 6 tried was accepted. 2 were asked for a check. As root: 1 accepted (n0 → server)."},
		{"acs", "sss", "1 of the 6 tried was accepted. 1 was asked for a check. As root: 1 accepted (n0 → server), 1 asked for a check (n1 → server)."},
		{"acu", "aas", "3 of 6 were accepted, 1 was refused, and 1 couldn't be proven. 1 was asked for a check. As root: 1 accepted (n0 → server), 1 asked for a check (n1 → server), 1 not proven."},
		{"cc", "cc", "none of the 4 tried was accepted. 4 were asked for a check. As root: 2 asked for a check."},
		{"c", "s", "neither of the 2 tried was accepted. 1 was asked for a check. As root: 1 asked for a check (n0 → server)."},
		{"csu", "asa", "2 of 6 were accepted, 2 were refused, and 1 couldn't be proven. 1 was asked for a check. As root: 1 asked for a check (n0 → server), 1 not proven, 1 refused."},
		{"ssss", "uuucc", "3 of 9 couldn't be proven, 4 were refused, and 2 were asked for a check."},
		{"uu", "cu", "3 of 4 couldn't be proven, and 1 was asked for a check. As root: 2 not proven."},
		{"uc", "a", "1 of 3 was accepted, and 1 couldn't be proven. 1 was asked for a check. As root: 1 asked for a check (n1 → server), 1 not proven."},
	} {
		if got := loginsAs(c.root, c.deploy).sentence(); got != "SSH logins: "+c.want {
			t.Errorf("%s %s: %q, want %q", c.root, c.deploy, got, "SSH logins: "+c.want)
		}
	}
	for want, l := range map[string]*Logins{
		"": nil,
		"SSH logins: the table was left out of this run (--run web).":                                    {Skipped: "--run web"},
		"SSH logins: none was tried. The policy has ssh rules, and no device in lab.yaml has ssh: true.": {NoServer: true},
	} {
		if got := l.sentence(); got != want {
			t.Errorf("%+v: %q, want %q", l, got, want)
		}
	}
	// It comes after the paths and before the policy, and changes neither.
	h := headlineOf(to(80, "oc"))
	before := h.lines()
	h.Logins = "SSH logins: x"
	if want := strings.Replace(before, noAllowAll, "SSH logins: x\n"+noAllowAll, 1); h.lines() != want || before == want {
		t.Errorf("%q, want %q", h.lines(), want)
	}
}

// Every mix of up to six logins: no sentence rounds up what wasn't proven, and each
// number is that of the logins.
func TestLoginHeadlineNeverRoundsUp(t *testing.T) {
	number, brackets := regexp.MustCompile(`\d+`), regexp.MustCompile(`\(.*?\)`)
	disagrees := regexp.MustCompile(`\b1( of (the )?\d+( tried)?)? were\b|[^f] [2-9] (of (the )?\d+( tried)? )?was\b`)
	roundsUp := regexp.MustCompile(`(?i)\b(all|both|every|each|only|none accepted|tried)\b`)
	numbers := func(s string) (out []int) {
		for _, d := range number.FindAllString(brackets.ReplaceAllString(s, ""), -1) {
			v, _ := strconv.Atoi(d)
			out = append(out, v)
		}
		return out
	}
	mixes := 0
	for n := 2; n <= 6; n++ {
		for i := range pow(4, n) {
			states := ""
			for x := i; len(states) < n; x /= 4 {
				states += string("asuc"[x%4])
			}
			for roots := 1; roots < n; roots++ {
				mixes++
				l := loginsAs(states[:roots], states[roots:])
				said := l.sentence()
				all, root, _ := strings.Cut(said, " As root: ")
				checks, rchecks := strings.Count(states, "c"), strings.Count(states[:roots], "c")
				in, denied, unproven := strings.Count(states, "a"), strings.Count(states, "s"), strings.Count(states, "u")
				rin, rdenied, runproven := strings.Count(states[:roots], "a"), strings.Count(states[:roots], "s"), strings.Count(states[:roots], "u")
				at := states[:roots] + "/" + states[roots:] + ": " + strconv.Quote(said)
				if unproven > 0 && roundsUp.MatchString(all) || runproven > 0 && roundsUp.MatchString(root) {
					t.Errorf("%s rounds up %d not proven", at, unproven)
				}
				if (unproven > 0) != strings.Contains(all, "be proven") {
					t.Errorf("%s: %d weren't proven", at, unproven)
				}
				var want []int
				switch {
				case unproven == n, unproven == 0 && (in == 0 || in == n):
					if want = []int{n}; in == n && n == 2 || in == 0 && n == 2 {
						want = []int{2}
					}
				case unproven == 0:
					want = []int{in, n}
				case in == 0 && checks > 0 && denied > 0:
					want = []int{unproven, n, denied}
				case in == 0 && checks > 0:
					want = []int{unproven, n}
				case in == 0 && denied == 1:
					want = []int{unproven, n} // "The other one was refused."
				case in == 0:
					want = []int{unproven, n, denied}
				case denied == 0:
					want = []int{in, n, unproven}
				default:
					want = []int{in, n, denied, unproven}
				}
				if checks > 0 {
					want = append(want, checks)
				}
				if checks > 0 && strings.Contains(all, "other") {
					t.Errorf("%s calls a check one of the others", at)
				}
				if got := numbers(all); !slices.Equal(got, want) {
					t.Errorf("%s has %v, want %v", at, got, want)
				}
				want = nil
				switch {
				case unproven == n: // said of all of them
				case rin > 0 || rchecks > 0:
					for i, of := range []int{rin, rchecks, runproven, rdenied} {
						if of > 0 && (i < 3 || rin == 0) { // with one accepted, the refused aren't counted again
							want = append(want, of)
						}
					}
				case runproven > 0 && rdenied > 1:
					want = []int{runproven, rdenied}
				case runproven > 0:
					want = []int{runproven}
				case in > 0:
					if root != "none accepted." {
						t.Errorf("%s doesn't say that no root login was accepted", at)
					}
				}
				if got := numbers(root); !slices.Equal(got, want) {
					t.Errorf("%s: as root it has %v, want %v", at, got, want)
				}
				if disagrees.MatchString(said) {
					t.Errorf("%s doesn't agree in number", at)
				}
				// The table and the job page have the same counts.
				var text strings.Builder
				writeLogins(&text, l)
				demanded, counts := "", []int{in, denied, unproven}
				if checks > 0 {
					demanded, counts = fmt.Sprintf(" %d check demanded,", checks), []int{in, checks, denied, unproven}
				}
				if want := fmt.Sprintf("\nLogins over Tailscale SSH: %d accepted,%s %d refused at the SSH rule, 0 refused at the network, %d not proven\n", in, demanded, denied, unproven); !strings.HasPrefix(text.String(), want) {
					t.Errorf("%s, and the table %q", at, text.String())
				}
				if !slices.Equal(numbers(l.Summary.markdownLine()), counts) {
					t.Errorf("%s, and the page %q", at, l.Summary.markdownLine())
				}
			}
		}
	}
	if mixes < 4000 {
		t.Errorf("only %d mixes", mixes)
	}
}

func textOf(t *testing.T, r *Run) string {
	t.Helper()
	var b bytes.Buffer
	if err := WriteText(&b, r); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestWriteTextLoginTable(t *testing.T) {
	l := sshTable()
	l.Cells[3].Needs = suite.Needs{Refused: []string{"SSH rule /ssh/1 has a recorder"}}
	l.Cells[5].Needs = demandsACheck
	s := sshScript()
	s.reply = func(from, _ string, spec agent.ProbeSpec) *agent.ProbeResult {
		if from != "kiosk" && spec.User == "tailsuite-user" {
			return &agent.ProbeResult{Outcome: agent.Check, Connected: true}
		}
		return nil
	}
	run := execute(t, withTable(s, l, path("laptop>server:22")))
	out := textOf(t, run)
	const want = `
Logins over Tailscale SSH: 1 accepted, 1 check demanded, 1 refused at the SSH rule, 1 refused at the network, 2 not proven
  server as root            accepted from laptop; refused at the SSH rule from phone; refused at the network from kiosk (control: laptop)
  server as tailsuite-user  check demanded from phone; not proven from kiosk, laptop
tailsuite-user is the name tailsuite gives to an ordinary account.
The accounts are the lab's own, so accepted, check demanded and refused say what the policy did, not that your server has the account.
A check asks whoever logs in to sign in again. Nobody does that in the lab, so this shows that the server asks, not what comes after.

SSH logins not proven in this lab (not counted as accepted or refused):
  REFUSED kiosk → server as tailsuite-user
          SSH rule /ssh/1 has a recorder
  UNKNOWN laptop → server as tailsuite-user
          the SSH server asked for a check, but no ssh rule in the policy demands one of laptop on server as tailsuite-user, as tailsuite reads them, so the lab may not hold what the policy says
`
	if !strings.HasSuffix(out, want+"no test was proven\n") && !strings.Contains(out, want) {
		t.Errorf("the text is\n%s\nwant in it\n%s", out, want)
	}
	if want := "\n" + run.Headline.Logins + "\nCan't tell"; !strings.Contains(out, want) {
		t.Errorf("no %q in\n%s", want, out)
	}
	if strings.Index(out, "What reaches what") > strings.Index(out, "Logins over") {
		t.Errorf("the logins come before the matrix:\n%s", out)
	}

	// The server's own client as the control, a table with nothing proven, and one
	// with no ordinary account.
	s = sshScript()
	s.open = nil
	out = textOf(t, execute(t, withTable(s, table("kiosk>server root", "phone>server root"))))
	if want := "refused at the network from kiosk, phone (control: server's own client says its SSH server is on)\nThe accounts are"; !strings.Contains(out, want) {
		t.Errorf("no %q in\n%s", want, out)
	}
	out = textOf(t, RefuseAll("x", "x", suite.Options{}, nil, &suite.Matrix{}, sshTable(), nil, "why"))
	if strings.Contains(out, "The accounts are") || !strings.Contains(out, "0 accepted, 0 refused at the SSH rule, 0 refused at the network, 6 not proven") {
		t.Errorf("nothing proven:\n%s", out)
	}
}

func TestLoginTableIsLeftOut(t *testing.T) {
	s := sshScript()
	for want, l := range map[string]*suite.Logins{
		"SSH logins: the table was left out of this run (--run web).":                                    {Skipped: "--run web", SkippedBy: &suite.Skip{Flag: "run", Value: "web"}},
		"SSH logins: none was tried. The policy has ssh rules, and no device in lab.yaml has ssh: true.": {NoServer: true},
	} {
		cfg := withTable(s, l)
		cfg.LoginsStart = func(int, time.Duration) { t.Error("said that logins start") }
		for _, run := range []*Run{execute(t, cfg), RefuseAll("x", "x", suite.Options{}, nil, &suite.Matrix{}, l, nil, "why")} {
			out := textOf(t, run)
			if !strings.Contains(out, "\n"+want+"\n") || strings.Contains(out, "Logins over") || strings.Contains(runPage(t, run), "\nSSH logins:") && !strings.Contains(runPage(t, run), "<pre>") {
				t.Errorf("the text is\n%s", out)
			}
			if head, _, _ := strings.Cut(runPage(t, run), "<pre>"); strings.Contains(head, "SSH logins") {
				t.Errorf("the page counts logins that weren't planned:\n%s", head)
			}
			b, err := json.Marshal(run.Logins)
			if err != nil || strings.Contains(string(b), "summary") || !strings.Contains(string(b), `"cells":[]`) {
				t.Errorf("%s %v", b, err)
			}
			run.Unprove("again")
			if run.Logins.Summary != nil || run.Headline.Logins != want {
				t.Errorf("taken back: %+v %q", run.Logins, run.Headline.Logins)
			}
		}
	}
	// Nothing to say of logins: no word of them, and no key.
	run := execute(t, s.config(path("laptop>server:22")))
	b, _ := json.Marshal(run)
	if strings.Contains(string(b), `"logins"`) || strings.Contains(strings.ToLower(textOf(t, run)), "login") {
		t.Errorf("%s\n%s", b, textOf(t, run))
	}
	if len(s.probes()) != 1 {
		t.Errorf("sent %+v", s.probes())
	}
}

func TestLoginTableJSON(t *testing.T) {
	run := execute(t, withTable(sshScript(), sshTable()))
	b, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"logins":{"accounts":["root","tailsuite-user"],"ordinary":"tailsuite-user","cells":[{"from":"kiosk","to":"server","login":"root","state":"denied","stoppedAt":"network",`,
		`{"from":"laptop","to":"server","login":"root","state":"accepted","outcome":{`,
		`"control":{"from":"phone","alive":true}}`,
		`"summary":{"accepted":1,"check":0,"deniedAtSSH":3,"deniedAtNetwork":2,"unknown":0,"refused":0}`,
		`"logins":"SSH logins: 1 of the 6 tried was accepted. As root: 1 accepted (laptop → server)."`,
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %s in\n%s", want, b)
		}
	}
	var back Run
	if err := json.Unmarshal(b, &back); err != nil || Compare(run, &back) != nil || textOf(t, run) != textOf(t, &back) {
		t.Errorf("read back: %v %q", err, Compare(run, &back))
	}
	// A check has a state and a count of its own, and no place where it was refused.
	s, l := sshScript(), table("phone>server root", "laptop>server root")
	checked(s)
	l.Cells[0].Needs = demandsACheck
	if b, err = json.Marshal(execute(t, withTable(s, l)).Logins); err != nil || !strings.Contains(string(b), `"login":"root","state":"check","outcome":{"outcome":"check",`) ||
		!strings.Contains(string(b), `"summary":{"accepted":1,"check":1,"deniedAtSSH":0,`) || strings.Contains(string(b), "stoppedAt") {
		t.Errorf("%s %v", b, err)
	}
	// A file from before checks counts none, and says nothing of them.
	var before Run
	if err := json.Unmarshal([]byte(`{"logins":{"accounts":["root"],"cells":[{"from":"a","to":"b","login":"root","state":"accepted"}],"summary":{"accepted":1,"deniedAtSSH":0,"deniedAtNetwork":0,"unknown":0,"refused":0}}}`), &before); err != nil {
		t.Fatal(err)
	}
	if out := textOf(t, &before); strings.Contains(out, "check") || !strings.Contains(out, "1 accepted, 0 refused at the SSH rule") {
		t.Errorf("a file from before checks:\n%s", out)
	}
	// A file from before the table says nothing of logins, and never "none".
	var old Run
	if err := json.Unmarshal([]byte(`{"engine":"headscale","tests":[],"summary":{},"matrix":{"cells":[]},"headline":{"title":"t","policy":"p","leads":false,"allowAll":{"state":"unclear"}},"exit":2}`), &old); err != nil {
		t.Fatal(err)
	}
	if out := textOf(t, &old); old.Logins != nil || strings.Contains(strings.ToLower(out), "login") {
		t.Errorf("%+v\n%s", old.Logins, out)
	}
}

func TestMarkdownLogins(t *testing.T) {
	for want, l := range map[string]*Logins{
		"SSH logins: 1 accepted, 3 refused by the policy (2 at the SSH rule, 1 at the network), 2 not proven.\n":                      loginsAs("ass", "nur"),
		"SSH logins: 2 accepted, 0 refused by the policy, 0 not proven.\n":                                                            loginsAs("a", "a"),
		"SSH logins: 1 accepted, 2 asked for a check, 1 refused by the policy (1 at the SSH rule, 0 at the network), 0 not proven.\n": loginsAs("ac", "cs"),
	} {
		r := &Run{Matrix: startupMatrix(), Logins: l}
		r.Headline = NewHeadline(r.Matrix, policy.AllowAll{State: policy.AllowAllNotFound}, false)
		r.Headline.Logins = l.sentence()
		page := runPage(t, r)
		if in := checkPage(t, page); !strings.Contains(page, " refused.\n"+want) || !strings.Contains(in, "Logins over Tailscale SSH: ") || !strings.Contains(in, "\n"+l.sentence()) && !strings.Contains(in, strings.ReplaceAll(l.sentence(), "'", "&#39;")) {
			t.Errorf("no %q on the page:\n%s", want, page)
		}
	}
}

func TestCompareLoginTables(t *testing.T) {
	sample := func() *Run {
		l := loginsAs("as", "nr")
		l.Cells = slices.Clone(l.Cells)
		slices.SortFunc(l.Cells, func(a, b LoginResult) int { return strings.Compare(a.Login+a.From, b.Login+b.From) })
		return &Run{Logins: l}
	}
	same := sample()
	slices.Reverse(same.Logins.Cells)
	for i := range same.Logins.Cells {
		same.Logins.Cells[i].Reason, same.Logins.Cells[i].Outcome = "other prose", &agent.ProbeResult{}
	}
	if diffs := Compare(sample(), same); diffs != nil {
		t.Errorf("the same logins differ: %q", diffs)
	}
	// By login and source: deploy n0 at the network, deploy n1 REFUSED, root n0
	// accepted, root n1 at the SSH rule.
	for want, edit := range map[string]func(*Run){
		"SSH logins are only in the first run": func(r *Run) { r.Logins = nil },
		`SSH logins skipped: "" != "--run web" (by run "web")`: func(r *Run) {
			r.Logins.Skipped, r.Logins.SkippedBy = "--run web", &suite.Skip{Flag: "run", Value: "web"}
		},
		"SSH logins with no server: false != true":                       func(r *Run) { r.Logins.NoServer = true },
		"SSH logins as: ":                                                func(r *Run) { r.Logins.Accounts = []string{"root"} },
		"SSH login n1 → server as root is only in the first run":         func(r *Run) { r.Logins.Cells = r.Logins.Cells[:3] },
		"SSH login n0 → server as root is twice in the second run":       func(r *Run) { r.Logins.Cells = append(r.Logins.Cells, r.Logins.Cells[2]) },
		"SSH login n0 → server as root state: accepted != UNKNOWN":       func(r *Run) { r.Logins.Cells[2].State = LoginUnknown },
		"SSH login n0 → server as root state: accepted != check":         func(r *Run) { r.Logins.Cells[2].State = LoginCheck },
		`SSH login n0 → server as deploy refused at: "network" != "ssh"`: func(r *Run) { r.Logins.Cells[0].StoppedAt = stoppedAtSSH },
		`SSH login n1 → server as deploy cause: "" != "tofu"`:            func(r *Run) { r.Logins.Cells[1].Cause = "tofu" },
		"SSH login n1 → server as deploy refusals: ":                     func(r *Run) { r.Logins.Cells[1].Refusals = []suite.Refusal{{Rule: "/ssh/1"}} },
	} {
		b := sample()
		edit(b)
		if diffs := Compare(sample(), b); !strings.Contains(strings.Join(diffs, "\n"), want) || len(Compare(b, sample())) != len(diffs) {
			t.Errorf("%q isn't in %q", want, diffs)
		}
	}
	a, b := &Run{Headline: &Headline{Logins: "a"}}, &Run{Headline: &Headline{Logins: "b"}}
	if diffs := Compare(a, b); !slices.Equal(diffs, []string{`headline logins: "a" != "b"`}) {
		t.Errorf("%q", diffs)
	}
}
