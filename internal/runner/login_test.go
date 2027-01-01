package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// These run on the scripted lab: they check what the runner makes of an SSH
// server's answers. The integration tests are the evidence.

// ruledIn are the logins that the scripted policy's ssh rules let in, as the
// planner would read them.
var ruledIn = []string{"laptop>server root", "server>laptop root"}

// loginTest is a test of one login, from "laptop>server root".
func loginTest(l, expect string) suite.Planned {
	p, user, _ := strings.Cut(l, " ")
	c := path(p + ":22")
	c.Probe = "ssh"
	if slices.Contains(ruledIn, l) {
		c.Needs.SSHRules = []string{"/ssh/0"}
	}
	return suite.Planned{Test: suite.Test{Name: l + " " + expect, From: c.From, To: c.To, Port: 22, SSH: user, Expect: expect, Protocols: []string{"tcp"}}, Pairs: []suite.PlannedPair{c.PlannedPair}}
}

// portTest is a test of an SSH server's port, without a login.
func portTest(p, expect string) suite.Planned {
	c := path(p + ":22")
	c.Probe = "ssh"
	return suite.Planned{Test: suite.Test{Name: p + " " + expect, From: c.From, To: c.To, Port: 22, Expect: expect, Protocols: []string{"tcp"}}, Pairs: []suite.PlannedPair{c.PlannedPair}}
}

// sshScript is a lab where laptop may log in to server as root, phone reaches
// server and may not, and kiosk doesn't reach it.
func sshScript() *scripted {
	return &scripted{nodes: []string{"laptop", "phone", "kiosk", "server"}, ssh: []string{"server"},
		open: []string{"laptop>server:22", "phone>server:22"}, logins: []string{"laptop>server root"}}
}

// answerLogins makes every login from a node come back as given, and leaves the
// first-line probes, the controls among them, as they are.
func answerLogins(s *scripted, from string, res agent.ProbeResult) {
	s.reply = func(f, _ string, spec agent.ProbeSpec) *agent.ProbeResult {
		if f == from && spec.User != "" {
			return &res
		}
		return nil
	}
}

// ownPolicy makes server's client say something else of its SSH server.
func ownPolicy(s *scripted, edit func(*engine.SSHServer)) {
	s.server = func(string) (*engine.SSHServer, error) {
		got := engine.SSHServer{On: true, Current: true}
		edit(&got)
		return &got, nil
	}
}

// A login is refused by the policy only when each condition of the plan's section
// 2 holds. Here each is broken on its own, on a login that would otherwise be a
// proven refusal: none passes a deny, and none passes or fails an allow.
func TestSSHHalf(t *testing.T) {
	accept := func(who map[string]any, users map[string]string) engine.SSHRule {
		return engine.SSHRule{Principals: []map[string]any{who}, Users: users, Action: &engine.SSHAction{Accept: true}}
	}
	phone := map[string]any{"nodeIP": "100.64.0.2"}

	type want struct{ cause, reason string }
	const atTheRule, atTheNetwork = "phone>server root", "kiosk>server root"
	for name, c := range map[string]struct {
		login string
		edit  func(*scripted)
		want
	}{
		// Refused at the SSH rule.
		"the text isn't one of the two": {atTheRule, func(s *scripted) {
			answerLogins(s, "phone", agent.ProbeResult{Outcome: agent.Error, Connected: true, Detail: "the SSH server said something unexpected: go away"})
		}, want{"probe-error", "go away"}},
		"another device has the address": {atTheRule, func(s *scripted) {
			s.holds = map[string]string{"server": "100.64.0.99"}
		}, want{"other-peer", "server doesn't hold the address that was tried"}},
		"nobody says who has the address": {atTheRule, func(s *scripted) {
			s.holds = map[string]string{"server": ""}
		}, want{"probe-error", "couldn't say whether the address is its own"}},
		"the account can't be made": {atTheRule, func(s *scripted) {
			s.unmade = []string{"server root"}
		}, want{"no-account", "the lab couldn't make the account root on server"}},
		"the account is gone": {atTheRule, func(s *scripted) {
			answerLogins(s, "phone", agent.ProbeResult{Outcome: agent.NoAccount, Connected: true, Detail: `tailscale: failed to look up local user "root"`})
		}, want{"no-account", "found no account root on server, though the lab had said that it was there, so"}},
		"the policy lets the login in": {atTheRule, func(s *scripted) {
			ownPolicy(s, func(got *engine.SSHServer) {
				got.Policy.Rules = []engine.SSHRule{accept(phone, map[string]string{"root": "root"})}
			})
		}, want{"ssh-may-accept", "may let phone in as root"}},
		"the policy lets the source's other address in": {atTheRule, func(s *scripted) {
			ownPolicy(s, func(got *engine.SSHServer) {
				got.Policy.Rules = []engine.SSHRule{accept(map[string]any{"nodeIP": s.addr6("phone").String()}, map[string]string{"root": "root"})}
			})
		}, want{"ssh-may-accept", ""}},
		"the policy lets in every login": {atTheRule, func(s *scripted) {
			ownPolicy(s, func(got *engine.SSHServer) {
				got.Policy.Rules = []engine.SSHRule{accept(phone, map[string]string{"*": "="})}
			})
		}, want{"ssh-may-accept", ""}},
		"the policy may mean the source": {atTheRule, func(s *scripted) {
			ownPolicy(s, func(got *engine.SSHServer) {
				got.Policy.Rules = []engine.SSHRule{accept(map[string]any{"userLogin": "bob@example.com"}, map[string]string{"root": "root"})}
			})
		}, want{"ssh-may-accept", ""}},
		"the policy asks for a check": {atTheRule, func(s *scripted) {
			ownPolicy(s, func(got *engine.SSHServer) {
				rule := accept(phone, map[string]string{"root": "root"})
				rule.Action = &engine.SSHAction{HoldAndDelegate: "https://unused.example"}
				got.Policy.Rules = []engine.SSHRule{rule}
			})
		}, want{"ssh-may-accept", ""}},
		"the policy can't be read": {atTheRule, func(s *scripted) {
			s.server = func(string) (*engine.SSHServer, error) { return nil, errScripted }
		}, want{"ssh-unreadable", "the SSH policy that server holds couldn't be read"}},
		"the policy is half read": {atTheRule, func(s *scripted) {
			ownPolicy(s, func(got *engine.SSHServer) { got.Policy.Unreadable = errScripted })
		}, want{"ssh-may-accept", ""}},
		"the policy isn't this run's": {atTheRule, func(s *scripted) {
			ownPolicy(s, func(got *engine.SSHServer) { got.Current = false })
		}, want{"ssh-unreadable", "isn't this run's"}},

		// Refused at the network.
		"the filter may admit the source": {atTheNetwork, func(s *scripted) {
			s.filter = func(string) (*engine.Filter, error) {
				return &engine.Filter{Rules: []engine.FilterRule{{SrcIPs: []string{"100.64.0.0/29"}, DstPorts: []engine.DstPort{{IP: "*", Ports: engine.PortRange{First: 22, Last: 22}}}}}}, nil
			}
		}, want{"filter-may-admit", "may admit the source"}},
		"the filter can't be read": {atTheNetwork, func(s *scripted) {
			s.filter = func(string) (*engine.Filter, error) { return nil, errScripted }
		}, want{"filter-unreadable", ""}},
		"nobody the filter admits gets the first line": {atTheNetwork, func(s *scripted) {
			s.reply = func(string, string, agent.ProbeSpec) *agent.ProbeResult {
				return &agent.ProbeResult{Outcome: agent.Timeout, Detail: "i/o timeout"}
			}
		}, want{"control-dead", "couldn't show server's SSH server running, so a dead one can't be ruled out"}},
		"the server is off, and nobody is admitted": {atTheNetwork, func(s *scripted) {
			s.open = nil
			ownPolicy(s, func(got *engine.SSHServer) { got.On = false })
		}, want{"control-dead", ""}},
		"another device has the address, and nobody is admitted": {atTheNetwork, func(s *scripted) {
			s.open, s.holds = nil, map[string]string{"server": "100.64.0.99"}
		}, want{"control-dead", ""}},

		// Neither accepted nor refused, whatever the policy.
		"a check": {atTheRule, func(s *scripted) {
			answerLogins(s, "phone", agent.ProbeResult{Outcome: agent.Check, Connected: true, Detail: "the server asks for an SSH check"})
		}, want{"ssh-rules-differ", "the SSH server asked for a check, but no ssh rule in the policy demands one of phone on server as root"}},
		"a check in other words": {atTheRule, func(s *scripted) {
			answerLogins(s, "phone", agent.ProbeResult{Outcome: agent.Error, Connected: true, Detail: "the SSH server asks for something like an SSH check"})
		}, want{"probe-error", "something like an SSH check"}},
		"a refused connection": {atTheRule, func(s *scripted) {
			answerLogins(s, "phone", agent.ProbeResult{Outcome: agent.Refused, Detail: "connection refused"})
		}, want{"target-refused", ""}},
		"a server that says nothing": {atTheRule, func(s *scripted) {
			answerLogins(s, "phone", agent.ProbeResult{Outcome: agent.Timeout, Connected: true, Detail: "connected, but the SSH server said nothing"})
		}, want{"silent", ""}},
		"no answer that the filter explains": {atTheRule, func(s *scripted) {
			answerLogins(s, "phone", agent.ProbeResult{Outcome: agent.Timeout, Detail: "i/o timeout"})
		}, want{"filter-may-admit", ""}},
		"another SSH server": {atTheRule, func(s *scripted) {
			answerLogins(s, "phone", agent.ProbeResult{Outcome: agent.Error, Connected: true, Detail: "not Tailscale's SSH server"})
		}, want{"probe-error", ""}},
		"an answer nobody knows": {atTheRule, func(s *scripted) {
			answerLogins(s, "phone", agent.ProbeResult{Outcome: "postponed", Connected: true})
		}, want{"probe-error", ""}},
		"accepted by another device": {atTheRule, func(s *scripted) {
			answerLogins(s, "phone", agent.ProbeResult{Outcome: agent.Success, Connected: true})
			s.holds = map[string]string{"server": "100.64.0.99"}
		}, want{"other-peer", ""}},
		"no agent to try it": {atTheRule, func(s *scripted) {
			s.loses = func(node, op string) bool { return node == "phone" && op == agent.OpProbe }
		}, want{"probe-error", ""}},
	} {
		for _, expect := range []string{suite.Deny, suite.Allow} {
			// The control: without the edit it's a proven refusal.
			s := sshScript()
			p := onlyPair(t, execute(t, s.config(), loginTest(c.login, expect)))
			if want := map[string]Result{suite.Deny: Pass, suite.Allow: Fail}[expect]; p.Result != want || p.stoppedAt() == "" {
				t.Fatalf("%s, %s, before the edit: %+v", name, expect, p)
			}
			s = sshScript()
			c.edit(s)
			run := execute(t, s.config(), loginTest(c.login, expect))
			p = onlyPair(t, run)
			h := p.Halves[0]
			if p.Result != Unknown || p.Cause != "halves" || h.Saw != sawUnknown || h.Cause != c.cause || h.StoppedAt != "" || !strings.Contains(p.Reason, c.reason) || p.Reason == "" {
				t.Errorf("%s, %s: %s (%s): %+v, want UNKNOWN for %s", name, expect, p.Result, p.Reason, h, c.cause)
			}
			if run.Exit != 2 || run.Tests[0].SSH != "root" {
				t.Errorf("%s, %s: exit %d, login %q", name, expect, run.Exit, run.Tests[0].SSH)
			}
		}
	}

	// What holds: one login accepted, and one refused in each place, with its own
	// control.
	for l, c := range map[string]struct {
		result          Result // for a deny
		stopped         string
		control         *Control
		deny, allow     string // the reason of each
		outcome         agent.Outcome
		serverWasAsked  int
		everybodyElseIs func(*scripted)
	}{
		"laptop>server root": {Fail, "", nil, "expected deny, and the login as root got in", "", agent.Success, 0, nil},
		"phone>server root": {Pass, "ssh", &Control{From: "phone", Alive: true}, "", "expected allow, and the login as root was refused at the SSH rule",
			agent.Denied, 1, nil},
		"laptop>server deploy": {Pass, "ssh", &Control{From: "laptop", Alive: true}, "", "expected allow, and the login as deploy was refused at the SSH rule",
			agent.Denied, 1, nil},
		"kiosk>server root": {Pass, "network", &Control{From: "laptop", Alive: true, Outcome: &agent.ProbeResult{Outcome: agent.Success, Connected: true}}, "", "expected allow, and the login as root was refused at the network",
			agent.Timeout, 0, nil},
		"kiosk>server deploy": {Pass, "network", &Control{From: "server", Alive: true, SSHServer: "on"}, "", "expected allow, and the login as deploy was refused at the network",
			agent.Timeout, 1, func(s *scripted) { s.open = nil }},
	} {
		for expect, reason := range map[string]string{suite.Deny: c.deny, suite.Allow: c.allow} {
			s := sshScript()
			if c.everybodyElseIs != nil {
				c.everybodyElseIs(s)
			}
			p := onlyPair(t, execute(t, s.config(), loginTest(l, expect)))
			result := c.result
			if expect == suite.Allow {
				result = map[Result]Result{Pass: Fail, Fail: Pass}[result]
			}
			h := p.Halves[0]
			if p.Result != result || p.Reason != reason || h.StoppedAt != c.stopped || h.Outcome.Outcome != c.outcome || h.Probe != "ssh" || h.Protocol != "tcp" || h.Cause != "" {
				t.Errorf("%s, %s: %+v", l, expect, p)
			}
			got, _ := json.Marshal(h.Control)
			if want, _ := json.Marshal(c.control); string(got) != string(want) {
				t.Errorf("%s, %s: the control is %s, want %s", l, expect, got, want)
			}
			if n := s.count("ssh server server"); n != c.serverWasAsked {
				t.Errorf("%s, %s: server's client was asked %d times, want %d", l, expect, n, c.serverWasAsked)
			}
		}
	}
}

// The server decides by the rules that the engine compiled, which may not be what the
// policy's say. A login that gets in when no ssh rule lets it in proves nothing, and
// nor does one that's turned down when a rule does (0067). Who gets no answer at all
// is the network rules' doing, whatever the ssh rules say.
func TestALoginTheRulesDontExplain(t *testing.T) {
	const letsIn, saysNo, silent = "laptop>server root", "phone>server root", "kiosk>server root"
	for name, c := range map[string]struct {
		login  string
		rules  []string
		deny   Result // for expect: deny, and allow is the reverse
		reason string // of an UNKNOWN
	}{
		"let in by a rule":              {letsIn, []string{"/ssh/0"}, Fail, ""},
		"let in by none":                {letsIn, nil, Unknown, "the SSH server let the login in, but no ssh rule in the policy lets laptop in to server as root"},
		"turned down, and no rule":      {saysNo, nil, Pass, ""},
		"turned down, in spite of one":  {saysNo, []string{"/ssh/2", "/ssh/3"}, Unknown, "the SSH server refused the login, but SSH rule /ssh/2 in the policy lets phone in to server as root"},
		"no answer, and no rule":        {silent, nil, Pass, ""},
		"no answer, in spite of a rule": {silent, []string{"/ssh/0"}, Pass, ""},
	} {
		for _, expect := range []string{suite.Deny, suite.Allow} {
			pt := loginTest(c.login, expect)
			pt.Pairs[0].Needs.SSHRules = c.rules
			run := execute(t, sshScript().config(), pt)
			p := onlyPair(t, run)
			want := c.deny
			if expect == suite.Allow {
				want = map[Result]Result{Pass: Fail, Fail: Pass, Unknown: Unknown}[want]
			}
			h := p.Halves[0]
			if p.Result != want || (h.Cause == "ssh-rules-differ") != (want == Unknown) || !strings.Contains(p.Reason, c.reason) {
				t.Errorf("%s, %s: %s (%s) %+v, want %s", name, expect, p.Result, p.Reason, h, want)
			}
			if want == Unknown && (h.Saw != sawUnknown || h.StoppedAt != "" || h.Control != nil || h.Outcome == nil || run.Exit != 2) {
				t.Errorf("%s, %s: exit %d, %+v", name, expect, run.Exit, h)
			}
		}
	}
	// And with a rule that demands a check: whoever it lets in or turns down without
	// one wasn't treated as it says, whatever else lets them in (0075).
	for name, c := range map[string]struct{ login, reason string }{
		"let in without the check":   {letsIn, "the SSH server let the login in without a check, but SSH rule /ssh/4 in the policy demands one"},
		"turned down, and not asked": {saysNo, "the SSH server refused the login, but SSH rule /ssh/4 in the policy demands a check of phone on server as root"},
	} {
		for _, expect := range []string{suite.Deny, suite.Allow, suite.Check} {
			pt := loginTest(c.login, expect)
			pt.Pairs[0].Needs = demandsACheck
			p := onlyPair(t, execute(t, sshScript().config(), pt))
			if h := p.Halves[0]; p.Result != Unknown || h.Cause != "ssh-rules-differ" || h.Saw != sawUnknown || !strings.Contains(p.Reason, c.reason) {
				t.Errorf("%s, %s: %s (%s) %+v", name, expect, p.Result, p.Reason, h)
			}
		}
	}
	// What the server's own policy says of a refusal comes first: it says more.
	s := sshScript()
	ownPolicy(s, func(got *engine.SSHServer) { got.Policy.Unreadable = errScripted })
	pt := loginTest(saysNo, suite.Deny)
	pt.Pairs[0].Needs.SSHRules = []string{"/ssh/0"}
	if h := onlyPair(t, execute(t, s.config(), pt)).Halves[0]; h.Cause != "ssh-may-accept" {
		t.Errorf("%+v", h)
	}
}

// A refusal that doesn't say where it happened passes nothing and fails nothing. No
// login comes to that today, so only this shows it.
func TestARefusalWithNoPlaceIsNotOne(t *testing.T) {
	for _, expect := range []string{suite.Deny, suite.Allow} {
		for place, want := range map[string]Result{"": Unknown, "elsewhere": Unknown, stoppedAtNetwork: Pass, stoppedAtSSH: Pass} {
			if want == Pass && expect == suite.Allow {
				want = Fail
			}
			if got, reason, _ := judgeLogin(expect, "root", HalfResult{Saw: sawBlocked, StoppedAt: place, Reason: "why"}); got != want || got == Unknown && reason != "why" {
				t.Errorf("%s, refused at %q: %s (%s), want %s", expect, place, got, reason, want)
			}
		}
	}
}

// demandsACheck are the needs of a login that one rule accepts and another holds up.
var demandsACheck = suite.Needs{SSHRules: []string{"/ssh/0", "/ssh/4"}, SSHChecks: []string{"/ssh/4"}}

// checked makes the server ask for a check of every login from phone.
func checked(s *scripted) {
	answerLogins(s, "phone", agent.ProbeResult{Outcome: agent.Check, Connected: true, Detail: "the server asks for an SSH check"})
}

// A demanded check is the policy's only when all of its evidence holds (0075). Here
// each piece is broken on its own, on a check that would otherwise count: whatever
// the test expects, it then proves nothing.
func TestACheckNeedsItsEvidence(t *testing.T) {
	results := map[string]Result{suite.Check: Pass, suite.Allow: Fail, suite.Deny: Fail}
	for name, c := range map[string]struct {
		edit   func(*scripted, *Config, *suite.Needs)
		cause  string // the half's, or the pair's when the run takes it back
		reason string
	}{
		"other words": {func(s *scripted, _ *Config, _ *suite.Needs) {
			answerLogins(s, "phone", agent.ProbeResult{Outcome: agent.Error, Connected: true, Detail: "the SSH server asks for something like an SSH check"})
		}, "probe-error", "something like an SSH check"},
		"no words at all": {func(s *scripted, _ *Config, _ *suite.Needs) {
			answerLogins(s, "phone", agent.ProbeResult{Outcome: agent.Timeout, Connected: true, Detail: "connected, but the SSH server said nothing after its first line"})
		}, "silent", "the connection opened, then nothing answered"},
		"another device has the address": {func(s *scripted, _ *Config, _ *suite.Needs) { s.holds = map[string]string{"server": "100.64.0.99"} },
			"other-peer", "the SSH server asked for a check, but server doesn't hold the address that was tried, so the demand may not be the policy's"},
		"nobody says who has the address": {func(s *scripted, _ *Config, _ *suite.Needs) { s.holds = map[string]string{"server": ""} }, "probe-error", "the SSH server asked for a check, but server's agent couldn't say"},
		"the policy can't be read": {func(s *scripted, _ *Config, _ *suite.Needs) {
			s.server = func(string) (*engine.SSHServer, error) { return nil, errScripted }
		}, "ssh-unreadable", "the SSH server asked for a check, but the SSH policy that server holds couldn't be read"},
		"the policy isn't this run's": {func(s *scripted, _ *Config, _ *suite.Needs) {
			ownPolicy(s, func(got *engine.SSHServer) { got.Current = false })
		}, "ssh-unreadable", "the SSH server asked for a check, but the SSH policy that server holds isn't this run's"},
		"only accept rules": {func(_ *scripted, _ *Config, n *suite.Needs) { n.SSHChecks = nil },
			"ssh-rules-differ", "the SSH server asked for a check, but no ssh rule in the policy demands one of phone on server as root"},
		"no rule":    {func(_ *scripted, _ *Config, n *suite.Needs) { *n = suite.Needs{} }, "ssh-rules-differ", "no ssh rule in the policy demands one"},
		"no account": {func(s *scripted, _ *Config, _ *suite.Needs) { s.unmade = []string{"server root"} }, "no-account", "couldn't make the account"},
		"the policy was replaced": {func(_ *scripted, cfg *Config, _ *suite.Needs) {
			cfg.Holds = func(context.Context) error { return errScripted }
		}, "unproved", ""},
		"the server's listeners changed": {func(s *scripted, cfg *Config, _ *suite.Needs) {
			cfg.afterDeclare = func() { s.moveListeners("server") }
		}, "moved", ""},
	} {
		for expect, want := range results {
			try := func(edit func(*scripted, *Config, *suite.Needs)) *Run {
				s := sshScript()
				checked(s)
				pt := loginTest("phone>server root", expect)
				pt.Pairs[0].Needs = demandsACheck
				cfg := s.config()
				if edit != nil {
					edit(s, &cfg, &pt.Pairs[0].Needs)
				}
				return execute(t, cfg, pt)
			}
			p := onlyPair(t, try(nil))
			h := p.Halves[0]
			if p.Result != want || p.Cause != "halves" || h.Saw != sawCheck || h.Cause != "" || h.StoppedAt != "" || h.Control == nil || *h.Control != (Control{From: "phone", Alive: true}) {
				t.Fatalf("%s, %s, before the edit: %+v", name, expect, p)
			}
			run := try(c.edit)
			p = onlyPair(t, run)
			cause := p.Cause
			if cause == "halves" {
				cause = p.Halves[0].Cause
				if saw := p.Halves[0].Saw; saw != sawUnknown {
					t.Errorf("%s, %s: it saw %s", name, expect, saw)
				}
			}
			if p.Result != Unknown || cause != c.cause || !strings.Contains(p.Reason, c.reason) || p.Reason == "" || run.Exit != 2 {
				t.Errorf("%s, %s: %s for %s (%s), exit %d; want UNKNOWN for %s", name, expect, p.Result, cause, p.Reason, run.Exit, c.cause)
			}
		}
	}
}

// Every end of a login against every expectation. An unproven one never passes or
// fails, and a check is neither accepted nor refused.
func TestJudgeLogin(t *testing.T) {
	ends := map[string]HalfResult{
		"accepted":             {Saw: sawReached},
		"a check":              {Saw: sawCheck},
		"refused, ssh":         {Saw: sawBlocked, StoppedAt: stoppedAtSSH},
		"refused, network":     {Saw: sawBlocked, StoppedAt: stoppedAtNetwork},
		"refused, nobody says": {Saw: sawBlocked, Reason: "why"},
		"unproven":             {Saw: sawUnknown, Reason: "why"},
		"a new word":           {Saw: "postponed", Reason: "why"},
	}
	want := map[string]map[string]string{
		suite.Allow: {"accepted": "PASS", "a check": "FAIL expected allow, and the server asked for a check before the login as ops",
			"refused, ssh": "FAIL expected allow, and the login as ops was refused at the SSH rule", "refused, network": "FAIL expected allow, and the login as ops was refused at the network"},
		suite.Check: {"accepted": "FAIL expected a check, and the login as ops got in without one", "a check": "PASS",
			"refused, ssh": "FAIL expected a check, and the login as ops was refused at the SSH rule", "refused, network": "FAIL expected a check, and the login as ops was refused at the network"},
		suite.Deny: {"accepted": "FAIL expected deny, and the login as ops got in", "a check": "FAIL expected deny, and the server asked for a check instead of refusing the login as ops",
			"refused, ssh": "PASS", "refused, network": "PASS"},
	}
	for expect, row := range want {
		for end, h := range ends {
			w, decided := row[end]
			if !decided {
				w = "UNKNOWN why"
			}
			result, reason, cause := judgeLogin(expect, "ops", h)
			if got := strings.TrimSpace(string(result) + " " + reason); got != w || cause != "halves" {
				t.Errorf("expect %s, %s: %q (%s), want %q", expect, end, got, cause, w)
			}
		}
	}
}

// A test of port 22 of an SSH server is only about reaching it: it sends no login,
// and proves nothing of who may log in.
func TestPort22OfAnSSHServer(t *testing.T) {
	s := sshScript()
	run := execute(t, s.config(), portTest("phone>server", suite.Allow), portTest("kiosk>server", suite.Deny), portTest("phone>server", suite.Deny))
	for i, want := range []Result{Pass, Pass, Fail} {
		p := run.Tests[i].Pairs[0]
		if p.Result != want || p.stoppedAt() != "" || run.Tests[i].SSH != "" {
			t.Errorf("%s: %+v", run.Tests[i].Name, p)
		}
	}
	if c := run.Tests[1].Pairs[0].Halves[0].Control; c == nil || c.From != "laptop" || !c.Alive {
		t.Errorf("the control: %+v", c)
	}
	for _, p := range s.probes() {
		if p.spec.User != "" || p.from == p.to {
			t.Errorf("%s sent %+v to %s", p.from, p.spec, p.to)
		}
	}
	if s.count("accounts") != 0 {
		t.Error("it asked for accounts that no test logs in as")
	}
	// It counts only when the server has the address, as a ping does.
	s = sshScript()
	s.holds = map[string]string{"server": "100.64.0.99"}
	if p := onlyPair(t, execute(t, s.config(), portTest("phone>server", suite.Allow))); p.Result != Unknown || p.Halves[0].Cause != "other-peer" {
		t.Errorf("answered from another device: %+v", p)
	}
	// And only on a lab that runs one there, as both engines do for ssh: true.
	s = sshScript()
	s.ssh = nil
	for _, tst := range []suite.Planned{portTest("kiosk>server", suite.Deny), loginTest("kiosk>server root", suite.Deny)} {
		p := onlyPair(t, execute(t, s.config(), tst))
		if p.Result != Unknown || p.Halves[0].Cause != "no-ssh-server" || p.Halves[0].Probe != "" || p.Reason == "" {
			t.Errorf("%s, with no server: %+v", tst.Name, p)
		}
	}
	if n := len(s.probes()); n != 0 {
		t.Errorf("it sent %d probes to a server that isn't there", n)
	}
}

// A login with no name would be a test of the port alone, which passes for anyone
// who reaches it. So nothing that isn't an account's name is ever sent.
func TestAnEmptyLoginIsNeverSent(t *testing.T) {
	s := sshScript()
	r := driving(t, s)
	defer r.end()
	for _, user := range []string{"", " ", "Root", "autogroup:nonroot", "localpart:*@example.com", "tailsuite-marker-41234", "root\n"} {
		if res, err := r.tryLogin(t.Context(), "phone", "server", user); err == nil || res.Outcome != "" {
			t.Errorf("%q was tried: %+v %v", user, res, err)
		}
		r.accounts["server"] = map[string]agent.Account{user: {Name: user, Exists: true}}
		pt := loginTest("phone>server root", suite.Allow)
		if h := r.login(t.Context(), pt.Pairs[0], user); h.Saw != sawUnknown || h.Cause != "probe-error" {
			t.Errorf("%q: %+v", user, h)
		}
	}
	if sent := s.probes(); len(sent) != 0 {
		t.Errorf("sent %+v", sent)
	}
	// The control: an account's name is, with the login on it.
	if _, err := r.tryLogin(t.Context(), "phone", "server", "root"); err != nil {
		t.Fatal(err)
	}
	if sent := s.probes(); len(sent) != 1 || sent[0].spec.User != "root" || sent[0].spec.Proto != "ssh" || sent[0].spec.Port != 22 {
		t.Errorf("sent %+v", sent)
	}
	// And one nobody asked the lab for isn't tried either.
	r.accounts = map[string]map[string]agent.Account{}
	if h := r.login(t.Context(), loginTest("phone>server root", suite.Deny).Pairs[0], "root"); h.Cause != "no-account" || len(s.probes()) != 1 {
		t.Errorf("an account nobody asked for: %+v", h)
	}
}

// Who shows that a server was running, for a source that got no answer (section 2,
// "Refused at the network").
func TestSSHControls(t *testing.T) {
	admits := func(ips ...string) func(string) (*engine.Filter, error) {
		return func(string) (*engine.Filter, error) {
			return &engine.Filter{Rules: []engine.FilterRule{{SrcIPs: ips, IPProto: []int{6}, DstPorts: []engine.DstPort{{IP: "100.64.0.4", Ports: engine.PortRange{First: 22, Last: 22}}}}}}, nil
		}
	}
	for name, c := range map[string]struct {
		edit   func(*scripted)
		result Result
		from   string // the control's
		server string // what its client said, if it was asked
		asked  int
	}{
		"the first that's admitted answers": {func(*scripted) {}, Pass, "laptop", "", 0},
		"the first is silent, the second isn't": {func(s *scripted) {
			s.hang = []string{"laptop>server:22"}
		}, Pass, "phone", "", 0},
		"nobody is admitted, and it's on":  {func(s *scripted) { s.open = nil }, Pass, "server", "on", 1},
		"nobody is admitted, and it's off": {func(s *scripted) { s.open = nil; ownPolicy(s, func(g *engine.SSHServer) { g.On = false }) }, Unknown, "server", "off", 1},
		"nobody is admitted, and its policy is an old one": {func(s *scripted) {
			s.open = nil
			ownPolicy(s, func(g *engine.SSHServer) { g.Current = false })
		}, Unknown, "server", "on", 1},
		"nobody is admitted, and its client says nothing": {func(s *scripted) {
			s.open = nil
			s.server = func(string) (*engine.SSHServer, error) { return nil, errScripted }
		}, Unknown, "server", "", 1},
		// Whoever is admitted and gets no answer outweighs the client's word.
		"one is admitted and gets no answer": {func(s *scripted) {
			s.open, s.filter = nil, admits("100.64.0.1")
		}, Unknown, "laptop", "", 0},
	} {
		synctest.Test(t, func(t *testing.T) {
			s := sshScript()
			c.edit(s)
			run := execute(t, s.config(), loginTest("kiosk>server root", suite.Deny), loginTest("kiosk>server deploy", suite.Deny), portTest("kiosk>server", suite.Deny))
			for _, tr := range run.Tests {
				p := tr.Pairs[0]
				got := p.Halves[0].Control
				if p.Result != c.result || got == nil || got.From != c.from || got.Alive != (c.result == Pass) || got.SSHServer != c.server {
					t.Errorf("%s: %s: %s (%s), control %+v", name, tr.Name, p.Result, p.Reason, got)
				}
				if c.result != Pass && p.Halves[0].Cause != "control-dead" {
					t.Errorf("%s: %s: %+v", name, tr.Name, p.Halves[0])
				}
			}
			// Asked once per server and run, logins and the port alike, and never
			// of the server itself.
			if n := s.count("ssh server"); n != c.asked {
				t.Errorf("%s: the client was asked %d times", name, n)
			}
			for _, sent := range s.probes() {
				if sent.from == sent.to || sent.from != "kiosk" && sent.spec.User != "" {
					t.Errorf("%s: a control sent %+v from %s", name, sent.spec, sent.from)
				}
			}
		})
	}
}

// The accounts are made before the first login, and an account that can't be
// made is a warning and never a deny.
func TestSSHAccounts(t *testing.T) {
	s := sshScript()
	s.ssh = append(s.ssh, "kiosk")
	s.unmade = []string{"server ops"}
	run := execute(t, s.config(), loginTest("phone>server ops", suite.Deny), loginTest("phone>server root", suite.Deny), loginTest("laptop>server root", suite.Allow))
	for i, want := range []Result{Unknown, Pass, Pass} {
		if p := run.Tests[i].Pairs[0]; p.Result != want {
			t.Errorf("%s: %+v", run.Tests[i].Name, p)
		}
	}
	if h := run.Tests[0].Pairs[0].Halves[0]; h.Cause != "no-account" || h.Probe != "" || h.Outcome != nil || !strings.Contains(h.Reason, "adduser: a scripted failure") {
		t.Errorf("the account that can't be made: %+v", h)
	}
	if want := []string{"the lab couldn't make the account ops on server, so no login as it is tried there: adduser: a scripted failure"}; !slices.Equal(run.Warnings, want) {
		t.Errorf("warnings %q, want %q", run.Warnings, want)
	}
	// Each server is asked once, for every name, before anything is probed.
	s.mu.Lock()
	log := slices.Clone(s.log)
	s.mu.Unlock()
	first := slices.IndexFunc(log, func(l string) bool { return strings.HasPrefix(l, "probe ") })
	for _, server := range []string{"server", "kiosk"} {
		if at := slices.Index(log, "accounts "+server+" ops,root"); at < 0 || at > first || s.count("accounts "+server) != 1 {
			t.Errorf("%s was asked for its accounts at %d of %q", server, at, log)
		}
	}
	if s.count("accounts laptop") != 0 {
		t.Error("a device without a server was asked for accounts")
	}

	// A login that won't be tried needs none.
	refused := loginTest("phone>server root", suite.Deny)
	refused.Pairs[0].Needs = suite.Needs{Refused: []string{"refused"}, Refusals: []suite.Refusal{{Engine: "headscale", Capability: engine.SSH}}}
	refusedCheck := loginTest("kiosk>server root", suite.Check)
	refusedCheck.Pairs[0].Needs = suite.Needs{Refused: []string{"refused"}, Refusals: []suite.Refusal{{Engine: "tailscale", Capability: engine.SSHCheck}}}
	skipped := loginTest("laptop>server root", suite.Allow)
	skipped.Skipped = "skip slow"
	s = sshScript()
	run = execute(t, s.config(), refused, skipped, refusedCheck)
	if s.count("accounts") != 0 || len(s.probes()) != 0 || run.Tests[0].Result != Refused || run.Tests[2].Result != Refused {
		t.Errorf("logins that aren't tried: %q %+v", s.log, run.Summary)
	}

	// The control: a test that expects a check is tried like any other.
	s = sshScript()
	execute(t, s.config(), loginTest("phone>server root", suite.Check))
	if s.count("accounts server") != 1 || len(s.probes()) != 1 {
		t.Errorf("a check that's expected: %q", s.log)
	}

	// An agent that doesn't say stops the run, as when it won't say what it
	// listens on: nobody may guess whether an account is there.
	s = sshScript()
	s.accounts = func(string, []string) ([]agent.Account, string) { return nil, "no such user database" }
	if _, err := Execute(t.Context(), s.config(), []suite.Planned{loginTest("phone>server root", suite.Deny)}); err == nil || !strings.Contains(err.Error(), "making server's accounts") {
		t.Errorf("an agent that fails: %v", err)
	}
	s.accounts = func(string, []string) ([]agent.Account, string) {
		return []agent.Account{{Name: "other", Exists: true}}, ""
	}
	if _, err := Execute(t.Context(), s.config(), []suite.Planned{loginTest("phone>server root", suite.Deny)}); err == nil {
		t.Error("an agent that answers for another account doesn't stop the run")
	}
	synctest.Test(t, func(t *testing.T) {
		s := sshScript()
		s.stops = func(node, op string) bool { return node == "server" && op == agent.OpAccounts }
		start := time.Now()
		_, err := Execute(t.Context(), s.config(), []suite.Planned{loginTest("phone>server root", suite.Deny)})
		if silent := (*silentError)(nil); !errors.As(err, &silent) || time.Since(start) > time.Minute {
			t.Errorf("an agent that never answers: %v after %s", err, time.Since(start))
		}
	})
}

// Two devices that log in to each other don't both start their tunnel at once: a
// login waits its turn as any probe does (0062).
func TestLoginsTakeTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &scripted{nodes: []string{"laptop", "server"}, ssh: []string{"laptop", "server"},
			open: []string{"laptop>server:22", "server>laptop:22"}, logins: []string{"laptop>server root", "server>laptop root"}}
		under(s)
		run := execute(t, s.config(), loginTest("laptop>server root", suite.Allow), loginTest("server>laptop root", suite.Allow),
			loginTest("laptop>server deploy", suite.Deny), loginTest("server>laptop deploy", suite.Deny))
		for _, tr := range run.Tests {
			if tr.Result != Pass {
				t.Errorf("%s: %s (%s)", tr.Name, tr.Result, tr.Reason)
			}
		}
	})
	// The control: sent from both ends at once, each is lost.
	synctest.Test(t, func(t *testing.T) {
		s := &scripted{nodes: []string{"laptop", "server"}, ssh: []string{"laptop", "server"}, open: []string{"laptop>server:22", "server>laptop:22"}}
		w := under(s)
		got := make(chan bool, 2)
		for _, p := range [][2]string{{"laptop", "server"}, {"server", "laptop"}} {
			go func() { got <- w.passes(p[0], p[1], time.Now().Add(DefaultProbeTimeout)) }()
		}
		if a, b := <-got, <-got; a && b {
			t.Error("the model lets both through at once")
		}
	})
}

// A result that's taken back says nothing any more of where the policy refused it.
func TestATakenBackLoginNamesNoPlace(t *testing.T) {
	tests := []suite.Planned{loginTest("phone>server root", suite.Deny), loginTest("kiosk>server root", suite.Deny)}
	check := func(what, cause string, run *Run) {
		t.Helper()
		for _, tr := range run.Tests {
			if tr.Result != Unknown || tr.Pairs[0].Cause != cause || tr.Pairs[0].stoppedAt() != "" {
				t.Errorf("%s: %+v", what, tr)
			}
		}
		if b, _ := json.Marshal(run); strings.Contains(string(b), "stoppedAt") {
			t.Errorf("%s: %s", what, b)
		}
	}
	s := sshScript()
	cfg := s.config()
	cfg.Holds = func(context.Context) error { return errScripted }
	check("a policy that was replaced", "unproved", execute(t, cfg, tests...))
	s = sshScript()
	cfg = s.config()
	cfg.afterDeclare = func() { s.moveListeners("server") }
	check("a server whose listeners changed", "moved", execute(t, cfg, tests...))
}

// What a person reads of a login says which of the two refused it (section 7).
func TestWriteTextLogins(t *testing.T) {
	s := sshScript()
	mixed := loginTest("phone>server root", suite.Deny)
	mixed.Name, mixed.Pairs = "nobody else logs in as root", append(mixed.Pairs, loginTest("kiosk>server root", suite.Deny).Pairs...)
	named := func(name string, pt suite.Planned) suite.Planned { pt.Name = name; return pt }
	cfg := s.config(path("kiosk>server:22"), path("laptop>server:22"))
	for i := range cfg.Matrix.Cells {
		cfg.Matrix.Cells[i].Probe = "ssh"
	}
	run := execute(t, cfg,
		named("phone can't log in as root", loginTest("phone>server root", suite.Deny)),
		named("kiosk can't log in as root", loginTest("kiosk>server root", suite.Deny)),
		mixed,
		named("laptop logs in as root", loginTest("laptop>server root", suite.Allow)),
		named("kiosk can't reach it", portTest("kiosk>server", suite.Deny)),
		named("laptop logs in as deploy", loginTest("laptop>server deploy", suite.Allow)),
		named("laptop can't log in as root", loginTest("laptop>server root", suite.Deny)))
	text := func(run *Run) string {
		var b bytes.Buffer
		if err := WriteText(&b, run); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	got := text(run)
	for _, want := range []string{
		"  PASS    phone can't log in as root (refused at the SSH rule)\n",
		"  PASS    kiosk can't log in as root (refused at the network)\n",
		"  PASS    nobody else logs in as root (1 refused at the network, 1 at the SSH rule)\n",
		"  PASS    laptop logs in as root\n",
		"  PASS    kiosk can't reach it\n",
		"  FAIL    laptop logs in as deploy\n          laptop → server: expected allow, and the login as deploy was refused at the SSH rule\n",
		"  FAIL    laptop can't log in as root\n          laptop → server: expected deny, and the login as root got in\n",
		"  server:22  open from laptop; closed from kiosk (control: laptop)\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	// The client's word isn't the server's answer, and isn't told as one.
	s = sshScript()
	s.open = nil
	cfg = s.config(path("kiosk>server:22"))
	cfg.Matrix.Cells[0].Probe = "ssh"
	if got := text(execute(t, cfg)); !strings.Contains(got, "closed from kiosk (control: server's own client says its SSH server is on)\n") {
		t.Errorf("a control nobody answered:\n%s", got)
	}
}

// The login and where it was refused are part of what a run proved, so a run that
// differs in either isn't the same (0044).
func TestCompareLogins(t *testing.T) {
	run := func() *Run {
		return execute(t, sshScript().config(), loginTest("phone>server root", suite.Deny))
	}
	if diffs := Compare(run(), run()); diffs != nil {
		t.Errorf("the same run differs: %q", diffs)
	}
	for want, edit := range map[string]func(*Run){
		`test "phone>server root deny" login: "root" != "deploy"`:                                  func(r *Run) { r.Tests[0].SSH = "deploy" },
		`test "phone>server root deny" pair (phone -> server, ssh) refused at: "ssh" != "network"`: func(r *Run) { r.Tests[0].Pairs[0].Halves[0].StoppedAt = "network" },
	} {
		other := run()
		edit(other)
		if diffs := Compare(run(), other); !slices.Equal(diffs, []string{want}) {
			t.Errorf("%q, want %q", diffs, want)
		}
	}
}

// Logins aren't compared until #173, and a diff that could hide one says so: in
// its warnings, and on the job page, which shows no others.
func TestDiffSaysLoginsArentCompared(t *testing.T) {
	const says = "SSH logins aren't compared yet (#173): only who reaches port 22 of a device is."
	with := func(ssh bool) DiffSide {
		s := side([]string{"laptop", "server tcp:80"}, "laptop>server:80 open")
		if ssh {
			d := s.Lab.Devices["server"]
			d.SSH = true
			s.Lab.Devices["server"] = d
			s.Run.Matrix.Cells = append(s.Run.Matrix.Cells, side(nil, "laptop>server:22 open").Run.Matrix.Cells...)
			s.Run.Matrix.count()
		}
		return s
	}
	for name, c := range map[string]struct {
		base, now, says bool
		ports           string
	}{
		"in neither":  {false, false, false, "{[] []}"},
		"in both":     {true, true, true, "{[] []}"},
		"in the base": {true, false, true, "{[{server tcp 22}] []}"},
		"only now":    {false, true, true, "{[] [{server tcp 22}]}"},
	} {
		d := diff(t, with(c.base), with(c.now))
		if got := slices.Equal(d.Warnings, []string{says}); got != c.says || !c.says && len(d.Warnings) != 0 {
			t.Errorf("%s: warnings %q", name, d.Warnings)
		}
		page := diffPage(t, d)
		if got := strings.HasSuffix(strings.TrimSpace(page), says); got != c.says || strings.Contains(page, "#173") != c.says {
			t.Errorf("%s: the page ends\n%s", name, page)
		}
		// Port 22 of the server is one more declared port.
		if got := fmt.Sprint(d.Ports); got != c.ports {
			t.Errorf("%s: ports %s, want %s", name, got, c.ports)
		}
	}
	if !hasSSHServer(project.Lab{Devices: map[string]project.LabDevice{"a": {}, "b": {SSH: true}}}) || hasSSHServer(project.Lab{}) {
		t.Error("which labs have an SSH server")
	}
}
