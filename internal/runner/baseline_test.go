package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/agent/control"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// packRun is a template's whole run, as an engine plans it, on a scripted lab
// where only the open paths get through.
type packRun struct {
	lab     *scripted
	cfg     Config
	planned []suite.Planned
}

func newPackRun(t *testing.T, p *project.Project, engineName string, o suite.Options, open func(from, to string, port int) bool) *packRun {
	t.Helper()
	caps, low := lowered(t, p)[engineName]()
	tests, err := suite.ReadDir(p.Dir)
	if err != nil {
		t.Fatal(err)
	}
	planned, err := suite.Build(p, append(tests, suite.PolicyTests(p.Tailnet.Policy)...), caps, low)
	if err != nil {
		t.Fatal(err)
	}
	pack, _, err := suite.SelectAll(planned, o)
	if err != nil {
		t.Fatal(err)
	}
	s := &scripted{}
	for n := range p.Lab.Devices {
		s.nodes = append(s.nodes, n)
	}
	slices.Sort(s.nodes)
	for _, from := range s.nodes {
		for _, to := range s.nodes {
			for _, port := range []int{22, 80, 2375, 3389, 5432, 6379, 9000, 9200, 10250} {
				if from != to && open(from, to, port) {
					s.open = append(s.open, fmt.Sprintf("%s>%s:%d", from, to, port))
				}
			}
		}
	}
	return &packRun{lab: s, planned: planned, cfg: Config{Sandbox: s, Lab: s, Engine: engineName, Version: engineName, Project: p, Options: o,
		Matrix: suite.BuildMatrix(p, caps, low, o), Baseline: suite.BuildBaseline(p, caps, low, planned, pack)}}
}

func (r *packRun) run(t *testing.T) *Run { t.Helper(); return execute(t, r.cfg, r.planned...) }

func everything(string, string, int) bool { return true }
func nothing(string, string, int) bool    { return false }

// startupPaths is what startup's policy opens.
func startupPaths(from, to string, port int) bool {
	return slices.Contains(startupOpen, fmt.Sprintf("%s>%s:%d", from, to, port))
}

func checkOf(t *testing.T, run *Run, name string) BaselineCheck {
	t.Helper()
	if run.Baseline == nil {
		t.Fatal("the run has no baseline")
	}
	i := slices.IndexFunc(run.Baseline.Checks, func(c BaselineCheck) bool { return c.Check == name })
	if i < 0 {
		t.Fatalf("no check %s", name)
	}
	return run.Baseline.Checks[i]
}

func pathOf(t *testing.T, c BaselineCheck, p string) BaselinePath {
	t.Helper()
	want := path(p)
	i := slices.IndexFunc(c.Paths, func(b BaselinePath) bool {
		return b.From == want.From && b.To == want.To && b.Port == want.Port && b.Protocol == want.Protocol
	})
	if i < 0 {
		t.Fatalf("%s: no path %s", c.Check, p)
	}
	return c.Paths[i]
}

// withoutIPSet is startup without the grant headscale can't take.
func withoutIPSet(policy string) string {
	i := strings.Index(policy, `		{"src": ["bob@example.com"]`)
	return policy[:i] + policy[strings.Index(policy[i:], "\n")+i+1:]
}

// What each template says, planned by both engines.
func TestBaselineOnTheTemplates(t *testing.T) {
	for name, c := range map[string]struct {
		project                 *project.Project
		open                    func(string, string, int) bool
		admin, wildcard, funnel BaselineResult
		summary                 PathSummary
		titles                  []string
	}{
		"wide-open": {loadTemplate(t, "wide-open", nil), everything, Finding, Finding, Clean, PathSummary{Open: 84, Expected: 1}, []string{
			"The policy lets devices through on 84 of the 84 paths to an admin port. Your tests expect 1 of them.",
			"This policy is allow-all: grant 1 lets every device reach every other on every port.",
			"No nodeAttrs entry allows Funnel.",
		}},
		"startup": {loadTemplate(t, "startup", nil), startupPaths, BaselineRefused, Clean, Clean, PathSummary{Open: 1, Expected: 1, Closed: 62, Refused: 21}, []string{
			"Can't tell whether every admin port is closed: of the 84 paths to one, 21 can't be judged (REFUSED). 62 are closed. 1 is open, as your tests expect.",
			"No grant or accepting acl has * or autogroup:danger-all as a source. One can still cover every device another way, such as by an address range, and so can several together.",
			"No nodeAttrs entry allows Funnel.",
		}},
		"startup without its IP set": {loadTemplate(t, "startup", withoutIPSet), startupPaths, Clean, Clean, Clean, PathSummary{Open: 1, Expected: 1, Closed: 83}, []string{
			"No path to an admin port is open but what your tests expect. Of the 84, 83 are closed, and 1 is open and expected.",
			"No grant or accepting acl has * or autogroup:danger-all as a source. One can still cover every device another way, such as by an address range, and so can several together.",
			"No nodeAttrs entry allows Funnel.",
		}},
	} {
		for engineName := range lowered(t, c.project) {
			run := newPackRun(t, c.project, engineName, suite.Options{}, c.open).run(t)
			admin, wildcard, funnel := checkOf(t, run, "admin-ports"), checkOf(t, run, "wildcard-sources"), checkOf(t, run, "funnel")
			if admin.Result != c.admin || wildcard.Result != c.wildcard || funnel.Result != c.funnel || *admin.Summary != c.summary {
				t.Errorf("%s on %s: %s %+v, %s, %s", name, engineName, admin.Result, *admin.Summary, wildcard.Result, funnel.Result)
			}
			if got := []string{admin.Title, wildcard.Title, funnel.Title}; !slices.Equal(got, c.titles) {
				t.Errorf("%s on %s:\n%s", name, engineName, strings.Join(got, "\n"))
			}
			if wildcard.AllowAll != (c.wildcard == Finding) {
				t.Errorf("%s on %s: allow-all %v", name, engineName, wildcard.AllowAll)
			}
			// What each result rests on: nothing but traffic is a traffic claim.
			if admin.Proof != ProofTraffic || funnel.Proof != ProofConfig || (wildcard.Proof == ProofConfig) != (wildcard.Result == Clean) {
				t.Errorf("%s on %s: proofs %s %s %s", name, engineName, admin.Proof, wildcard.Proof, funnel.Proof)
			}
			for _, p := range admin.Paths {
				if p.State == CellClosed && (p.Control == nil || !p.Control.Alive) {
					t.Errorf("%s: closed with no live control: %+v", name, p)
				}
			}
			// The one expected path is there, whatever the result.
			if p := pathOf(t, admin, "server>db:5432"); p.State != CellOpen || p.ExpectedBy != "the web tier reaches the database" || p.StandIn {
				t.Errorf("%s: the expected path is %+v", name, p)
			}
		}
	}
}

// A policy test that nobody can read excuses no open admin port. One that says
// the same in one spelling does.
func TestBaselineUnreadTestExcusesNothing(t *testing.T) {
	for test, want := range map[string]BaselineResult{
		`{"src": "alice@example.com", "user": "bob@example.com", "accept": ["tag:prod:22"]}`: Finding,
		`{"src": "alice@example.com", "accept": ["tag:prod:80"], "allow": ["tag:prod:22"]}`:  Finding,
		`{"src": "alice@example.com", "accept": ["tag:prod:22"]}`:                            Clean,
	} {
		p := loadTemplate(t, "startup", func(policy string) string {
			policy = strings.Replace(withoutIPSet(policy), `"grants": [`, `"grants": [{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["tcp:22"]},`, 1)
			return strings.Replace(policy, `"tests": [`, `"tests": [`+test+`,`, 1)
		})
		for engineName := range lowered(t, p) {
			run := newPackRun(t, p, engineName, suite.Options{}, func(from, to string, port int) bool {
				return startupPaths(from, to, port) || from == "laptop" && to == "server" && port == 22
			}).run(t)
			c := checkOf(t, run, "admin-ports")
			if got := pathOf(t, c, "laptop>server:22"); c.Result != want || got.State != CellOpen || (got.ExpectedBy == "") != (want == Finding) {
				t.Errorf("%s on %s: %s, %s, expected by %q; want %s", test, engineName, c.Result, got.State, got.ExpectedBy, want)
			}
		}
	}
}

// Each admin port, declared or on a stand-in, is flagged alone, and nothing
// else is.
func TestBaselineAdminPorts(t *testing.T) {
	p := loadTemplate(t, "startup", withoutIPSet)
	for _, port := range []int{22, 2375, 3389, 5432, 6379, 9200, 10250} {
		run := newPackRun(t, p, headscale.Name, suite.Options{}, func(from, to string, at int) bool {
			return startupPaths(from, to, at) || from == "laptop" && to == "db" && at == port
		}).run(t)
		c := checkOf(t, run, "admin-ports")
		name, _ := suite.AdminPort("tcp", port)
		if c.Result != Finding || c.Summary.Open != 2 || c.Summary.Expected != 1 || c.Summary.Closed != 82 {
			t.Errorf("%d: %s %+v", port, c.Result, *c.Summary)
		}
		if got := pathOf(t, c, fmt.Sprintf("laptop>db:%d", port)); got.State != CellOpen || got.StandIn != (port != 5432) || got.Service != name || got.ExpectedBy != "" {
			t.Errorf("%d: %+v", port, got)
		}
	}
}

// The order the results win in, and that nothing unproven is ever clean.
func TestBaselineResultOrder(t *testing.T) {
	path := func(state CellState, expected bool) (suite.BaselinePath, CellResult) {
		p := suite.BaselinePath{Cell: suite.Cell{PlannedPair: suite.PlannedPair{Pair: suite.Pair{From: "a", To: "b"}, Probe: "tcp"}, Protocol: "tcp", Port: 22}}
		if expected {
			p.ExpectedBy = "a test"
		}
		c := newCell(p.Cell)
		c.State = state
		return p, c
	}
	states := []CellState{CellOpen, CellClosed, CellUnknown, CellRefused, "something-new", ""}
	for _, x := range states {
		for _, y := range states {
			for _, expected := range []bool{false, true} {
				b := &Baseline{planned: &suite.Baseline{Checks: []suite.BaselineCheck{{Check: "admin-ports", Paths: []int{0, 1}}}}}
				for _, s := range []CellState{x, y} {
					p, c := path(s, expected)
					b.planned.Paths, b.paths = append(b.planned.Paths, p), append(b.paths, c)
				}
				b.judge(nil)
				has := func(s CellState) bool { return x == s || y == s }
				settled := func(s CellState) bool { return s == CellOpen || s == CellClosed }
				want := Clean
				switch {
				case has(CellOpen) && !expected:
					want = Finding
				case has(CellRefused):
					want = BaselineRefused
				case !settled(x) || !settled(y):
					want = BaselineUnknown
				}
				if got := b.Checks[0]; got.Result != want {
					t.Errorf("%q and %q, expected %v: %s, want %s (%s)", x, y, expected, got.Result, want, got.Title)
				}
			}
		}
	}
	b := &Baseline{planned: &suite.Baseline{Checks: []suite.BaselineCheck{{Check: "admin-ports"}}}}
	if b.judge(nil); b.Checks[0].Result != BaselineUnknown || b.Checks[0].Cause != "no-path" {
		t.Errorf("a lab with no path: %+v", b.Checks[0])
	}
}

// A rule from every device is a finding only when every other device got
// through, and allow-all only when the file says so and nothing is closed.
func TestBaselineWildcard(t *testing.T) {
	grant := func(rule string) func(string) string {
		return func(policy string) string {
			return strings.Replace(policy, `{"src": ["*"], "dst": ["*"], "ip": ["*"]}`, rule, 1)
		}
	}
	toDB := func(but string) func(string, string, int) bool {
		return func(from, to string, port int) bool { return to == "db" && port == 5432 && from != but }
	}
	const noWildcard = "No grant or accepting acl has * or autogroup:danger-all as a source. One can still cover every device another way, such as by an address range, and so can several together."
	leftOut := func(rules string) func(string) string {
		return func(policy string) string {
			return strings.Replace(grant(rules)(policy), `"groups"`, `"ipsets": {"ipset:office": ["add 192.0.2.0/24"]}, "postures": {"posture:mac": ["node:os == 'macos'"]}, "groups"`, 1)
		}
	}
	oneRule := grant(`{"src": ["*"], "dst": ["tag:db"], "ip": ["tcp:5432"]}`)
	for name, c := range map[string]struct {
		edit     func(string) string
		open     func(string, string, int) bool
		result   BaselineResult
		cause    string
		allowAll bool
		title    string
	}{
		"allow-all": {nil, everything, Finding, "", true, "This policy is allow-all: grant 1 lets every device reach every other on every port."},
		"allow-all, no section": {func(string) string {
			return `{"groups": {"group:eng": ["alice@example.com"]}, "tagOwners": {"tag:prod": ["autogroup:admin"], "tag:db": ["autogroup:admin"]}}`
		}, everything, Finding, "", true, "This policy is allow-all: with no acls or grants section, Tailscale lets every device reach every other on every port."},
		"allow-all, a path closed": {nil, func(from, to string, port int) bool { return from != "laptop" || to != "db" || port != 9200 }, Finding, "", false, "Grant 1 has * or autogroup:danger-all as a source. In the lab, every other device got through to each of these: bobs-laptop on 22, db on 5432, laptop on 22, server on 80."},
		// Every port is open to *, or to a name nobody can read: the finding is
		// for the port that * has, and the file isn't called allow-all.
		"every port, but not to *": {func(string) string {
			return `{"groups": {"group:eng": ["alice@example.com"]}, "acls": [{"action": "accept", "src": ["*"], "dst": ["*:22", "*@example.com:*"]}]}`
		}, everything, Finding, "", false, "Acl 1 has * or autogroup:danger-all as a source. In the lab, every other device got through to each of these: bobs-laptop on 22, db on 22, laptop on 22, server on 22."},
		"one port of one device": {oneRule, toDB(""), Finding, "", false, "Grant 1 has * or autogroup:danger-all as a source. In the lab, every other device got through to each of these: db on 5432."},
		"one source didn't":      {oneRule, toDB("laptop"), BaselineUnknown, causeClosedPath, false, "Grant 1 has * or autogroup:danger-all as a source. The lab didn't prove that it lets every other device in."},
		"no listener to try":     {grant(`{"src": ["*"], "dst": ["tag:db"], "ip": ["tcp:8080"]}`), nothing, BaselineUnknown, "no-listener", false, "Grant 1 has * or autogroup:danger-all as a source. The lab didn't prove that it lets every other device in."},
		// The file is searched for two names alone, so a clean result claims no
		// more than that: here every device does get through.
		"an address range": {grant(`{"src": ["100.64.0.0/10"], "dst": ["*"], "ip": ["*"]}`), everything, Clean, "", false, noWildcard},
		"a name for one": {func(s string) string {
			return strings.Replace(grant(`{"src": ["all"], "dst": ["*"], "ip": ["*"]}`)(s), `"groups"`, `"hosts": {"all": "0.0.0.0/0"}, "groups"`, 1)
		}, everything, Clean, "", false, noWildcard},
		// A rule with a null is listed whatever its source is.
		"a null destination, from one tag": {grant(`{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["80"]}, {"src": ["tag:prod"], "dst": null, "ip": ["5432"]}`), nothing, BaselineUnknown, policy.CauseNull, false,
			"Can't tell whether grant 2 lets every device in: it has a null where a value belongs."},
		// headscale reads " *" as *, and Tailscale's docs don't give it, so every
		// path open is no finding and no clean result either.
		"a * with a space": {grant(`{"src": [" *"], "dst": ["*"], "ip": ["*"]}`), everything, BaselineUnknown, policy.CauseForm, false,
			"Can't tell whether grant 1 lets every device in: part of it, or of what it names, is missing or isn't in a form Tailscale's docs give there."},
		// A posture narrows it, so the source isn't every device.
		"a posture": {func(s string) string {
			return strings.Replace(grant(`{"src": ["*"], "dst": ["*"], "ip": ["*"], "srcPosture": ["posture:mac"]}`)(s), `"groups"`, `"postures": {"posture:mac": ["node:os == 'macos'"]}, "groups"`, 1)
		}, nothing, BaselineRefused, "engine", false, "Grant 1 has * or autogroup:danger-all as a source. The lab didn't prove that it lets every other device in."},
		// The lab never holds a rule that names an IP set. Another rule opens
		// the same path, and that proves nothing of the first.
		"left out, with a posture": {leftOut(`{"src": ["*"], "dst": ["ipset:office", "tag:db"], "ip": ["5432"], "srcPosture": ["posture:mac"]}, {"src": ["100.64.0.0/10"], "dst": ["tag:db"], "ip": ["5432"]}`),
			toDB(""), BaselineRefused, "engine", false, "Grant 1 has * or autogroup:danger-all as a source. The lab didn't prove that it lets every other device in."},
		// Left out because nobody can tell who a role names isn't the engine's
		// doing (0056). The lab's owner isn't listed as an admin.
		"an unclear role": {grant(`{"src": ["*"], "dst": ["autogroup:admin", "tag:db"], "ip": ["5432"]}, {"src": ["100.64.0.0/10"], "dst": ["tag:db"], "ip": ["5432"]}`),
			toDB(""), BaselineRefused, "unclear-name", false, "Grant 1 has * or autogroup:danger-all as a source. The lab didn't prove that it lets every other device in."},
		"left out, and allow-all in the file": {leftOut(`{"src": ["*"], "dst": ["*", "ipset:office"], "ip": ["*"]}, {"src": ["100.64.0.0/10"], "dst": ["*"], "ip": ["*"]}`),
			everything, BaselineRefused, "engine", false, "Grant 1 has * or autogroup:danger-all as a source. The lab didn't prove that it lets every other device in."},
		"left out, beside one that isn't": {leftOut(`{"src": ["*"], "dst": ["ipset:office", "tag:db"], "ip": ["5432"]}, {"src": ["*"], "dst": ["tag:db"], "ip": ["5432"]}`),
			toDB(""), Finding, "", false, "Grant 2 has * or autogroup:danger-all as a source. In the lab, every other device got through to each of these: db on 5432. " +
				"Grant 1 has * or autogroup:danger-all as a source. The lab didn't prove that it lets every other device in."},
	} {
		p := loadTemplate(t, "wide-open", c.edit)
		if name == "an unclear role" {
			for i := range p.Tailnet.Users {
				p.Tailnet.Users[i].Roles = []string{"owner"}
			}
		}
		run := newPackRun(t, p, headscale.Name, suite.Options{}, c.open)
		got := checkOf(t, run.run(t), "wildcard-sources")
		if got.Result != c.result || got.Cause != c.cause || got.AllowAll != c.allowAll || got.Title != c.title {
			t.Errorf("%s: %s %q %v (%s)", name, got.Result, got.Cause, got.AllowAll, got.Title)
		}
		if strings.HasPrefix(name, "left out") {
			if r := got.Rules[0]; r.Result != BaselineRefused || len(r.Paths) > 0 || !strings.Contains(r.Reason, "leaves out /grants/0 (") || !strings.Contains(r.Reason, "ipset:office") {
				t.Errorf("%s: %+v", name, r)
			}
			other := newPackRun(t, p, tailscale.Name, suite.Options{}, c.open)
			if got := checkOf(t, other.run(t), "wildcard-sources"); got.Result != c.result || got.Title != c.title {
				t.Errorf("%s, on Tailscale's copy: %s (%s)", name, got.Result, got.Title)
			}
		}
		// Only a rule with a path that was tried says anything of traffic.
		tried := slices.ContainsFunc(got.Rules, func(r BaselineRule) bool {
			return slices.ContainsFunc(r.Paths, func(p BaselinePath) bool { return p.Outcome != nil })
		})
		if tried != (got.Proof == ProofTraffic) {
			t.Errorf("%s: proof %s, with paths tried: %v", name, got.Proof, tried)
		}
	}
	// Both engines refuse a file with a key they don't know before any run.
	// The answer is still never clean.
	c := BaselineCheck{}
	(&Baseline{}).judgeWildcards(&c, suite.BaselineCheck{Unreadable: policy.CauseUnknownKey})
	if c.Result != BaselineUnknown || c.Cause != policy.CauseUnknownKey || c.Title != "Can't tell whether a rule lets every device in: the policy file has a key tailsuite doesn't know." {
		t.Errorf("a key it doesn't know: %+v", c)
	}
}

// alsoListens adds listeners to a device of a loaded project.
func alsoListens(p *project.Project, device string, add ...project.Listen) {
	d := p.Lab.Devices[device]
	d.Listen = append(slices.Clone(d.Listen), add...)
	p.Lab.Devices[device] = d
}

// overUDP opens a UDP port of a node to every other, but one.
func (r *packRun) overUDP(to string, port int, but string) {
	for _, from := range r.lab.nodes {
		if from != to && from != but {
			r.lab.open = append(r.lab.open, fmt.Sprintf("%s>%s:%d/udp", from, to, port))
		}
	}
}

// A rule that opens only UDP is tried on a declared UDP listener, with a
// control over UDP. Whatever TCP does on the same port says nothing of it, and
// a rule that opens only pings is never tried.
func TestBaselineWildcardOverUDP(t *testing.T) {
	const has = "Grant 1 has * or autogroup:danger-all as a source. "
	const not = has + "The lab didn't prove that it lets every other device in."
	udpTo := func(node string, res agent.ProbeResult) func(string, string, agent.ProbeSpec) *agent.ProbeResult {
		return func(_, to string, spec agent.ProbeSpec) *agent.ProbeResult {
			if to == node && spec.Proto == "udp" {
				return &res
			}
			return nil
		}
	}
	for name, c := range map[string]struct {
		ip     string
		udp    bool   // UDP 53 on db is open, but to
		but    string // this one
		reply  func(string, string, agent.ProbeSpec) *agent.ProbeResult
		result BaselineResult
		cause  string
		title  string
		laptop CellState // of laptop's path, or "" for a rule with none
	}{
		"every device gets through": {"udp:53", true, "", nil, Finding, "", has + "In the lab, every other device got through to each of these: db on UDP 53.", CellOpen},
		"one doesn't":               {"udp:53", true, "laptop", nil, BaselineUnknown, causeClosedPath, not, CellClosed},
		"only TCP gets through":     {"udp:53", false, "", nil, BaselineUnknown, causeClosedPath, not, CellClosed},
		"nothing answers over UDP": {"udp:53", false, "", udpTo("db", agent.ProbeResult{Outcome: agent.Timeout, Sent: 3, Detail: "no reply to 3 datagrams in 3s: a timeout, not a refusal"}),
			BaselineUnknown, "control-dead", not, CellUnknown},
		"the port is unreachable": {"udp:53", true, "", udpTo("db", agent.ProbeResult{Outcome: agent.Refused, Sent: 1}), BaselineUnknown, "target-refused", not, CellUnknown},
		"an answer with no name":  {"udp:53", true, "", udpTo("db", agent.ProbeResult{Outcome: agent.Success, Sent: 1}), BaselineUnknown, "other-peer", not, CellUnknown},
		"pings":                   {"icmp:*", true, "", nil, BaselineUnknown, "no-probe", not, ""},
	} {
		p := loadTemplate(t, "wide-open", func(s string) string {
			return strings.Replace(s, `{"src": ["*"], "dst": ["*"], "ip": ["*"]}`, `{"src": ["*"], "dst": ["tag:db"], "ip": ["`+c.ip+`"]}`, 1)
		})
		alsoListens(p, "db", project.Listen{Proto: "tcp", Port: 53}, project.Listen{Proto: "udp", Port: 53})
		r := newPackRun(t, p, headscale.Name, suite.Options{}, everything)
		for _, from := range []string{"bobs-laptop", "laptop", "server"} {
			r.lab.open = append(r.lab.open, from+">db:53") // TCP, whatever UDP does
		}
		if c.udp {
			r.overUDP("db", 53, c.but)
		}
		r.lab.reply = c.reply
		got := checkOf(t, r.run(t), "wildcard-sources")
		if got.Result != c.result || got.Cause != c.cause || got.Title != c.title || got.AllowAll {
			t.Errorf("%s: %s %q (%s) %s", name, got.Result, got.Cause, got.Title, got.Reason)
		}
		rule := got.Rules[0]
		if c.laptop == "" {
			if got.Proof != ProofConfig || len(rule.Paths) != 0 || !strings.Contains(rule.Reason, "a ping can't show what this rule does") {
				t.Errorf("%s: %s %+v", name, got.Proof, rule)
			}
			continue
		}
		if got.Proof != ProofTraffic || len(rule.Paths) != 3 {
			t.Fatalf("%s: %s, %d paths", name, got.Proof, len(rule.Paths))
		}
		path := pathOf(t, BaselineCheck{Paths: rule.Paths}, "laptop>db:53/udp")
		if path.State != c.laptop || path.Probe != "udp" || path.StandIn || path.Service != "" {
			t.Errorf("%s: %+v", name, path)
		}
		// The control answered over UDP: a TCP probe has no count of datagrams.
		if path.State == CellClosed && (path.Control == nil || !path.Control.Alive || path.Control.Outcome.Sent == 0) {
			t.Errorf("%s: closed on the control %+v", name, path.Control)
		}
	}
}

// An admin port is a TCP one. A UDP listener on the same number neither
// stands in for it, answers for it, nor goes away when the stand-ins do.
func TestBaselineAdminPortBesideUDP(t *testing.T) {
	setup := func(open func(string, string, int) bool) *packRun {
		p := loadTemplate(t, "wide-open", nil)
		alsoListens(p, "db", project.Listen{Proto: "udp", Port: 6379})
		r := newPackRun(t, p, headscale.Name, suite.Options{}, open)
		r.overUDP("db", 6379, "")
		return r
	}
	const at = "laptop>db:6379"

	// UDP is open to everyone, and TCP to no one.
	r := setup(func(_, to string, port int) bool { return to != "db" || port != 6379 })
	run := r.run(t)
	if p := pathOf(t, checkOf(t, run, "admin-ports"), at); p.State != CellClosed || !p.StandIn || p.Protocol != "tcp" || p.Probe != "tcp" || !p.Control.Alive || p.Control.Outcome.Sent != 0 {
		t.Errorf("TCP closed beside an open UDP port: %+v", p)
	}
	if c := cellAt(t, run, at+"/udp"); c.State != CellOpen {
		t.Errorf("the matrix's own UDP path: %+v", c)
	}
	declared := []agent.Listener{{Proto: "tcp", Port: 5432}, {Proto: "udp", Port: 6379}}
	sets := r.lab.sets["db"]
	if len(sets) != 3 || !slices.Equal(sets[0], declared) || !slices.Equal(sets[2], declared) {
		t.Fatalf("db was asked for %+v", sets)
	}
	standIn := agent.Listener{Proto: "tcp", Port: 6379, Addr: r.lab.addr("db").String()}
	if !slices.Equal(sets[1][:2], declared) || !slices.Contains(sets[1], standIn) {
		t.Errorf("with the stand-ins, db was asked for %+v", sets[1])
	}

	// The stand-in doesn't open, and the UDP listener is no substitute.
	r = setup(everything)
	r.lab.unopened = []string{"db:6379"}
	run = r.run(t)
	if p := pathOf(t, checkOf(t, run, "admin-ports"), at); p.State != CellUnknown || p.Cause != "no-stand-in" {
		t.Errorf("a stand-in that didn't open, beside a UDP listener: %+v", p)
	}

	// Nor does the missing stand-in say anything of the UDP path beside it,
	// which a rule for that port alone is tried on.
	p := loadTemplate(t, "wide-open", func(s string) string {
		return strings.Replace(s, `{"src": ["*"], "dst": ["*"], "ip": ["*"]}`, `{"src": ["*"], "dst": ["tag:db"], "ip": ["udp:6379"]}`, 1)
	})
	alsoListens(p, "db", project.Listen{Proto: "udp", Port: 6379})
	r = newPackRun(t, p, headscale.Name, suite.Options{}, nothing)
	r.overUDP("db", 6379, "")
	r.lab.unopened = []string{"db:6379"}
	run = r.run(t)
	if p := pathOf(t, checkOf(t, run, "admin-ports"), at); p.Cause != "no-stand-in" {
		t.Errorf("the TCP path: %+v", p)
	}
	rule := checkOf(t, run, "wildcard-sources")
	if rule.Result != Finding {
		t.Fatalf("the rule for UDP: %+v", rule)
	}
	if p := pathOf(t, BaselineCheck{Paths: rule.Rules[0].Paths}, at+"/udp"); p.State != CellOpen || p.StandIn || p.Cause != "" {
		t.Errorf("the UDP path: %+v", p)
	}
}

// Each kind of rule has a sentence of its own, however many there are.
func TestWildcardTitle(t *testing.T) {
	found := func(rule string, to ...string) BaselineRule {
		r := BaselineRule{Rule: rule, Result: Finding}
		for _, d := range to {
			r.reached = append(r.reached, suite.BaselineTarget{To: d, Port: 22})
		}
		return r
	}
	not := func(rule string) BaselineRule {
		return BaselineRule{Rule: rule, Result: BaselineRefused, Cause: "engine"}
	}
	null := func(rule string) BaselineRule {
		return BaselineRule{Rule: rule, Result: BaselineUnknown, Cause: policy.CauseNull}
	}
	form := func(rule string) BaselineRule {
		return BaselineRule{Rule: rule, Result: BaselineUnknown, Cause: policy.CauseForm}
	}
	for _, c := range []struct {
		rules []BaselineRule
		want  string
	}{
		{[]BaselineRule{form("/acls/0")},
			"Can't tell whether acl 1 lets every device in: part of it, or of what it names, is missing or isn't in a form Tailscale's docs give there."},
		{[]BaselineRule{form("/acls/0"), null("/acls/1"), form("/grants/0")},
			"Can't tell whether acl 2 lets every device in: it has a null where a value belongs. " +
				"Can't tell whether 2 rules let every device in, because part of each, or of what it names, is missing or isn't in a form Tailscale's docs give there: acl 1, grant 1."},
		{[]BaselineRule{null("/acls/2"), found("/grants/0", "db", "web"), not("/grants/1")},
			"Grant 1 has * or autogroup:danger-all as a source. In the lab, every other device got through to each of these: db on 22, web on 22. " +
				"Grant 2 has * or autogroup:danger-all as a source. The lab didn't prove that it lets every other device in. " +
				"Can't tell whether acl 3 lets every device in: it has a null where a value belongs."},
		{[]BaselineRule{found("/grants/0", "db"), found("/grants/1", "web"), not("/grants/2"), not("/grants/3"), null("/grants/4"), null("/grants/5")},
			"2 rules have * or autogroup:danger-all as a source. In the lab, every other device got through to what's named beside each: grant 1 (db on 22), grant 2 (web on 22). " +
				"2 rules have * or autogroup:danger-all as a source, and the lab didn't prove that they let every other device in: grant 3, grant 4. " +
				"Can't tell whether 2 rules let every device in, because each has a null where a value belongs: grant 5, grant 6."},
	} {
		if got := wildcardTitle(c.rules); got != c.want {
			t.Errorf("%s\nwant\n%s", got, c.want)
		}
	}
}

// A stand-in that refuses is UNKNOWN, and nothing says lab.yaml declares it.
func TestBaselineRefusedStandIn(t *testing.T) {
	r := newPackRun(t, loadTemplate(t, "wide-open", nil), headscale.Name, suite.Options{}, everything)
	r.lab.answer = func(_, to string, port int) *agent.ProbeResult {
		if to == "db" && port == 6379 {
			return &agent.ProbeResult{Outcome: agent.Refused}
		}
		return nil
	}
	p := pathOf(t, checkOf(t, r.run(t), "admin-ports"), "laptop>db:6379")
	if !p.StandIn || p.State != CellUnknown || p.Cause != "target-refused" || strings.Contains(p.Reason, "lab.yaml") {
		t.Errorf("%+v", p)
	}
}

// Whatever hangs before the paths, near the run's own deadline, leaves the
// run time to be saved, and isn't blamed on another process.
func TestBaselineHangsNearTheDeadline(t *testing.T) {
	for name, c := range map[string]struct {
		hang  func(*packRun)
		cause string
	}{
		"opening the stand-ins": {func(r *packRun) { r.lab.muteListeners("db") }, "no-stand-in"},
		"the check of the policy": {func(r *packRun) {
			r.cfg.Holds = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
		}, "out-of-time"},
	} {
		p := loadTemplate(t, "wide-open", nil)
		synctest.Test(t, func(t *testing.T) {
			// The matrix kept the pack all it needs, and a second for its paths.
			const left = defaultMatrixChecks + matrixSave + time.Second
			ctx, cancel := context.WithTimeout(t.Context(), left)
			defer cancel()
			r := newPackRun(t, p, headscale.Name, suite.Options{}, everything)
			r.cfg.Matrix = nil
			c.hang(r)
			nodes := map[string]engine.Node{}
			for _, n := range r.lab.Nodes() {
				nodes[n.Name] = n
			}
			cfg := r.cfg
			cfg.matrixTimeout, cfg.matrixChecks, cfg.matrixParallel, cfg.ProbeTimeout = defaultMatrixTimeout, defaultMatrixChecks, defaultMatrixParallel, time.Second
			run := &runner{cfg: cfg, nodes: nodes, sessions: map[string]*control.Session{}, gens: map[string]uint64{}, silent: map[string]bool{},
				controls: map[string]*Control{}, filters: map[string]engine.Filter{}, unread: map[string][]error{}, missed: map[string]error{}, busy: map[string]chan struct{}{}}
			for n := range nodes {
				s, err := control.Start(ctx, r.lab, nodes[n].Sandbox)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = s.Close() }()
				run.sessions[n] = s
			}
			start := time.Now()
			b := run.baseline(ctx, cfg.Baseline, policy.AllowAll{}, nil, "")
			if took := time.Since(start); took > left-matrixSave+standInClose {
				t.Errorf("%s: took %s of the %s left", name, took, left)
			}
			causes := map[string]bool{}
			for i, got := range b.paths {
				if got.State != CellUnknown || strings.Contains(got.Reason, "another tailsuite process") || strings.Contains(got.Reason, "not read under this run's policy") {
					t.Errorf("%s: %s to %s:%d is %s (%s)", name, got.From, got.To, got.Port, got.State, got.Reason)
				}
				if got.To == "db" && b.planned.Paths[i].StandIn {
					causes[got.Cause] = true
				}
			}
			if len(causes) != 1 || !causes[c.cause] {
				t.Errorf("%s: %v, want %s", name, causes, c.cause)
			}
		})
	}
}

func TestBaselineFunnel(t *testing.T) {
	const entry = `{"target": ["tag:db"], "attr": ["funnel"]}`
	for name, c := range map[string]struct {
		section string
		result  BaselineResult
		title   string
	}{
		"none":     {``, Clean, "No nodeAttrs entry allows Funnel."},
		"an entry": {`"nodeAttrs": [` + entry + `],`, Finding, "The policy file allows Funnel, which lets a device publish a service to the internet (nodeAttrs entry 1). Read from the policy file: no traffic was sent, and tailsuite can't tell whether any device has it on."},
		"two":      {`"nodeAttrs": [` + entry + `, ` + entry + `],`, Finding, "The policy file allows Funnel, which lets a device publish a service to the internet (nodeAttrs entries 1, 2). Read from the policy file: no traffic was sent, and tailsuite can't tell whether any device has it on."},
	} {
		p := loadTemplate(t, "wide-open", func(s string) string { return strings.Replace(s, `"groups"`, c.section+` "groups"`, 1) })
		run := newPackRun(t, p, headscale.Name, suite.Options{}, everything).run(t)
		got := checkOf(t, run, "funnel")
		if got.Result != c.result || got.Title != c.title || got.Proof != ProofConfig {
			t.Errorf("%s: %s %s (%s)", name, got.Result, got.Proof, got.Title)
		}
		// Both engines' copies leave the entry out, so no path of db's is judged.
		if c.result == Finding {
			for _, path := range checkOf(t, run, "admin-ports").Paths {
				if refused := path.From == "db" || path.To == "db"; refused != (path.State == CellRefused) {
					t.Errorf("%s: %s to %s is %s", name, path.From, path.To, path.State)
				}
			}
		}
		if run.Unprove("the policy was replaced"); checkOf(t, run, "funnel").Result != c.result {
			t.Errorf("%s: what the file says was taken back", name)
		}
	}
	// A file that can't be vouched for is never clean.
	var c BaselineCheck
	judgeFunnel(&c, suite.BaselineCheck{Unreadable: policy.CauseNull})
	if c.Result != BaselineUnknown || c.Cause != policy.CauseNull || c.Proof != ProofConfig || c.Title != "Can't tell whether the policy file allows Funnel: the policy file has a null where a value belongs." {
		t.Errorf("null: %+v", c)
	}
	c = BaselineCheck{}
	judgeFunnel(&c, suite.BaselineCheck{Unreadable: policy.CauseForm})
	if c.Result != BaselineUnknown || c.Cause != policy.CauseForm || c.Proof != ProofConfig || c.Title != "Can't tell whether the policy file allows Funnel: a nodeAttrs entry could, and its attribute or its target is missing or isn't in a form Tailscale's docs give there." {
		t.Errorf("form: %+v", c)
	}
}

// No stand-in opens before the matrix's closing checks, each binds to its
// node's tailnet address alone, and the declared set is back at the end.
func TestBaselineRunOrder(t *testing.T) {
	p := loadTemplate(t, "wide-open", nil)
	before := fmt.Sprintf("%+v", p.Lab)
	r := newPackRun(t, p, headscale.Name, suite.Options{}, everything)
	holds := 0
	r.cfg.Holds = func(context.Context) error { holds++; r.lab.note("holds %d", holds); return nil }
	setsAtMatrix := 0
	r.cfg.afterMatrix = func() { setsAtMatrix = len(r.lab.sets["db"]); r.lab.note("matrix over") }
	announced := 0
	r.cfg.BaselineStarts = func(paths int, limit time.Duration) { announced = paths }
	var last, total int
	r.cfg.Progress = func(d, n int) { last, total = d, n }
	run := r.run(t)

	if setsAtMatrix != 1 || holds != 4 {
		t.Errorf("before the pack db was given %d sets; holds asked %d times", setsAtMatrix, holds)
	}
	at := func(prefix string, from int) int {
		i := slices.IndexFunc(r.lab.log[from:], func(l string) bool { return strings.HasPrefix(l, prefix) })
		if i < 0 {
			t.Fatalf("no %q after %d in the log", prefix, from)
		}
		return from + i
	}
	over := at("matrix over", 0)
	opened := at("set_listeners", over)
	probed := at("probe", over)
	checked := at("holds 4", 0)
	if at("holds 2", 0) >= over || at("holds 3", 0) >= opened || opened >= probed || probed >= checked || checked >= at("set_listeners", checked) {
		t.Errorf("order: %v", r.lab.log[over:])
	}
	for _, node := range r.lab.nodes {
		sets := r.lab.sets[node]
		if len(sets) != 3 || !reflect.DeepEqual(sets[0], sets[2]) {
			t.Fatalf("%s: %+v", node, sets)
		}
		standIns := 0
		for _, l := range sets[1] {
			declared := slices.Contains(sets[0], l)
			if !declared && (l.Addr != r.lab.addr(node).String() || l.Proto != "tcp") {
				t.Errorf("%s: a stand-in at %+v", node, l)
			}
			if !declared {
				standIns++
			}
		}
		if want := map[bool]int{true: 6, false: 7}[node == "db"]; standIns != want || len(sets[1]) != len(sets[0])+want {
			t.Errorf("%s: %d stand-ins of %+v", node, standIns, sets[1])
		}
	}
	if after := fmt.Sprintf("%+v", p.Lab); after != before {
		t.Errorf("the run changed lab.yaml's loaded form")
	}
	if announced != len(r.cfg.Baseline.Paths) || last != total || total != 9+len(r.cfg.Baseline.Paths)+pairs(r.planned) {
		t.Errorf("announced %d; progress %d of %d", announced, last, total)
	}
	if run.Exit != 0 || run.Baseline.Summary != (BaselineSummary{Findings: 2, Clean: 1}) {
		t.Errorf("exit %d %+v", run.Exit, run.Baseline.Summary)
	}
}

func pairs(planned []suite.Planned) int {
	n := 0
	for _, pt := range planned {
		n += len(pt.Pairs)
	}
	return n
}

// Whatever goes wrong makes paths UNKNOWN, never closed or open, and touches
// no test and no cell of the matrix.
func TestBaselineNeverGuesses(t *testing.T) {
	const toDB = "laptop>db:6379"
	for name, c := range map[string]struct {
		breaks func(*packRun)
		cause  string
		others bool // whether the other nodes' paths are still judged
		probed bool // whether anything of the pack is probed
	}{
		"a port that won't open": {func(r *packRun) { r.lab.unopened = []string{"db:6379"} }, "no-stand-in", true, true},
		"listeners another process changed": {func(r *packRun) {
			r.lab.answer = func(from, to string, port int) *agent.ProbeResult {
				if port == 10250 && from == "laptop" && to == "db" {
					r.lab.moveListeners("db")
				}
				return nil
			}
		}, "moved", true, true},
		"a policy replaced after the matrix": {func(r *packRun) { r.failHolds(3) }, "unproved", false, false},
		"a policy replaced under the matrix": {func(r *packRun) { r.failHolds(2) }, "unproved", false, false},
		"a policy replaced under the pack":   {func(r *packRun) { r.failHolds(4) }, "unproved", false, true},
		"no time left": {func(r *packRun) {
			r.cfg.afterMatrix = func() { r.lab.hang = []string{toDB} }
			r.cfg.matrixTimeout = time.Second
		}, "out-of-time", true, true},
	} {
		r := newPackRun(t, loadTemplate(t, "startup", withoutIPSet), headscale.Name, suite.Options{}, startupPaths)
		c.breaks(r)
		packProbes := 0
		if before := r.cfg.afterMatrix; true {
			r.cfg.afterMatrix = func() {
				packProbes = r.lab.count("probe")
				if before != nil {
					before()
				}
			}
		}
		run := r.run(t)
		packProbes = r.lab.count("probe") - packProbes
		admin := checkOf(t, run, "admin-ports")
		if p := pathOf(t, admin, toDB); p.State != CellUnknown || p.Cause != c.cause || p.Reason == "" {
			t.Errorf("%s: %s %q (%s)", name, p.State, p.Cause, p.Reason)
		}
		if p := pathOf(t, admin, "laptop>server:6379"); (p.State == CellClosed) != c.others {
			t.Errorf("%s: another node's path is %s %q (%s)", name, p.State, p.Cause, p.Reason)
		}
		if admin.Result != BaselineUnknown || run.Exit != 0 || run.Summary.Fail != 0 || (packProbes > 0) != c.probed {
			t.Errorf("%s: %s, exit %d, %d probes", name, admin.Result, run.Exit, packProbes)
		}
		for _, node := range r.lab.nodes {
			if sets := r.lab.sets[node]; !reflect.DeepEqual(sets[0], sets[len(sets)-1]) {
				t.Errorf("%s: %s is left listening on %+v", name, node, sets[len(sets)-1])
			}
		}
	}
}

// An agent that doesn't answer when the stand-ins open, and does later, isn't
// put down to another process. What it serves is still UNKNOWN.
func TestBaselineAgentAnswersLate(t *testing.T) {
	r := newPackRun(t, loadTemplate(t, "wide-open", nil), headscale.Name, suite.Options{}, everything)
	r.cfg.matrixChecks = 500 * time.Millisecond
	r.cfg.afterMatrix = func() { r.lab.muteListeners("db") }
	r.cfg.BaselineStarts = func(int, time.Duration) { r.lab.muteListeners("") }
	admin := checkOf(t, r.run(t), "admin-ports")
	if p := pathOf(t, admin, "laptop>db:5432"); p.State != CellUnknown || p.Cause != "moved" ||
		!strings.Contains(p.Reason, "db's agent didn't answer when tailsuite opened its own listeners there") {
		t.Errorf("a declared port: %s %q (%s)", p.State, p.Cause, p.Reason)
	}
	if p := pathOf(t, admin, "laptop>db:6379"); p.State != CellUnknown || p.Cause != "no-stand-in" {
		t.Errorf("a stand-in: %s %q (%s)", p.State, p.Cause, p.Reason)
	}
	if p := pathOf(t, admin, "laptop>server:6379"); p.State != CellOpen {
		t.Errorf("another node: %s %q (%s)", p.State, p.Cause, p.Reason)
	}
}

// failHolds makes the nth check of the policy, and it alone, fail.
func (r *packRun) failHolds(n int) {
	asked := 0
	r.cfg.Holds = func(context.Context) error {
		if asked++; asked == n {
			return errors.New("another process applied its policy")
		}
		return nil
	}
}

// A dead stand-in is never a closed path: the control has to answer in this
// phase, on this port.
func TestBaselineDeadStandInIsUnknown(t *testing.T) {
	r := newPackRun(t, loadTemplate(t, "startup", withoutIPSet), headscale.Name, suite.Options{}, startupPaths)
	r.lab.answer = func(_, to string, port int) *agent.ProbeResult {
		if to == "db" && port == 6379 {
			return &agent.ProbeResult{Outcome: agent.Timeout}
		}
		return nil
	}
	c := checkOf(t, r.run(t), "admin-ports")
	for _, p := range c.Paths {
		if dead := p.To == "db" && p.Port == 6379; dead != (p.State == CellUnknown && p.Cause == "control-dead") {
			t.Errorf("%s to %s:%d: %s %q", p.From, p.To, p.Port, p.State, p.Cause)
		}
	}
	if c.Result != BaselineUnknown {
		t.Errorf("%s", c.Result)
	}

	// The control that vouched for a declared port in the matrix doesn't
	// vouch for it here: the pack asks again.
	r = newPackRun(t, loadTemplate(t, "startup", withoutIPSet), headscale.Name, suite.Options{}, startupPaths)
	r.cfg.afterMatrix = func() {
		r.lab.mu.Lock()
		defer r.lab.mu.Unlock()
		r.lab.answer = func(_, to string, port int) *agent.ProbeResult {
			if to == "db" && port == 5432 {
				return &agent.ProbeResult{Outcome: agent.Timeout}
			}
			return nil
		}
	}
	run := r.run(t)
	if p := pathOf(t, checkOf(t, run, "admin-ports"), "laptop>db:5432"); p.State != CellUnknown || p.Cause != "control-dead" {
		t.Errorf("a control from before the pack: %+v", p)
	}
	if c := cellAt(t, run, "laptop>db:5432"); c.State != CellClosed {
		t.Errorf("the matrix's own cell: %+v", c)
	}
}

// A run that's stopped still puts the declared listeners back, on a session
// of its own.
func TestBaselineStoppedRunClosesStandIns(t *testing.T) {
	r := newPackRun(t, loadTemplate(t, "wide-open", nil), headscale.Name, suite.Options{}, everything)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r.cfg.BaselineStarts = func(int, time.Duration) { cancel() }
	if _, err := Execute(ctx, r.cfg, r.planned); err != nil {
		t.Fatal(err)
	}
	for _, node := range r.lab.nodes {
		if sets := r.lab.sets[node]; len(sets) < 3 || !reflect.DeepEqual(sets[0], sets[len(sets)-1]) {
			t.Errorf("%s: %+v", node, sets)
		}
	}
}

// Every mix of what the tests and the pack say, and what the exit code is.
func TestBaselineExit(t *testing.T) {
	tests := map[string]struct {
		s            Summary
		exit, strict int
	}{
		"passing":  {Summary{Pass: 1}, 0, 0},
		"failing":  {Summary{Pass: 1, Fail: 1}, 1, 1},
		"unproven": {Summary{Pass: 1, Unknown: 1}, 0, 2},
		"none":     {Summary{}, 2, 2},
	}
	packs := map[string]BaselineSummary{
		"clean": {Clean: 3}, "a finding": {Findings: 1, Clean: 1, Unknown: 1}, "unknown": {Clean: 2, Unknown: 1},
		"refused": {Clean: 2, Refused: 1}, "nothing proven": {Unknown: 2, Refused: 1}, "skipped": {Skipped: 3},
	}
	for tname, tc := range tests {
		for pname, s := range packs {
			for _, strict := range []bool{false, true} {
				for _, fails := range []bool{false, true} {
					want := tc.exit
					if strict {
						want = tc.strict
					}
					switch {
					case !fails:
					case s.Findings > 0:
						want = 1
					case strict && want == 0 && s.Unknown+s.Refused > 0:
						want = 2
					}
					run := &Run{Summary: tc.s, Strict: strict, Baseline: &Baseline{Fails: fails, Summary: s}}
					if run.settleExit(); run.Exit != want {
						t.Errorf("%s tests, %s, strict %v, findings fail %v: exit %d, want %d", tname, pname, strict, fails, run.Exit, want)
					}
				}
			}
		}
	}
	// The pack alone: something has to be proven, and findings follow the
	// profile.
	for _, c := range []struct {
		pack          string
		strict, fails bool
		want          int
	}{
		{"clean", false, false, 0}, {"clean", true, true, 0}, {"a finding", false, false, 0}, {"a finding", true, false, 0}, {"a finding", false, true, 1},
		{"nothing proven", false, false, 2}, {"nothing proven", true, true, 2}, {"unknown", true, false, 0}, {"unknown", true, true, 2},
	} {
		run := &Run{Strict: c.strict, packOnly: true, Baseline: &Baseline{Fails: c.fails, Summary: packs[c.pack]}}
		if run.settleExit(); run.Exit != c.want {
			t.Errorf("the pack alone, %+v: exit %d", c, run.Exit)
		}
	}

	// From the options, on a run.
	for name, c := range map[string]struct {
		o    suite.Options
		exit int
		last string
	}{
		"a full run":              {suite.Options{Strict: true}, 0, ""},
		"findings fail":           {suite.Options{Findings: "fail"}, 1, "FAIL: baseline findings, and this profile fails on them\n"},
		"the pack alone":          {suite.Options{Only: []string{"source:baseline"}}, 0, ""},
		"one check alone":         {suite.Options{Run: "baseline: Funnel", Findings: "fail"}, 0, ""},
		"the tests alone":         {suite.Options{Skip: []string{"source:baseline"}, Findings: "fail"}, 0, ""},
		"every test skipped":      {suite.Options{Skip: []string{"source:tests"}}, 2, "no test was proven (the baseline checks aren't tests of yours, so they don't count)\n"},
		"one of the user's tests": {suite.Options{Run: "web tier reaches", Findings: "fail"}, 0, ""},
	} {
		run := newPackRun(t, loadTemplate(t, "wide-open", nil), headscale.Name, c.o, everything).run(t)
		var b bytes.Buffer
		if err := WriteText(&b, run); err != nil {
			t.Fatal(err)
		}
		if run.Exit != c.exit || run.Summary.Fail != 0 || !strings.HasSuffix(b.String(), c.last) {
			t.Errorf("%s: exit %d %+v\n%s", name, run.Exit, run.Summary, b.String())
		}
	}
}

// The matrix, the headline and the tests are the same with the pack and
// without it.
func TestBaselineChangesNothingElse(t *testing.T) {
	for name, open := range map[string]func(string, string, int) bool{"wide-open": everything, "startup": startupPaths} {
		r := newPackRun(t, loadTemplate(t, name, nil), headscale.Name, suite.Options{}, open)
		with := r.run(t)
		r = newPackRun(t, loadTemplate(t, name, nil), headscale.Name, suite.Options{}, open)
		r.cfg.Baseline = nil
		without := r.run(t)
		if without.Baseline != nil || with.Baseline == nil {
			t.Fatalf("%s: %v %v", name, without.Baseline, with.Baseline)
		}
		if diffs := Compare(with, without); !slices.Equal(diffs, []string{"baseline is only in the first run"}) {
			t.Errorf("%s: %v", name, diffs)
		}
		if len(with.Matrix.Cells) != 9 {
			t.Errorf("%s: %d cells", name, len(with.Matrix.Cells))
		}
	}
}

// What a run no lab can stand in for says of the pack, and what's left when
// a lab can't vouch for its results.
func TestBaselineTakenBack(t *testing.T) {
	r := newPackRun(t, loadTemplate(t, "wide-open", nil), headscale.Name, suite.Options{Findings: "fail"}, everything)
	run := r.run(t)
	run.Unprove("the policy was replaced")
	if s := run.Baseline.Summary; s != (BaselineSummary{Unknown: 2, Clean: 1}) || run.Exit != 2 {
		t.Errorf("unproved: %+v, exit %d", s, run.Exit)
	}
	if c := checkOf(t, run, "wildcard-sources"); c.AllowAll || c.Cause != "unproved" {
		t.Errorf("unproved: %+v", c)
	}
	run = RefuseAll("x", "x", suite.Options{Findings: "fail"}, r.planned, r.cfg.Matrix, r.cfg.Baseline, "tofu/ applies more")
	if s := run.Baseline.Summary; s != (BaselineSummary{Refused: 3}) || run.Exit != 2 {
		t.Errorf("refused: %+v, exit %d", s, run.Exit)
	}
	for _, c := range run.Baseline.Checks {
		if c.Cause != "tofu" || c.Reason != "tofu/ applies more" || slices.ContainsFunc(c.Paths, func(p BaselinePath) bool { return p.State != CellRefused }) {
			t.Errorf("refused: %+v", c)
		}
	}
}

// Every sentence about traffic is about the policy, and a service is only a
// port's usual one: tailsuite's own listener answered.
func TestBaselineWords(t *testing.T) {
	services := regexp.MustCompile(`SSH|Docker|RDP|Postgres|Redis|Elasticsearch|kubelet`)
	for name, open := range map[string]func(string, string, int) bool{"wide-open": everything, "startup": startupPaths} {
		run := newPackRun(t, loadTemplate(t, name, nil), headscale.Name, suite.Options{Only: []string{"source:baseline"}}, open).run(t)
		var b strings.Builder
		writeBaseline(&b, run.Baseline)
		for _, c := range run.Baseline.Checks {
			if services.MatchString(c.Title) {
				t.Errorf("%s: names a service: %s", name, c.Title)
			}
		}
		if named := services.MatchString(b.String()); named != strings.Contains(b.String(), "These are the ports' usual services. Where lab.yaml declares no listener, tailsuite listened itself.") {
			t.Errorf("%s: services with no word of what they are:\n%s", name, b.String())
		}
		if regexp.MustCompile(`(?i)\b(runs|running|is exposed)\b`).MatchString(b.String()) {
			t.Errorf("%s: says a service runs:\n%s", name, b.String())
		}
	}
}

func TestWriteTextBaseline(t *testing.T) {
	text := func(run *Run) string {
		var b strings.Builder
		writeBaseline(&b, run.Baseline)
		return b.String()
	}
	wide := newPackRun(t, loadTemplate(t, "wide-open", nil), headscale.Name, suite.Options{}, everything)
	if got, want := text(wide.run(t)), `
Baseline checks (findings don't fail this run):
  finding  admin ports: the policy lets devices through on 84 of the 84 paths to an admin port. Your tests expect 1 of them.
             SSH 22, Docker 2375, RDP 3389, Redis 6379, Elasticsearch 9200, kubelet 10250: every device to every other
             Postgres 5432: every other device to bobs-laptop; bobs-laptop, laptop to db; every other device to laptop; every other device to server
             These are the ports' usual services. Where lab.yaml declares no listener, tailsuite listened itself.
             Expected by your tests: server → db:5432 (the web tier reaches the database)
  finding  wildcard sources: this policy is allow-all: grant 1 lets every device reach every other on every port.
  clean    Funnel (read from the policy file, no traffic): no nodeAttrs entry allows Funnel.
`; got != want {
		t.Errorf("%s\nwant\n%s", got, want)
	}
	startup := text(newPackRun(t, loadTemplate(t, "startup", nil), headscale.Name, suite.Options{Findings: "fail", Skip: []string{"baseline-funnel"}}, startupPaths).run(t))
	for _, want := range []string{
		"Baseline checks (a finding fails this run):\n",
		"  REFUSED  admin ports: can't tell whether every admin port is closed: of the 84",
		"             REFUSED bobs-laptop → db:22, db:2375, db:3389, db:5432, db:6379, db:9200, db:10250, laptop:22 and 13 more\n",
		"  skipped  Funnel (skip baseline-funnel)\n",
	} {
		if !strings.Contains(startup, want) {
			t.Errorf("missing %q in\n%s", want, startup)
		}
	}
	if got := text(newPackRun(t, loadTemplate(t, "startup", nil), headscale.Name, suite.Options{Run: "web"}, startupPaths).run(t)); got != "\nBaseline checks weren't run (--run web).\n" {
		t.Errorf("a narrowed run: %q", got)
	}
}

func TestWriteJUnitBaseline(t *testing.T) {
	for _, c := range []struct {
		template                  string
		o                         suite.Options
		failures, errors, skipped int
	}{
		{"wide-open", suite.Options{}, 0, 0, 2},
		{"wide-open", suite.Options{Strict: true}, 0, 0, 2},
		{"wide-open", suite.Options{Findings: "fail"}, 2, 0, 0},
		{"startup", suite.Options{}, 0, 0, 1},
		{"startup", suite.Options{Findings: "fail", Strict: true}, 0, 1, 0},
		{"startup", suite.Options{Run: "web"}, 0, 0, 3},
	} {
		open := everything
		if c.template == "startup" {
			open = startupPaths
		}
		run := newPackRun(t, loadTemplate(t, c.template, nil), headscale.Name, c.o, open).run(t)
		var b bytes.Buffer
		if err := WriteJUnit(&b, run); err != nil {
			t.Fatal(err)
		}
		var doc junitSuites
		if err := xml.Unmarshal(b.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Suites) != 2 || doc.Suites[0].Tests != len(run.Tests) {
			t.Fatalf("%+v: %+v", c, doc.Suites)
		}
		if s := doc.Suites[1]; s.Name != "tailsuite baseline" || s.Tests != 3 || s.Failures != c.failures || s.Errors != c.errors || s.Skipped != c.skipped {
			t.Errorf("%+v: %+v", c, s)
		}
	}
}

// The JSON other parts read (docs/architecture.md).
func TestBaselineJSON(t *testing.T) {
	run := newPackRun(t, loadTemplate(t, "wide-open", nil), headscale.Name, suite.Options{}, everything).run(t)
	var b bytes.Buffer
	if err := WriteJSON(&b, run); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Baseline struct {
			Fails   *bool
			Checks  []map[string]any
			Summary map[string]int
		}
	}
	if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Baseline.Fails == nil || *doc.Baseline.Fails || !reflect.DeepEqual(doc.Baseline.Summary, map[string]int{"findings": 2, "clean": 1, "unknown": 0, "refused": 0, "skipped": 0}) {
		t.Errorf("%+v", doc.Baseline)
	}
	admin := doc.Baseline.Checks[0]
	var redis map[string]any
	for _, p := range admin["paths"].([]any) {
		if m := p.(map[string]any); m["from"] == "laptop" && m["to"] == "db" && m["port"] == 6379.0 {
			redis = m
		}
	}
	delete(redis, "outcome")
	if want := map[string]any{"from": "laptop", "to": "db", "protocol": "tcp", "port": 6379.0, "probe": "tcp", "state": "open", "service": "Redis", "standIn": true}; !reflect.DeepEqual(redis, want) {
		t.Errorf("%v", redis)
	}
	if want := map[string]any{"open": 84.0, "expected": 1.0, "closed": 0.0, "unknown": 0.0, "refused": 0.0}; !reflect.DeepEqual(admin["summary"], want) {
		t.Errorf("%v", admin["summary"])
	}

	// Read back, a run compares as equal, and any one change shows.
	var back Run
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if diffs := Compare(run, &back); diffs != nil {
		t.Errorf("%v", diffs)
	}
	for name, change := range map[string]func(*Baseline){
		"result":     func(b *Baseline) { b.Checks[0].Result = Clean },
		"cause":      func(b *Baseline) { b.Checks[1].Cause = "x" },
		"proof":      func(b *Baseline) { b.Checks[2].Proof = ProofTraffic },
		"title":      func(b *Baseline) { b.Checks[2].Title = "x" },
		"allow-all":  func(b *Baseline) { b.Checks[1].AllowAll = false },
		"entries":    func(b *Baseline) { b.Checks[2].Entries = []string{"/nodeAttrs/0"} },
		"skipped":    func(b *Baseline) { b.Checks[2].Skipped = "x" },
		"rule":       func(b *Baseline) { b.Checks[1].Rules[0].Result = BaselineUnknown },
		"no rules":   func(b *Baseline) { b.Checks[1].Rules = nil },
		"path":       func(b *Baseline) { b.Checks[0].Paths[3].State = CellClosed },
		"path gone":  func(b *Baseline) { b.Checks[0].Paths = b.Checks[0].Paths[1:] },
		"rule path":  func(b *Baseline) { b.Checks[1].Rules[0].Paths[0].State = CellClosed },
		"expected":   func(b *Baseline) { b.Checks[0].Paths[3].ExpectedBy = "x" },
		"stand-in":   func(b *Baseline) { b.Checks[0].Paths[0].StandIn = false },
		"fails":      func(b *Baseline) { b.Fails = true },
		"summary":    func(b *Baseline) { b.Summary.Clean++ },
		"check gone": func(b *Baseline) { b.Checks = b.Checks[1:] },
	} {
		var other Run
		if err := json.Unmarshal(b.Bytes(), &other); err != nil {
			t.Fatal(err)
		}
		if change(other.Baseline); len(Compare(run, &other)) == 0 {
			t.Errorf("%s: no difference found", name)
		}
	}
	if back.Baseline = nil; !slices.Equal(Compare(run, &back), []string{"baseline is only in the first run"}) {
		t.Errorf("%v", Compare(run, &back))
	}
}
