//go:build ui

package ui

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// SSH logins on the page (#221). The project, its plan and the causes of what
// can't be planned are the real ones. What each login comes to is what TestLogins
// pins on a lab, in internal/runner. It needs Docker on Linux:
//
//	go test -tags ui -run TestLoginsOnThePage ./internal/ui/
func TestLoginsOnThePage(t *testing.T) {
	p, err := project.Load("../suite/testdata/logins")
	if err != nil {
		t.Fatal(err)
	}
	e := headscale.New(headscale.Config{})
	low, err := e.Lower(p.Tailnet)
	if err == nil {
		err = low.Err()
	}
	if err != nil {
		t.Fatal(err)
	}
	tests, err := suite.ReadDir(p.Dir)
	if err != nil {
		t.Fatal(err)
	}
	tests = append(tests, suite.PolicyTests(p.Tailnet.Policy)...)
	// Three of the policy's own that nobody can try, each for its own reason.
	odd, err := policy.Parse([]byte(`{"sshTests": [
		{"src": "bob@example.com", "dst": ["tag:prod"], "accept": [null]},
		{"src": "bob@example.com", "dst": ["tag:prod"], "accept": ["Root"]},
		{"src": "bob@example.com", "dst": ["tag:kiosk"], "deny": ["root"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	tests = append(tests, suite.PolicyTests(odd)...)
	caps := e.Capabilities()
	planned, err := suite.Build(p, tests, caps, low)
	if err != nil {
		t.Fatal(err)
	}
	v := NewView(p)
	v.WithSuite(planned, nil)
	v.Profiles = []Profile{{Name: "default", Engine: "headscale", Runnable: true}}

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // G302: the browser container writes the results file as another user
		t.Fatal(err)
	}
	run := loginRun(p, planned, suite.BuildMatrix(p, caps, low, suite.Options{}))
	// The page says nothing of the table yet, and nothing on it may change for it (#174).
	table := runner.RefuseAll("headscale", "headscale 0.29.6", suite.Options{}, nil, nil, suite.BuildLogins(p, caps, low, suite.Options{}, suite.Accounts(p.Tailnet.Policy, planned)), nil, "why")
	run.Logins, run.Headline.Logins = table.Logins, "SSH logins: none of the 144 could be proven accepted or refused."
	b, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run.json"), b, 0o644); err != nil { //nolint:gosec // G306: the browser container reads it as another user
		t.Fatal(err)
	}
	s, err := Start(Options{View: v, Results: filepath.Join(dir, "results.json"),
		Run: func(context.Context, RunRequest, func(done, total int)) (*RunResult, error) { return nil, nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	link, _, err := s.NewLink()
	if err != nil {
		t.Fatal(err)
	}
	inBrowser(t, "logins.py", dir, link)
}

// loginRun is the run of testdata/logins that TestTheSSHSuite pins.
func loginRun(p *project.Project, planned []suite.Planned, matrix *suite.Matrix) *runner.Run {
	ssh := func(from string) runner.HalfResult {
		return runner.HalfResult{Saw: "blocked", StoppedAt: "ssh", Reason: "the SSH server refused the login",
			Outcome: &agent.ProbeResult{Outcome: agent.Denied, Connected: true}, Control: &runner.Control{From: from, Alive: true}}
	}
	network := func(control string) runner.HalfResult {
		return runner.HalfResult{Saw: "blocked", StoppedAt: "network", Reason: "dropped: no answer",
			Outcome: &agent.ProbeResult{Outcome: agent.Timeout}, Control: &runner.Control{From: control, Alive: true}}
	}
	ownWord := func(to string) runner.HalfResult {
		h := network(to)
		h.Control.SSHServer = "on"
		return h
	}
	reached := runner.HalfResult{Saw: "reached", Outcome: &agent.ProbeResult{Outcome: agent.Success, Connected: true}}
	check := runner.HalfResult{Saw: "check", Reason: "the SSH server asked for a check",
		Outcome: &agent.ProbeResult{Outcome: agent.Check, Connected: true}, Control: &runner.Control{From: "laptop", Alive: true}}
	other := map[string]runner.HalfResult{ // what didn't simply get through
		"alice is held up as ops":                                check,
		"phone can't log in as root":                             ssh("phone"),
		"kiosk can't log in as root":                             ssh("kiosk"),
		"policy sshTests[0]: bob@example.com → tag:prod as root": ssh("phone"),
		"laptop can't log in to the database":                    network("server"),
		"phone can't log in to the database":                     network("server"),
		"phone can't reach the database's SSH server":            network("server"),
		"nobody logs in to the vault":                            ownWord("vault"),
	}
	run := runner.RefuseAll("headscale", "headscale 0.29.6", suite.Options{Profile: "default"}, planned, matrix, nil, nil, "")
	run.Summary, run.Exit = runner.Summary{}, 0
	for i, pt := range planned {
		tr := &run.Tests[i]
		tr.Result, tr.Reason, tr.Cause = runner.Pass, "", ""
		for _, pp := range pt.Pairs {
			h, ok := other[pt.Name]
			if !ok {
				h = reached
			}
			if h.Protocol, h.Probe = "tcp", "ssh"; pt.SSH == "" {
				h.StoppedAt = "" // only a login has it
			}
			pr := runner.PairResult{From: pp.From, To: pp.To, Probe: pp.Probe, Result: runner.Pass, Cause: "halves", Halves: []runner.HalfResult{h}}
			if len(pp.Needs.Refused) > 0 {
				pr.Result, pr.Cause, pr.Refusals, pr.Reason, pr.Halves = runner.Refused, pp.Needs.Cause(), pp.Needs.Refusals, pp.Needs.Refused[0], nil
				tr.Result, tr.Reason = runner.Refused, pr.Reason
			}
			tr.Pairs = append(tr.Pairs, pr)
		}
		if pt.Unknown != "" {
			tr.Result, tr.Reason, tr.Cause, tr.Pairs = runner.Unknown, pt.Unknown, pt.Cause, nil
		}
		switch tr.Result {
		case runner.Pass:
			run.Summary.Pass++
		case runner.Refused:
			run.Summary.Refused++
		default:
			run.Summary.Unknown++
		}
	}
	open := []string{"desk>server:22", "kiosk>server:22", "laptop>server:22", "phone>server:22", "server>db:22", "laptop>desk:22", "laptop>db:5432", "desk>db:5432"}
	up := map[string]*runner.Control{"desk": {From: "laptop", Alive: true}, "server": {From: "laptop", Alive: true},
		"db": {From: "server", Alive: true}, "vault": {From: "vault", Alive: true, SSHServer: "on"}}
	run.Matrix.Summary = &runner.MatrixSummary{}
	for i := range run.Matrix.Cells {
		c := &run.Matrix.Cells[i]
		c.Cause, c.Reason = "", ""
		if slices.Contains(open, pathOf(c.From, c.To, c.Port)) {
			c.State = runner.CellOpen
			run.Matrix.Summary.Open++
			continue
		}
		c.State, c.Control = runner.CellClosed, up[c.To]
		if c.Port == 5432 {
			c.Control = &runner.Control{From: "laptop", Alive: true}
		}
		run.Matrix.Summary.Closed++
	}
	run.Headline = runner.NewHeadline(run.Matrix, p.Tailnet.Policy.AllowAll(), false)
	return run
}
