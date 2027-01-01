//go:build ui

package ui

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// The page of a project with two LANs: their machines on the map, what shows that
// a machine was up when a path to it is closed, and why another path isn't proven,
// in words of its own for each cause. The project's tests are planned for real, and
// the rest is filled in with the planner's and the runner's own text. It needs
// Docker on Linux:
//
//	go test -tags ui -run TestLANsOnThePage ./internal/ui/
func TestLANsOnThePage(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // G302: the browser container writes the results as another user
		t.Fatal(err)
	}
	p, err := project.Load("../suite/testdata/office")
	if err != nil {
		t.Fatal(err)
	}
	planned, _ := planTemplate(t, p, suite.Options{})
	planned = append(planned,
		suite.Planned{Test: suite.Test{Name: "the scale is weighed", From: "laptop", To: "scale", Port: 5000, Expect: suite.Allow, Protocols: []string{"udp"}},
			Pairs: []suite.PlannedPair{{Pair: suite.Pair{From: "laptop", To: "scale"}, Through: &suite.Through{Router: "depot-router", LAN: "depot"}, Probe: "udp"}}},
		suite.Planned{Test: suite.Test{Name: "the router prints", From: "office-router", To: "printer", Port: 9100, Expect: suite.Deny, Protocols: []string{"tcp"}},
			Cause: suite.CauseOwnLAN, Unknown: "office-router is the router of the LAN office, so what it sends to printer never goes through the tailnet"},
		suite.Planned{Test: suite.Test{Name: "the router gets out", From: "office-router", To: "autogroup:internet", Port: 443, Expect: suite.Deny, Protocols: []string{"tcp"}},
			Cause: suite.CauseOwnExit, Unknown: "office-router is an exit node, so what it sends to the internet never goes through the tailnet"},
		suite.Planned{Test: suite.Test{Name: "the printer calls home", From: "printer", To: "server", Port: 443, Expect: suite.Deny, Protocols: []string{"tcp"}},
			Cause: "unresolved", Identity: suite.ResolveLANSource, Side: "from", Unknown: "from printer: is behind office-router, and the lab sends nothing from there"},
		suite.Planned{Test: suite.Test{Name: "the shared drive", From: "laptop", To: "nas", Port: 445, Expect: suite.Allow, Protocols: []string{"tcp"}},
			Cause: "unresolved", Identity: suite.ResolveLANConflict, Side: "to", Unknown: "to nas: is both a machine on the LAN office and a host (10.99.0.1) whose address isn't the machine's"})
	// What a lab can find on the way to a machine (0069), and what no lab can build.
	through := &suite.Through{Router: "office-router", LAN: "office"}
	found := map[string]runner.PairResult{
		"guest can't scan": {Result: runner.Unknown, Cause: "halves", Halves: []runner.HalfResult{{Protocol: "tcp", Probe: "tcp", Saw: "unknown", Cause: "route-down",
			Reason: "blocked, but office-router isn't serving 10.20.0.0/24 in the lab, so the block may not be the policy's"}}},
		"guest can't back up": {Result: runner.Unknown, Cause: "halves", Halves: []runner.HalfResult{{Protocol: "tcp", Probe: "tcp", Saw: "unknown", Cause: "filter-unreadable",
			Reason: "blocked, but office-router's packet filter couldn't be read: the router may be down, so the block may not be the policy's"}}},
		"two ways to the nas": {Result: runner.Refused, Cause: "engine", Reason: "two devices have a route to nas",
			Refusals: []suite.Refusal{{Engine: "headscale", Capability: engine.OverlappingRoutes, Reason: "two devices have a route to nas"}}},
	}
	for i, name := range []string{"guest can't scan", "guest can't back up", "two ways to the nas"} {
		planned = append(planned, suite.Planned{Test: suite.Test{Name: name, From: "guest", To: "nas", Port: 445 + i, Expect: suite.Deny, Protocols: []string{"tcp"}},
			Pairs: []suite.PlannedPair{{Pair: suite.Pair{From: "guest", To: "nas"}, Through: through, Probe: "tcp"}}})
	}
	v := NewView(p)
	v.WithSuite(planned, nil)
	noRun := func(context.Context, RunRequest, func(done, total int)) (*RunResult, error) { return nil, nil }
	s, err := Start(Options{View: v, Results: filepath.Join(dir, "results.json"), Run: noRun})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	link, _, err := s.NewLink()
	if err != nil {
		t.Fatal(err)
	}
	run := filledIn(t, p, suite.Options{}, func(path string) bool { return path == "laptop>server:443" || path == "laptop>printer:9100" })
	for _, tr := range run.Tests {
		for _, pr := range tr.Pairs {
			if c := pr.Halves[0].Control; pr.To == "printer" { // laptop may print, and nobody else, and nobody opens its shell
				if *c = (runner.Control{From: "laptop", Alive: true}); tr.Port == 22 {
					*c = runner.Control{From: "office-router", Alive: true, OnLAN: true}
				}
			}
		}
	}
	for _, pt := range planned[len(run.Tests):] {
		tr := runner.TestResult{Name: pt.Name, Expect: pt.Expect, Port: pt.Port, From: pt.From, To: pt.To, Protocols: pt.Protocols,
			Cause: pt.Cause, Identity: pt.Identity, Side: pt.Side, Result: runner.Unknown, Reason: pt.Unknown}
		for _, pp := range pt.Pairs {
			pr, ok := found[pt.Name]
			if !ok {
				pr = runner.PairResult{Result: runner.Unknown, Cause: suite.CauseRouteNotEnabled, Reason: "depot-router advertises 10.30.0.0/16, and tofu/ doesn't turn it on, so nobody reaches scale through it"}
			}
			pr.From, pr.To, pr.Through = pp.From, pp.To, pp.Through
			tr.Result, tr.Pairs = pr.Result, append(tr.Pairs, pr)
		}
		run.Tests = append(run.Tests, tr)
	}
	run.Warnings = runner.LANWarnings(p.Lab, headscale.New(headscale.Config{}).Capabilities())
	unlisted := p.Tailnet // as if tofu/ didn't list the office's route, which an approver names
	unlisted.Devices = slices.Clone(unlisted.Devices)
	for i := range unlisted.Devices {
		if d := &unlisted.Devices[i]; d.Name == "office-router" {
			d.Routes.Enabled = nil
		}
	}
	run.Warnings = append(run.Warnings, suite.NewResolver(unlisted).ApproverWarnings()...)
	b, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run.json"), b, 0o644); err != nil { //nolint:gosec // G306: the browser container reads it as another user
		t.Fatal(err)
	}
	inBrowser(t, "lans.py", dir, link)
}
