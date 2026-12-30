//go:build ui

package ui

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// The page of a project with two LANs: their machines on the map, and why no
// path to one is proven, in words of its own for each cause. The plan and the
// refusals are the real ones. No lab has a route that's off or a router as a
// source yet, so those two are filled in with the planner's own text. It needs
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
		suite.Planned{Test: suite.Test{Name: "the printer calls home", From: "printer", To: "server", Port: 443, Expect: suite.Deny, Protocols: []string{"tcp"}},
			Cause: "unresolved", Identity: suite.ResolveLANSource, Side: "from", Unknown: "from printer: is behind office-router, and the lab sends nothing from there"},
		suite.Planned{Test: suite.Test{Name: "the shared drive", From: "laptop", To: "nas", Port: 445, Expect: suite.Allow, Protocols: []string{"tcp"}},
			Cause: "unresolved", Identity: suite.ResolveLANConflict, Side: "to", Unknown: "to nas: is both a machine on the LAN office and a host (10.99.0.1) whose address isn't the machine's"})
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
	run := filledIn(t, p, suite.Options{}, func(path string) bool { return path == "laptop>server:443" })
	for _, pt := range planned[len(run.Tests):] {
		tr := runner.TestResult{Name: pt.Name, Expect: pt.Expect, Port: pt.Port, From: pt.From, To: pt.To, Protocols: pt.Protocols,
			Cause: pt.Cause, Identity: pt.Identity, Side: pt.Side, Result: runner.Unknown, Reason: pt.Unknown}
		for _, pp := range pt.Pairs {
			tr.Pairs = append(tr.Pairs, runner.PairResult{From: pp.From, To: pp.To, Through: pp.Through, Result: runner.Unknown, Cause: suite.CauseRouteNotEnabled,
				Reason: "depot-router advertises 10.30.0.0/16, and tofu/ doesn't turn it on, so nobody reaches scale through it"})
		}
		run.Tests = append(run.Tests, tr)
	}
	run.Warnings = runner.LANWarnings(p.Lab)
	b, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run.json"), b, 0o644); err != nil { //nolint:gosec // G306: the browser container reads it as another user
		t.Fatal(err)
	}
	inBrowser(t, "lans.py", dir, link)
}
