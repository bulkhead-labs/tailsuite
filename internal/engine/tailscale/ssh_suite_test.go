package tailscale

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshlogins"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// The suite that the login tests run through internal/runner is testdata/logins, as
// its own TestLogins does on headscale's copy of the policy. This is what must become
// of each of its tests: the result, where a refused login was stopped and which device
// was the control.
var suiteResults = map[string]string{
	"laptop logs in as root":                                   "PASS",
	"laptop logs in as admin":                                  "PASS",
	"phone logs in as deploy":                                  "PASS",
	"phone reaches the server":                                 "PASS",
	"phone can't log in as root":                               "PASS, stopped at ssh, by phone",
	"kiosk can't log in as root":                               "PASS, stopped at ssh, by kiosk",
	"the server logs in to the database":                       "PASS",
	"laptop can't log in to the database":                      "PASS, stopped at network, by server",
	"phone can't log in to the database":                       "PASS, stopped at network, by server",
	"phone can't reach the database's SSH server":              "PASS, by server",
	"laptop logs in to its owner's desk":                       "PASS",
	"nobody logs in to the vault":                              "PASS, stopped at network, by vault, whose client says on",
	"alice is held up as ops":                                  "REFUSED for ssh-check",
	"policy sshTests[0]: bob@example.com → tag:prod as deploy": "PASS",
	"policy sshTests[0]: bob@example.com → tag:prod as root":   "PASS, stopped at ssh, by phone",
}

func loginsProject(t *testing.T) *project.Project {
	t.Helper()
	p, err := project.Load("../../suite/testdata/logins")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// became is what became of a test, on one line.
func became(r runner.TestResult) string {
	var out []string
	for _, p := range r.Pairs {
		s := string(p.Result)
		var refused []string
		for _, f := range p.Refusals {
			refused = append(refused, string(f.Capability))
		}
		if len(refused) > 0 { // one rule can give two reasons
			s += " for " + strings.Join(slices.Compact(refused), " and ")
		} else if len(p.Halves) == 0 && p.Cause != "" { // nothing was sent
			s += ", because " + p.Cause
		}
		for _, h := range p.Halves {
			if h.StoppedAt != "" {
				s += ", stopped at " + h.StoppedAt
			}
			if h.Cause != "" {
				s += ", because " + h.Cause
			}
			if h.Control != nil && h.Saw == "blocked" {
				s += ", by " + h.Control.From
				if h.Control.OnLAN {
					s += " on the LAN"
				}
				if h.Control.SSHServer != "" {
					s += ", whose client says " + h.Control.SSHServer
				}
			}
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

// suiteProblems is where a run isn't as results has it, and what it warns of, each as
// clean leaves it.
func suiteProblems(run *runner.Run, results map[string]string, clean func(string) string) []string {
	var out []string
	for _, w := range run.Warnings {
		out = append(out, clean("a warning: "+w))
	}
	left := maps.Clone(results)
	for _, r := range run.Tests {
		if got, want := became(r), left[r.Name]; got != want {
			out = append(out, clean(fmt.Sprintf("%s: %s, want %q (%s)", r.Name, got, want, r.Reason)))
		}
		delete(left, r.Name)
	}
	for _, name := range slices.Sorted(maps.Keys(left)) {
		out = append(out, name+": it never ran")
	}
	return out
}

// The suite and the table share a lab, so they need the same devices.
func TestTheSuiteHasTheTablesDevices(t *testing.T) {
	sorted := func(p engine.LabPlan) string {
		slices.SortFunc(p.Devices, func(a, b engine.PlanDevice) int { return strings.Compare(a.Name, b.Name) })
		return fmt.Sprintf("%+v", p.Devices)
	}
	if got, want := sorted(engine.PlanEveryDevice(loginsProject(t).Tailnet)), sorted(sshlogins.Plan()); got != want {
		t.Errorf("the suite's devices are\n%s\nand the table's\n%s", got, want)
	}
}

func TestSuiteProblems(t *testing.T) {
	control := &runner.Control{From: "vault", Alive: true, SSHServer: "on"}
	run := &runner.Run{Warnings: []string{"T1234CNTRL is slow"}}
	for name, want := range suiteResults {
		if want == "PASS" {
			run.Tests = append(run.Tests, runner.TestResult{Name: name, Pairs: []runner.PairResult{{Result: runner.Pass}}})
		}
	}
	passes := len(run.Tests)
	run.Tests = append(run.Tests,
		runner.TestResult{Name: "nobody logs in to the vault", Pairs: []runner.PairResult{{Result: runner.Pass, Halves: []runner.HalfResult{{Saw: "blocked", StoppedAt: "network", Control: control}}}}},
		runner.TestResult{Name: "phone can't log in as root", Reason: "no answer from 100.64.0.7", Pairs: []runner.PairResult{{Result: runner.Unknown, Halves: []runner.HalfResult{{Saw: "unknown", Cause: "ssh-may-accept"}}}}},
		runner.TestResult{Name: "alice is held up as ops", Pairs: []runner.PairResult{{Result: runner.Refused, Cause: "engine", Refusals: []suite.Refusal{{Capability: engine.SSHCheck}}}}},
		runner.TestResult{Name: "one more", Pairs: []runner.PairResult{{Result: runner.Unknown, Cause: "route-not-enabled"}}})
	got := suiteProblems(run, suiteResults, func(text string) string { return sshlogins.Clean(text, nil) })
	if want := len(suiteResults) - passes; len(got) != want { // the warning, two that are wrong, and those that never ran
		t.Errorf("%d problems, want %d: %q", len(got), want, got)
	}
	all := strings.Join(got, "\n")
	for _, want := range []string{
		`phone can't log in as root: UNKNOWN, because ssh-may-accept, want "PASS, stopped at ssh, by phone" (no answer from (a tailnet address))`,
		"a warning: (hidden) is slow",
		`one more: UNKNOWN, because route-not-enabled, want ""`,
		"kiosk can't log in as root: it never ran",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, "vault") || strings.Contains(all, "alice is held up") {
		t.Errorf("the vault and the login that's held up are as they should be:\n%s", all)
	}
}
