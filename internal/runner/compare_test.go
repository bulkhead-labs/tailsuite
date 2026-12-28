package runner

import (
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

func sampleCompareRun() *Run {
	run := &Run{
		Engine:   "headscale",
		Version:  "headscale 0.29.6",
		Profile:  "default",
		Strict:   false,
		Warnings: []string{"second warning", "first warning"},
		Summary:  Summary{Pass: 1, Unknown: 1, Refused: 1, Skipped: 1},
		Matrix:   startupMatrix(),
		Exit:     0,
		Tests: []TestResult{
			{
				Name: "allow", Result: Pass, Cause: "halves",
				Reason: "runner prose", Source: "tests/a.yaml", Where: "a.yaml:1", Labels: []string{"smoke"}, Expect: "allow", Port: 80,
				Pairs: []PairResult{
					{
						From: "laptop", To: "server", Probe: "tcp", Result: Pass, Cause: "halves",
						Reason: "pair prose",
						Halves: []HalfResult{{
							Protocol: "tcp", Saw: "reached",
							Outcome: &agent.ProbeResult{Outcome: agent.Success, Connected: true, Peer: "server"},
							Control: &Control{From: "server", Alive: true},
						}},
					},
					{From: "laptop", To: "db", Probe: "tcp", Result: Pass, Cause: "halves"},
				},
			},
			{
				Name: "refused", Result: Refused, Cause: "engine",
				Pairs: []PairResult{{
					From: "laptop", To: "db", Probe: "tcp", Result: Refused, Cause: "engine",
					Refusals: []suite.Refusal{
						{Engine: "headscale", Capability: engine.IPSets, Rule: "/grants/2"},
						{Engine: "headscale", Capability: engine.Posture, Rule: "/grants/3", Change: "leaves out"},
					},
				}},
			},
			{Name: "unknown", Result: Unknown, Cause: "no-probe", Identity: "no-device", Side: "from"},
			{
				Name: "skipped", Skipped: "slow", SkippedBy: &suite.Skip{Flag: "skip", Value: "slow"},
				Comment: "my comment", From: "laptop", To: "db",
			},
		},
	}
	run.sumUp()
	return run
}

func TestCompareIdenticalAndReordered(t *testing.T) {
	if diffs := Compare(sampleCompareRun(), sampleCompareRun()); diffs != nil {
		t.Errorf("identical runs differ: %q", diffs)
	}
	a := sampleCompareRun()
	if diffs := Compare(a, a); diffs != nil {
		t.Errorf("a run differs from itself: %q", diffs)
	}
	if diffs := Compare(nil, nil); diffs != nil {
		t.Errorf("two nil runs differ: %q", diffs)
	}

	// Tests, pairs, warnings and refusals in another order still agree.
	b := sampleCompareRun()
	b.Warnings = []string{"first warning", "second warning"}
	b.Tests[0], b.Tests[1], b.Tests[2], b.Tests[3] = b.Tests[3], b.Tests[2], b.Tests[1], b.Tests[0]
	for i := range b.Tests {
		if b.Tests[i].Name == "allow" {
			b.Tests[i].Pairs[0], b.Tests[i].Pairs[1] = b.Tests[i].Pairs[1], b.Tests[i].Pairs[0]
		}
		if b.Tests[i].Name == "refused" {
			r := b.Tests[i].Pairs[0].Refusals
			b.Tests[i].Pairs[0].Refusals = []suite.Refusal{r[1], r[0]}
		}
	}
	slices.Reverse(b.Matrix.Cells)
	if diffs := Compare(a, b); diffs != nil {
		t.Errorf("reordered runs differ: %q", diffs)
	}

	// Prose, probe outcomes/controls, half detail and display fields explain a
	// verdict or vary between labs; they aren't the structured result.
	c := sampleCompareRun()
	c.Tests[0].Reason = "different prose"
	c.Tests[0].Source = "tests/other.yaml"
	c.Tests[0].Where = "other.yaml:9"
	c.Tests[0].Labels = []string{"other"}
	c.Tests[0].Expect = "deny"
	c.Tests[0].Port = 443
	c.Tests[0].Pairs[0].Reason = "different pair prose"
	c.Tests[0].Pairs[0].Halves[0].Protocol = "udp"
	c.Tests[0].Pairs[0].Halves = nil
	c.Tests[0].Pairs[0].Halves = []HalfResult{{
		Protocol: "tcp", Saw: "unknown", Cause: "other-node",
		Outcome: &agent.ProbeResult{Outcome: agent.Refused},
		Control: &Control{From: "laptop", Alive: false},
	}}
	c.Tests[2].Identity = "other"
	c.Tests[2].Side = "to"
	c.Tests[3].Comment = "another comment"
	c.Matrix.Cells[1].Outcome = &agent.ProbeResult{Outcome: agent.Timeout}
	c.Matrix.Cells[1].Control = &Control{From: "db", Alive: true}
	c.Matrix.Cells[0].Reason = "different cell prose"
	if diffs := Compare(a, c); diffs != nil {
		t.Errorf("ignored fields changed the comparison: %q", diffs)
	}
}

// One port over TCP and over UDP is two paths. A run where they changed
// places has the same counts, and isn't the same result.
func TestCompareKeepsProtocolsApart(t *testing.T) {
	run := func(tcp, udp CellState) *Run {
		r := &Run{Matrix: &Matrix{Cells: []CellResult{
			{From: "laptop", To: "dns", Protocol: "tcp", Port: 53, Probe: "tcp", State: tcp},
			{From: "laptop", To: "dns", Protocol: "udp", Port: 53, Probe: "udp", State: udp},
		}}}
		r.Matrix.count()
		r.sumUp()
		return r
	}
	a, b := run(CellClosed, CellOpen), run(CellOpen, CellClosed)
	if diffs := Compare(a, a); diffs != nil {
		t.Errorf("a run and itself: %q", diffs)
	}
	want := []string{
		"matrix cell (laptop -> dns:53/tcp) state: closed != open",
		"matrix cell (laptop -> dns:53/udp) state: open != closed",
	}
	if diffs := Compare(a, b); !slices.Equal(diffs, want) {
		t.Errorf("swapped: %q, want %q", diffs, want)
	}
}

func TestCompareReportsEachStructuredChange(t *testing.T) {
	if diffs := Compare(nil, sampleCompareRun()); len(diffs) == 0 {
		t.Error("nil vs a run reported no difference")
	}
	mutations := []struct {
		name   string
		mutate func(*Run)
		want   string
	}{
		{"engine", func(r *Run) { r.Engine = "tailscale" }, "engine"},
		{"version", func(r *Run) { r.Version = "headscale 0.30.0" }, "version"},
		{"profile", func(r *Run) { r.Profile = "pr" }, "profile"},
		{"strict", func(r *Run) { r.Strict = true }, "strict"},
		{"warning changed", func(r *Run) { r.Warnings[0] = "another warning" }, "warnings"},
		{"warning added", func(r *Run) { r.Warnings = append(r.Warnings, "extra") }, "warnings"},
		{"warning removed", func(r *Run) { r.Warnings = r.Warnings[:1] }, "warnings"},
		{"summary pass", func(r *Run) { r.Summary.Pass = 2 }, "summary.pass"},
		{"summary fail", func(r *Run) { r.Summary.Fail = 1 }, "summary.fail"},
		{"summary unknown", func(r *Run) { r.Summary.Unknown = 2 }, "summary.unknown"},
		{"summary refused", func(r *Run) { r.Summary.Refused = 2 }, "summary.refused"},
		{"summary skipped", func(r *Run) { r.Summary.Skipped = 2 }, "summary.skipped"},
		{"exit", func(r *Run) { r.Exit = 1 }, "exit"},
		{"test missing", func(r *Run) { r.Tests = r.Tests[:3] }, `test "skipped"`},
		{"test extra", func(r *Run) { r.Tests = append(r.Tests, TestResult{Name: "extra"}) }, `test "extra"`},
		{"test result", func(r *Run) { r.Tests[0].Result = Unknown }, `test "allow" result`},
		{"test cause", func(r *Run) { r.Tests[2].Cause = "moved" }, `test "unknown" cause`},
		{"test skipped", func(r *Run) { r.Tests[3].Skipped = "other" }, `test "skipped" skipped`},
		{"test skipped by flag", func(r *Run) { r.Tests[3].SkippedBy.Flag = "only" }, `test "skipped" skipped`},
		{"test skipped by value", func(r *Run) { r.Tests[3].SkippedBy.Value = "fast" }, `test "skipped" skipped`},
		{"test skipped by nil", func(r *Run) { r.Tests[3].SkippedBy = nil }, `test "skipped" skipped`},
		{"pair missing", func(r *Run) { r.Tests[0].Pairs = r.Tests[0].Pairs[:1] }, `pair (laptop -> db, tcp)`},
		{"pair extra", func(r *Run) {
			r.Tests[0].Pairs = append(r.Tests[0].Pairs, PairResult{From: "server", To: "db", Probe: "tcp", Result: Pass})
		}, `pair (server -> db, tcp)`},
		{"pair result", func(r *Run) { r.Tests[0].Pairs[0].Result = Fail }, `pair (laptop -> server, tcp) result`},
		{"pair cause", func(r *Run) { r.Tests[0].Pairs[0].Cause = "halves" + "-other" }, `pair (laptop -> server, tcp) cause`},
		{"refusal engine", func(r *Run) { r.Tests[1].Pairs[0].Refusals[0].Engine = "tailscale" }, "refusals"},
		{"refusal capability", func(r *Run) { r.Tests[1].Pairs[0].Refusals[0].Capability = engine.Posture }, "refusals"},
		{"refusal rule", func(r *Run) { r.Tests[1].Pairs[0].Refusals[0].Rule = "/grants/9" }, "refusals"},
		{"refusal change", func(r *Run) { r.Tests[1].Pairs[0].Refusals[1].Change = "" }, "refusals"},
		{"refusal added", func(r *Run) {
			r.Tests[1].Pairs[0].Refusals = append(r.Tests[1].Pairs[0].Refusals, suite.Refusal{Engine: "headscale", Capability: engine.UsersGroups})
		}, "refusals"},
		{"matrix missing", func(r *Run) { r.Matrix = nil }, "matrix is only in the first run"},
		{"matrix skipped", func(r *Run) { r.Matrix = skippedMatrix() }, `matrix skipped: "" != "--run web" (by run "web")`},
		{"cell missing", func(r *Run) { r.Matrix.Cells = r.Matrix.Cells[:8] }, "matrix cell (laptop -> server:9000/tcp) is only in the first run"},
		{"cell twice", func(r *Run) { r.Matrix.Cells = append(r.Matrix.Cells, r.Matrix.Cells[8]) }, "matrix cell (laptop -> server:9000/tcp) is twice"},
		{"cell port", func(r *Run) { r.Matrix.Cells[1].Port = 5433 }, "matrix cell (laptop -> db:5433/tcp) is only in the second run"},
		{"cell protocol", func(r *Run) { r.Matrix.Cells[1].Protocol = "udp" }, "matrix cell (laptop -> db:5432/udp) is only in the second run"},
		{"cell state", func(r *Run) { r.Matrix.Cells[1].State = CellOpen }, "matrix cell (laptop -> db:5432/tcp) state: closed != open"},
		{"cell cause", func(r *Run) { r.Matrix.Cells[0].Cause = "tofu" }, "matrix cell (bobs-laptop -> db:5432/tcp) cause"},
		{"cell refusals", func(r *Run) { r.Matrix.Cells[0].Refusals = nil }, "matrix cell (bobs-laptop -> db:5432/tcp) refusals"},
		{"headline missing", func(r *Run) { r.Headline = nil }, "headline is only in the first run"},
		{"headline title", func(r *Run) { r.Headline.Title = "All 9 paths checked are open." }, "headline title"},
		{"headline detail", func(r *Run) { r.Headline.Detail = "4 devices." }, "headline detail"},
		{"headline policy", func(r *Run) { r.Headline.Policy = "This policy is allow-all." }, "headline policy"},
		{"headline leads", func(r *Run) { r.Headline.Leads = false }, "headline leads"},
		{"headline admin ports", func(r *Run) { r.Headline.AdminPorts[0].Open = 2 }, "headline admin ports"},
		{"headline allow-all", func(r *Run) { r.Headline.AllowAll.State = policy.AllowAllFound }, "headline allow-all"},
		{"refusal removed", func(r *Run) { r.Tests[1].Pairs[0].Refusals = r.Tests[1].Pairs[0].Refusals[:1] }, "refusals"},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			a, b := sampleCompareRun(), sampleCompareRun()
			tc.mutate(b)
			diffs := Compare(a, b)
			if len(diffs) == 0 {
				t.Fatalf("no difference reported")
			}
			if want := tc.want; !strings.Contains(strings.Join(diffs, "\n"), want) {
				t.Errorf("diffs %q don't contain %q", diffs, want)
			}
			// The comparison is symmetric.
			back := Compare(b, a)
			if len(back) != len(diffs) {
				t.Errorf("reverse difference count = %d, want %d (%q vs %q)", len(back), len(diffs), diffs, back)
			}
		})
	}
}
