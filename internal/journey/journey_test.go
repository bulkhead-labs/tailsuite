package journey

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func allPassSteps() []RequiredRun {
	out := make([]RequiredRun, 0, len(RequiredSteps))
	for _, s := range RequiredSteps {
		name := s.Name
		out = append(out, RequiredRun{
			Name: name,
			Run: func(context.Context) (string, json.RawMessage, error) {
				return "ok " + name, json.RawMessage(`{"step":"` + name + `"}`), nil
			},
		})
	}
	return out
}

func noPendingProbe(context.Context, string) (bool, string, error) {
	return false, "", nil
}

func TestRequiredRegistry(t *testing.T) {
	if len(RequiredSteps) != 8 {
		t.Fatalf("required steps = %d, want 8", len(RequiredSteps))
	}
	seen := map[string]bool{}
	for _, s := range RequiredSteps {
		if s.Name == "" || s.Description == "" || seen[s.Name] {
			t.Errorf("bad required step %+v", s)
		}
		seen[s.Name] = true
	}
}

func TestPendingRegistry(t *testing.T) {
	want := map[string]struct {
		issue     int
		milestone string
		command   string
	}{
		"import":                  {36, "M5", "import"},
		"tofu_plan_zero_changes":  {36, "M5", "import"},
		"blast_radius_diff":       {140, "M2", "diff"},
		"deploy_second_headscale": {34, "M6", "deploy"},
		"reimport":                {36, "M5", "import"},
	}
	if len(PendingSteps) != len(want) {
		t.Fatalf("pending steps = %d, want %d", len(PendingSteps), len(want))
	}
	for _, p := range PendingSteps {
		w, ok := want[p.Name]
		if !ok {
			t.Errorf("unexpected pending step %q", p.Name)
			continue
		}
		if p.IssueNumber != w.issue || p.Issue != issueURL(w.issue) || p.Milestone != w.milestone || p.Command != w.command {
			t.Errorf("pending %s = %+v", p.Name, p)
		}
		if p.Description == "" {
			t.Errorf("pending %s has no description", p.Name)
		}
	}
}

func TestExecuteAllPassAndPendingStubs(t *testing.T) {
	rep := Execute(context.Background(), ExecuteOptions{
		Engine: "headscale",
		Steps:  allPassSteps(),
		Probe:  noPendingProbe,
	})
	if !rep.OK {
		t.Fatalf("report not OK: %+v", rep)
	}
	wantLine := "implemented 8/8 PASS; pending 5 SKIPPED (not proven)"
	if rep.SummaryLine != wantLine {
		t.Errorf("summary line = %q, want %q", rep.SummaryLine, wantLine)
	}
	if rep.Summary.Passed != 8 || rep.Summary.Failed != 0 || rep.Summary.Pending != 5 || rep.Summary.PendingListed != 5 {
		t.Errorf("summary = %+v", rep.Summary)
	}
	for _, s := range rep.Steps {
		switch s.Kind {
		case KindRequired:
			if s.Status != StatusPass {
				t.Errorf("required %s = %s (%s)", s.Name, s.Status, s.Error)
			}
		case KindPending:
			if s.Status != StatusSkipped || !s.Unproven || s.Issue == "" || s.IssueNumber == 0 || !strings.Contains(s.Detail, "unproven") {
				t.Errorf("pending %s = %+v", s.Name, s)
			}
		}
	}

	dir := t.TempDir()
	if err := WriteArtifacts(dir, rep); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "summary.txt")); err != nil || strings.TrimSpace(string(b)) != wantLine {
		t.Errorf("summary.txt = %q, %v", b, err)
	}
	jb, err := os.ReadFile(filepath.Join(dir, "junit.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(jb), wantLine) || !strings.Contains(string(jb), "<skipped") {
		t.Errorf("junit lacks summary or skipped cases:\n%s", jb)
	}
	rb, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got Report
	if err := json.Unmarshal(rb, &got); err != nil || !got.OK || got.SummaryLine != wantLine {
		t.Errorf("report.json = %+v, %v", got, err)
	}
}

func TestExecuteFailsWhenRequiredFails(t *testing.T) {
	steps := allPassSteps()
	steps[2].Run = func(context.Context) (string, json.RawMessage, error) {
		return "bad", nil, errors.New("boom")
	}
	rep := Execute(context.Background(), ExecuteOptions{Engine: "headscale", Steps: steps, Probe: noPendingProbe})
	if rep.OK {
		t.Fatal("report OK with a failed required step")
	}
	if rep.Summary.Passed != 7 || rep.Summary.Failed != 1 || rep.SummaryLine != "implemented 7/8 PASS; pending 5 SKIPPED (not proven)" {
		t.Errorf("summary = %+v line %q", rep.Summary, rep.SummaryLine)
	}
	if !strings.Contains(rep.Error, "test_json") || !strings.Contains(rep.Error, "boom") {
		t.Errorf("report error = %q", rep.Error)
	}
}

func TestExecuteFailsWhenPendingCommandAppearsImplemented(t *testing.T) {
	probe := func(_ context.Context, command string) (bool, string, error) {
		if command == "diff" {
			return true, "exited 0", nil
		}
		return false, "", nil
	}
	rep := Execute(context.Background(), ExecuteOptions{Engine: "headscale", Steps: allPassSteps(), Probe: probe})
	if rep.OK {
		t.Fatal("report OK when a pending command exists")
	}
	var found *StepResult
	for i := range rep.Steps {
		if rep.Steps[i].Name == "blast_radius_diff" {
			found = &rep.Steps[i]
		}
	}
	if found == nil || found.Status != StatusFail || found.Unproven || !strings.Contains(found.Error, "promote") || !strings.Contains(found.Error, "tailsuite diff") {
		t.Fatalf("blast_radius_diff = %+v", found)
	}
	if !strings.Contains(rep.SummaryLine, "pending 4/5 SKIPPED") {
		t.Errorf("summary line = %q", rep.SummaryLine)
	}
}

func TestExecuteQuarantineReportsSkippedWithIssue(t *testing.T) {
	q := &Quarantine{Version: 1, Quarantined: []QuarantineEntry{{
		Test: "test_json", Issue: issueURL(36), Added: "2026-12-22",
	}}}
	ran := false
	steps := allPassSteps()
	for i := range steps {
		if steps[i].Name == "test_json" {
			steps[i].Run = func(context.Context) (string, json.RawMessage, error) {
				ran = true
				return "", nil, nil
			}
		}
	}
	rep := Execute(context.Background(), ExecuteOptions{Engine: "headscale", Steps: steps, Quarantine: q, Probe: noPendingProbe})
	if ran {
		t.Error("quarantined step ran")
	}
	if !rep.OK || rep.Summary.Passed != 7 || rep.Summary.Quarantined != 1 {
		t.Errorf("report = %+v", rep.Summary)
	}
	for _, s := range rep.Steps {
		if s.Name == "test_json" {
			if s.Status != StatusSkipped || s.Issue != issueURL(36) || s.IssueNumber != 36 || !strings.Contains(s.Detail, "quarantined") {
				t.Errorf("quarantined step = %+v", s)
			}
		}
	}
	if !strings.Contains(rep.SummaryLine, "1 quarantined SKIPPED (issue recorded)") {
		t.Errorf("summary line = %q", rep.SummaryLine)
	}
}

func TestExecuteRecordsExtraRecordingFailure(t *testing.T) {
	rep := Execute(context.Background(), ExecuteOptions{Engine: "tailscale", Steps: allPassSteps(), Probe: noPendingProbe})
	rep.AddRecordingResult(StatusFail, "first recording needed", errors.New("first recording needed — commit fixture-candidate.json in a PR"))
	if rep.OK || rep.Error == "" {
		t.Errorf("report = %+v", rep)
	}
	var rec *StepResult
	for i := range rep.Steps {
		if rep.Steps[i].Name == "record_fixtures" {
			rec = &rep.Steps[i]
		}
	}
	if rec == nil || rec.Kind != KindRecording || rec.Status != StatusFail {
		t.Errorf("recording result = %+v", rec)
	}
}

func TestWriteJUnitEscapesAndKeepsSkipped(t *testing.T) {
	rep := Execute(context.Background(), ExecuteOptions{Engine: "headscale", Steps: allPassSteps(), Probe: noPendingProbe})
	var b strings.Builder
	if err := WriteJUnit(&b, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), rep.SummaryLine) {
		t.Errorf("JUnit lacks summary line:\n%s", b.String())
	}
}
