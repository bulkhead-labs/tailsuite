//go:build ui

package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
	"github.com/bulkhead-labs/tailsuite/internal/templates"
)

// The page shows the run's own sentences (0050), on both templates. The
// projects, the plan and the headline are the real ones; what traffic did is
// filled in, as the integration tests saw it. It needs Docker on Linux:
//
//	go test -tags ui -run TestHeadlineOnThePage ./internal/ui/
func TestHeadlineOnThePage(t *testing.T) {
	dir := t.TempDir()
	writable := func(p string) {
		t.Helper()
		if err := os.MkdirAll(p, 0o777); err != nil { //nolint:gosec // G301: the browser container writes the results as another user
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o777); err != nil { //nolint:gosec // G302: as above
			t.Fatal(err)
		}
	}
	writable(dir)

	// The paths that get through, from the cells the integration tests pin.
	startupOpen := []string{"laptop>server:80", "bobs-laptop>server:80", "server>db:5432"}
	var links []string
	for _, tpl := range []struct {
		name string
		open func(path string) bool
		// failing makes one test fail: the project it takes, and its paths.
		failing     func(files map[string][]byte)
		failingOpen func(path string) bool
	}{
		{
			"startup", func(p string) bool { return slices.Contains(startupOpen, p) },
			nil, func(p string) bool { return p == "laptop>db:5432" || slices.Contains(startupOpen, p) },
		},
		{
			"wide-open", func(string) bool { return true },
			func(files map[string][]byte) { // the deny test its comments offer
				s := string(files["tests/wide-open.yaml"])
				i := strings.LastIndex(s, "\n\n")
				files["tests/wide-open.yaml"] = []byte(s[:i+1] + strings.ReplaceAll(s[i+1:], "\n# ", "\n"))
			}, func(string) bool { return true },
		},
	} {
		out := filepath.Join(dir, tpl.name)
		writable(out)
		p := loadTemplate(t, tpl.name, nil)
		planned, _ := planTemplate(t, p, suite.Options{})
		v := NewView(p)
		v.WithSuite(planned, nil)
		v.Profiles = []Profile{{Name: "default", Engine: "headscale", Runnable: true}}
		noRun := func(context.Context, RunRequest, func(done, total int)) (*RunResult, error) { return nil, nil }
		s, err := Start(Options{View: v, Results: filepath.Join(out, "results.json"), Run: noRun})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		link, _, err := s.NewLink()
		if err != nil {
			t.Fatal(err)
		}
		links = append(links, link)

		for name, run := range map[string]*runner.Run{
			"run":     filledIn(t, p, suite.Options{}, tpl.open),
			"failed":  filledIn(t, loadTemplate(t, tpl.name, tpl.failing), suite.Options{}, tpl.failingOpen),
			"one":     filledIn(t, p, suite.Options{Test: "engineers reach the web tier"}, tpl.open),
			"refused": refused(t, p, suite.Options{}),
		} {
			b, err := json.Marshal(run)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(out, name+".json"), b, 0o644); err != nil { //nolint:gosec // G306: the browser container reads it as another user
				t.Fatal(err)
			}
		}
	}
	inBrowser(t, "headline.py", dir, links...)
}

func pathOf(from, to string, port int) string { return fmt.Sprintf("%s>%s:%d", from, to, port) }

func loadTemplate(t *testing.T, name string, edit func(map[string][]byte)) *project.Project {
	t.Helper()
	files, err := templates.Files(name)
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(files)
	}
	dir := filepath.Join(t.TempDir(), name)
	if err := templates.Write(dir, files); err != nil {
		t.Fatal(err)
	}
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// planTemplate plans a project's tests and paths for headscale: no Docker.
func planTemplate(t *testing.T, p *project.Project, o suite.Options) ([]suite.Planned, *suite.Matrix) {
	t.Helper()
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
	planned, err := suite.Build(p, append(tests, suite.PolicyTests(p.Tailnet.Policy)...), e.Capabilities(), low)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := suite.Select(planned, o); err != nil {
		t.Fatal(err)
	}
	return planned, suite.BuildMatrix(p, e.Capabilities(), low, o)
}

// refused is the run of a project whose tofu/ applies more than tailsuite's
// module, as the CLI makes it.
func refused(t *testing.T, p *project.Project, o suite.Options) *runner.Run {
	t.Helper()
	planned, matrix := planTemplate(t, p, o)
	o.Profile = "default"
	return runner.RefuseAll("headscale", "headscale 0.29.6", o, planned, matrix, nil, nil, "tofu/ applies more than tailsuite's module")
}

// filledIn is a project's run where the paths open says get through, the
// others are closed, and one the plan can't prove closed is REFUSED.
func filledIn(t *testing.T, p *project.Project, o suite.Options, open func(path string) bool) *runner.Run {
	t.Helper()
	run := refused(t, p, o)
	planned, matrix := planTemplate(t, p, o)
	if run.Matrix.Skipped == "" {
		run.Matrix.Summary = &runner.MatrixSummary{}
	}
	for i, c := range matrix.Cells {
		cell := runner.CellResult{From: c.From, To: c.To, Protocol: c.Protocol, Port: c.Port, Probe: c.Probe}
		switch {
		case open(pathOf(c.From, c.To, c.Port)):
			cell.State = runner.CellOpen
			run.Matrix.Summary.Open++
		case len(c.Needs.Refused) > 0:
			cell.State, cell.Cause, cell.Refusals = runner.CellRefused, c.Needs.Cause(), c.Needs.Refusals
			run.Matrix.Summary.Refused++
		default:
			cell.State, cell.Control = runner.CellClosed, &runner.Control{From: c.To, Alive: true}
			run.Matrix.Summary.Closed++
		}
		run.Matrix.Cells[i] = cell
	}
	run.Summary = runner.Summary{}
	for i, pt := range planned {
		tr := &run.Tests[i]
		if pt.Skipped != "" {
			run.Summary.Skipped++
			continue
		}
		tr.Result, tr.Reason, tr.Cause = runner.Unknown, pt.Unknown, pt.Cause
		if pt.Unknown == "" {
			tr.Result = runner.Pass
		}
		for _, pp := range pt.Pairs {
			pr := runner.PairResult{From: pp.From, To: pp.To, Through: pp.Through, Probe: pp.Probe, Result: runner.Pass, Cause: "halves"}
			saw := "blocked"
			if open(pathOf(pp.From, pp.To, pt.Port)) {
				saw = "reached"
			}
			pr.Halves = []runner.HalfResult{{Protocol: "tcp", Saw: saw, Control: &runner.Control{From: pp.To, Alive: true}}}
			switch {
			case len(pp.Needs.Refused) > 0:
				pr.Result, pr.Cause, pr.Refusals, pr.Halves = runner.Refused, pp.Needs.Cause(), pp.Needs.Refusals, nil
			case (saw == "reached") != (pt.Expect == suite.Allow):
				pr.Result = runner.Fail
			}
			// The worst of its pairs.
			if pr.Result == runner.Fail || tr.Result != runner.Fail && pr.Result != runner.Pass {
				tr.Result = pr.Result
			}
			tr.Pairs = append(tr.Pairs, pr)
		}
		switch tr.Result {
		case runner.Pass:
			run.Summary.Pass++
		case runner.Fail:
			run.Summary.Fail++
			run.Exit = 1
		case runner.Refused:
			run.Summary.Refused++
		default:
			run.Summary.Unknown++
		}
	}
	if run.Summary.Fail == 0 {
		run.Exit = 0
	}
	run.Headline = runner.NewHeadline(run.Matrix, p.Tailnet.Policy.AllowAll(), run.Summary.Fail > 0)
	return run
}
