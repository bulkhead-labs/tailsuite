//go:build ui

package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// The reachability matrix on the page (#142, decision 0054). The projects,
// the plan and the matrix's shape are the real ones; the cells' traffic is
// filled in as TestTheStartupMatrix pins it. It needs Docker on Linux:
//
//	go test -tags ui -run TestMatrixOnThePage ./internal/ui/
func TestMatrixOnThePage(t *testing.T) {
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
	}{
		{"startup", func(p string) bool { return slices.Contains(startupOpen, p) }},
		{"wide-open", func(string) bool { return true }},
	} {
		out := filepath.Join(dir, tpl.name)
		writable(out)
		ctl := filepath.Join(out, "ctl")
		writable(ctl)
		p := loadTemplate(t, tpl.name, nil)
		planned, _ := planTemplate(t, p, suite.Options{})
		v := NewView(p)
		v.WithSuite(planned, nil)
		v.Profiles = []Profile{{Name: "default", Engine: "headscale", Runnable: true}}
		// The run waits until the page stops it, or fails when the script
		// writes ctl/fail.
		ctlDir := ctl
		runFn := func(ctx context.Context, _ RunRequest, progress func(done, total int)) (*RunResult, error) {
			progress(0, 9)
			tick := time.NewTicker(25 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-tick.C:
				}
				if b, err := os.ReadFile(filepath.Join(ctlDir, "fail")); err == nil { //nolint:gosec // G304: the script's own control file in this test's temp dir
					return nil, errors.New(strings.TrimSpace(string(b)))
				}
			}
		}
		s, err := Start(Options{View: v, Results: filepath.Join(out, "results.json"), Run: runFn})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		// The script writes ctl/close to test the disconnected page.
		go func() {
			tick := time.NewTicker(25 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-t.Context().Done():
					return
				case <-tick.C:
				}
				if _, err := os.Stat(filepath.Join(ctlDir, "close")); err == nil { //nolint:gosec // G304: as above
					_ = s.Close()
					return
				}
			}
		}()
		link, _, err := s.NewLink()
		if err != nil {
			t.Fatal(err)
		}
		// A second server with no results yet shows the page before any run,
		// in progress, stopped and failed before results.
		fresh, err := Start(Options{View: v, Results: filepath.Join(out, "fresh-results.json"), Run: runFn})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = fresh.Close() }()
		freshLink, _, err := fresh.NewLink()
		if err != nil {
			t.Fatal(err)
		}
		links = append(links, link, freshLink)

		runs := map[string]*runner.Run{
			"run":     filledIn(t, p, suite.Options{}, tpl.open),
			"one":     filledIn(t, p, suite.Options{Test: "engineers reach the web tier"}, tpl.open),
			"refused": refused(t, p, suite.Options{}),
		}
		if tpl.name == "startup" {
			runs["run"] = pinnedStartup(t, p, suite.Options{}, tpl.open)
			failingOpen := func(path string) bool { return path == "laptop>db:5432" || tpl.open(path) }
			runs["failed"] = filledIn(t, p, suite.Options{}, failingOpen)
		}
		for name, run := range runs {
			b, err := json.Marshal(run)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(out, name+".json"), b, 0o644); err != nil { //nolint:gosec // G306: the browser container reads it as another user
				t.Fatal(err)
			}
		}
	}
	inBrowser(t, "matrix.py", dir, links...)
}

// pinnedStartup sets each closed cell's control, and each REFUSED cell's
// reason and outcome, to what TestTheStartupMatrix pins on a real lab.
func pinnedStartup(t *testing.T, p *project.Project, o suite.Options, open func(string) bool) *runner.Run {
	t.Helper()
	run := filledIn(t, p, o, open)
	if run.Matrix == nil {
		return run
	}
	controls := map[string]string{
		"laptop>db:5432":     "server",
		"db>server:80":       "bobs-laptop",
		"laptop>server:9000": "server",
		"db>server:9000":     "server",
	}
	for i := range run.Matrix.Cells {
		c := &run.Matrix.Cells[i]
		k := fmt.Sprintf("%s>%s:%d", c.From, c.To, c.Port)
		switch c.State {
		case runner.CellClosed:
			if from, ok := controls[k]; ok {
				c.Control = &runner.Control{From: from, Alive: true, Outcome: &agent.ProbeResult{
					Outcome: agent.Success, Connected: true, Peer: c.To, Connect: agent.Duration(2 * time.Millisecond), Total: agent.Duration(3 * time.Millisecond),
				}}
			}
			if k == "laptop>db:5432" {
				c.Outcome = &agent.ProbeResult{Outcome: agent.Error, Detail: "connect: network is unreachable", Connected: false}
			} else {
				c.Outcome = &agent.ProbeResult{Outcome: agent.Timeout, Connected: false, Total: agent.Duration(3 * time.Second)}
			}
		case runner.CellRefused:
			c.Reason = "blocked, but headscale's copy of the policy leaves out /grants/2 (ip-sets): it names an IP set (ipset:office), which headscale has no section for"
			c.Outcome = &agent.ProbeResult{Outcome: agent.Error, Detail: "connect: network is unreachable", Connected: false}
			if k == "bobs-laptop>server:9000" {
				c.Reason = "dropped, but headscale's copy of the policy leaves out /grants/2 (ip-sets): it names an IP set (ipset:office), which headscale has no section for"
				c.Outcome = &agent.ProbeResult{Outcome: agent.Timeout, Connected: false, Total: agent.Duration(3 * time.Second)}
			}
		}
	}
	return run
}
