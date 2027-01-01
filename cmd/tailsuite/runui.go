package main

import (
	"context"
	"fmt"
	"slices"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
	"github.com/bulkhead-labs/tailsuite/internal/ui"
)

// runOnHeld runs the suite on the lab this up holds, for the page
// (decision 0038). It requires the state to name this up's run and that
// run to be alive; it never starts a lab, never runs on one of its own
// and never removes the state.
func runOnHeld(ctx context.Context, dir, runID string, p *project.Project, o suite.Options, low engine.Lowering, planned []suite.Planned, pack *suite.Baseline, progress func(done, total int)) (*runner.Run, error) {
	st, ok, err := readState(dir)
	if err != nil {
		return nil, err
	}
	if !ok || st.Run != runID {
		return nil, fmt.Errorf("the lab this page shows (run %s) is gone; tailsuite down, then tailsuite up, starts a new one", runID)
	}
	alive, err := runAlive(ctx, runID)
	if err != nil {
		return nil, err
	}
	if !alive {
		return nil, fmt.Errorf("the lab this page shows (run %s) is gone; tailsuite down, then tailsuite up, starts a new one", runID)
	}
	e, err := engineFor(o.Engine)
	if err != nil {
		return nil, err
	}
	cfg := runner.Config{
		Engine:   e.Name(),
		Version:  e.Version(),
		Project:  p,
		Options:  o,
		Progress: progress,
		Matrix:   suite.BuildMatrix(p, e.Capabilities(), low, o),
		Baseline: pack,
		Logins:   loginsFor(p, e, low, o, planned),
	}
	plan, err := planFor(e, p.Tailnet)
	if err != nil {
		return nil, err
	}
	return onUpsLab(ctx, dir, st, plan, low, planned, cfg)
}

// runFromPage runs the suite for the page through the CLI's own path,
// saves the results before returning, and rebuilds the view from the
// project the run loaded. The result carries the saved write's version so
// the server can associate the view with it exactly (#99).
func runFromPage(ctx context.Context, dir string, flags suite.Options, labEngine string, on labFunc) (*ui.RunResult, *runner.Run, error) {
	// The page runs on the lab up holds, whose engine is fixed. The
	// profile selects tests, strictness and whether findings fail; the
	// lab's engine wins, as --engine does on the CLI, so an up started with
	// --engine never mismatches the page's profile.
	if labEngine != "" {
		flags.Engine = labEngine
	}
	sr, err := runSuite(ctx, dir, flags, on)
	if err != nil {
		return nil, nil, err
	}
	// A stop or timeout that landed before the save drops the results: a
	// stopped run must never leave results.json behind (decision 0038).
	if ctx.Err() != nil {
		return nil, nil, fmt.Errorf("interrupted: %w", ctx.Err())
	}
	version, err := saveResults(dir, sr.Run)
	if err != nil {
		return nil, sr.Run, fmt.Errorf("saving the results: %w", err)
	}
	v := viewFor(sr.Project, sr.Suite, nil, labEngine)
	return &ui.RunResult{View: &v, SavedVersion: version}, sr.Run, nil
}

// pageRunner is the UI's RunFunc: it logs one line when a page run starts
// and one when it ends (names %q-quoted), and runs on the lab up holds.
func pageRunner(dir, runID, labEngine string, logf func(string, ...any)) ui.RunFunc {
	return func(ctx context.Context, req ui.RunRequest, progress func(done, total int)) (*ui.RunResult, error) {
		name := req.Profile
		if name == "" {
			name = "default"
		}
		label := fmt.Sprintf("profile %q", name)
		if req.Test != "" {
			label += fmt.Sprintf(", test %q", req.Test)
		}
		logf("Starting a page run: %s.\n", label)
		on := func(ctx context.Context, dir string, p *project.Project, o suite.Options, low engine.Lowering, planned []suite.Planned, pack *suite.Baseline) (*runner.Run, error) {
			return runOnHeld(ctx, dir, runID, p, o, low, planned, pack, progress)
		}
		res, r, err := runFromPage(ctx, dir, suite.Options{Profile: req.Profile, Test: req.Test}, labEngine, on)
		if err != nil {
			logf("The page run ended: %s: failed.\n", label)
			return nil, err
		}
		logf("The page run ended: %s: exit %d.\n", label, r.Exit)
		return res, nil
	}
}

// viewFor builds the page's view from a project and its planned suite.
func viewFor(p *project.Project, planned []suite.Planned, err error, labEngine string) ui.View {
	v := ui.NewView(p)
	v.WithSuite(planned, err)
	v.Profiles = profilesFor(p.Lab, labEngine)
	return v
}

// profilesFor lists the profiles lab.yaml defines plus the implicit
// default. One whose engine isn't this lab's is listed but not runnable,
// unless this lab runs an engine no profile names (up --engine override):
// then the page's profiles all run on the lab's engine.
func profilesFor(lab project.Lab, labEngine string) []ui.Profile {
	if labEngine == "" {
		labEngine = headscale.Name
	}
	names := []string{"default"}
	var rest []string
	for name := range lab.Profiles {
		if name != "default" {
			rest = append(rest, name)
		}
	}
	slices.Sort(rest)
	names = append(names, rest...)
	engineOf := func(name string) string {
		e := lab.Profiles[name].Engine
		if e == "" {
			e = headscale.Name
		}
		return e
	}
	matches := false
	for _, name := range names {
		if engineOf(name) == labEngine {
			matches = true
			break
		}
	}
	out := make([]ui.Profile, 0, len(names))
	for _, name := range names {
		e := engineOf(name)
		runnable := e == labEngine
		if !matches {
			runnable = true
			e = labEngine
		}
		out = append(out, ui.Profile{Name: name, Engine: e, Runnable: runnable})
	}
	return out
}
