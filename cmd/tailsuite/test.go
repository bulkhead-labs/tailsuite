package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/agentbin"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
	tsengine "github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox/docker"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
	"github.com/bulkhead-labs/tailsuite/internal/ui"
)

func cmdTest(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flags("test", stderr)
	dir := fs.String("dir", ".", "the project")
	var f suite.Options
	var only, skip labels
	fs.StringVar(&f.Profile, "profile", "", "the profile in lab.yaml (default: default)")
	fs.StringVar(&f.Engine, "engine", "", "the engine, over the profile's")
	fs.Var(&only, "only", "run only tests and baseline checks with this label (repeatable)")
	fs.Var(&skip, "skip", "skip tests and baseline checks with this label (repeatable; wins over --only)")
	fs.StringVar(&f.Run, "run", "", "run only tests and baseline checks whose name matches this regular expression")
	fs.BoolVar(&f.Strict, "strict", false, "fail on UNKNOWN and REFUSED tests too, and on such baseline checks if the profile says findings: fail")
	asJSON := fs.Bool("json", false, "print the results as JSON")
	junit := fs.String("junit", "", "also write JUnit XML to this file")
	markdown := fs.String("markdown", "", "also write the results as Markdown to this file, for a CI job's page")
	if ok, code := parse(fs, args, 0); !ok {
		return code
	}
	f.Only, f.Skip = only, skip

	sr, err := runSuite(ctx, *dir, f, func(ctx context.Context, dir string, p *project.Project, o suite.Options, low engine.Lowering, planned []suite.Planned, pack *suite.Baseline) (*runner.Run, error) {
		return runOnLab(ctx, dir, p, o, low, planned, pack, stderr)
	})
	if err != nil {
		return fail(stderr, err)
	}
	return report(sr.Run, *dir, *asJSON, *junit, *markdown, stdout, stderr)
}

// suiteRun is one run of the project's suite: the project and planned
// suite it loaded (before selection, for the page's view), and the run.
type suiteRun struct {
	Project *project.Project
	Suite   []suite.Planned // before Select, for the page's view
	Run     *runner.Run
}

// labFunc runs the planned suite on a lab: the one up holds, or one of
// its own.
type labFunc func(ctx context.Context, dir string, p *project.Project, o suite.Options, low engine.Lowering, planned []suite.Planned, pack *suite.Baseline) (*runner.Run, error)

// runSuite is the one path for `tailsuite test` and the page: load, lower,
// plan, check tofu/, then run on the lab the caller chose. Any error is
// exit 3.
func runSuite(ctx context.Context, dir string, flags suite.Options, on labFunc) (suiteRun, error) {
	p, o, err := load(dir, flags)
	if err != nil {
		return suiteRun{}, err
	}
	e, err := engineFor(o.Engine)
	if err != nil {
		return suiteRun{}, err
	}
	low, err := e.Lower(p.Tailnet)
	if err != nil {
		return suiteRun{}, err
	}
	if err := low.Err(); err != nil {
		return suiteRun{}, err
	}
	planned, err := buildSuite(p, e.Capabilities(), low)
	if err != nil {
		return suiteRun{}, err
	}
	before := slices.Clone(planned)
	pack, warnings, err := suite.SelectAll(planned, o)
	if err != nil {
		return suiteRun{}, err
	}
	warnings = slices.Concat(projectWarnings(p, e), warnings, suite.Warnings(planned, p.Lab, o.Engine))
	baseline := suite.BuildBaseline(p, e.Capabilities(), low, planned, pack)
	sr := suiteRun{Project: p, Suite: before}

	// A lab can stand in for production only if tofu/ applies nothing but
	// tailsuite's module (0014, 0032): otherwise nothing here is proven.
	if problems := tofu.CheckProject(filepath.Join(p.Dir, "tofu")); len(problems) > 0 {
		r := runner.RefuseAll(e.Name(), e.Version(), o, planned, suite.BuildMatrix(p, e.Capabilities(), low, o), loginsFor(p, e, low, o, planned), baseline, refusedTofu(problems))
		r.Warnings = append(r.Warnings, warnings...)
		sr.Run = r
		return sr, nil
	}
	r, err := on(ctx, dir, p, o, low, planned, baseline)
	if err != nil {
		return suiteRun{}, err
	}
	if ctx.Err() != nil {
		// Interrupted: probes cut short read as failures to connect.
		return suiteRun{}, fmt.Errorf("interrupted: %w", ctx.Err())
	}
	r.Warnings = append(r.Warnings, warnings...)
	sr.Run = r
	return sr, nil
}

// buildSuite reads and plans the project's suite, before selecting what
// runs. Every problem with the files is an error, before any lab is touched.
func buildSuite(p *project.Project, caps engine.Capabilities, low engine.Lowering) ([]suite.Planned, error) {
	tests, err := suite.ReadDir(p.Dir)
	if err != nil {
		return nil, err
	}
	tests = append(tests, suite.PolicyTests(p.Tailnet.Policy)...)
	return suite.Build(p, tests, caps, low)
}

// plan reads the suite and chooses what runs (0015). Every problem with
// the files or the selection is an error, before any lab is touched.
func plan(p *project.Project, caps engine.Capabilities, low engine.Lowering, o suite.Options) ([]suite.Planned, []string, error) {
	planned, err := buildSuite(p, caps, low)
	if err != nil {
		return nil, nil, err
	}
	_, warnings, err := suite.SelectAll(planned, o)
	if err != nil {
		return nil, nil, err
	}
	return planned, append(warnings, suite.Warnings(planned, p.Lab, o.Engine)...), nil
}

// runOnLab runs on the project's lab if it's up, with the current policy
// applied first; otherwise on a lab of its own, torn down after.
func runOnLab(ctx context.Context, dir string, p *project.Project, o suite.Options, low engine.Lowering, planned []suite.Planned, pack *suite.Baseline, stderr io.Writer) (*runner.Run, error) {
	e, err := engineFor(o.Engine)
	if err != nil {
		return nil, err
	}
	cfg := runner.Config{Engine: e.Name(), Version: e.Version(), Project: p, Options: o,
		Matrix: suite.BuildMatrix(p, e.Capabilities(), low, o), MatrixStarts: sayMatrixStarts(stderr, "The tests are done. Checking every device against every declared port before the results"),
		Baseline: pack, BaselineStarts: sayMatrixStarts(stderr, "Running tailsuite's baseline checks, on its own listeners where lab.yaml declares none"),
		Logins: loginsFor(p, e, low, o, planned), LoginsStart: sayLoginsStart(stderr)}
	plan, err := planFor(e, p.Tailnet)
	if err != nil {
		return nil, err
	}

	st, up, err := readState(dir)
	if err != nil {
		return nil, err
	}
	if up {
		if up, err = runAlive(ctx, st.Run); err != nil {
			return nil, err
		}
		if !up {
			_, _ = fmt.Fprintf(stderr, "The lab that was up (run %s) is gone; starting one for this run.\n", st.Run)
			if err := removeState(dir, st.Run); err != nil {
				return nil, err
			}
		}
	}
	var r *runner.Run
	if up {
		r, err = onUpsLab(ctx, dir, st, plan, low, planned, cfg)
	} else {
		abs, aerr := projectDir(dir)
		if aerr != nil {
			return nil, aerr
		}
		starting := func(run string) string {
			return fmt.Sprintf("No lab is up; starting one for this run (run %s). tailsuite up keeps one running.", run)
		}
		r, err = onOwnLab(ctx, abs, projectID(abs), plan, low, planned, cfg, starting, stderr)
		if err == nil {
			for _, w := range r.Warnings {
				_, _ = fmt.Fprintf(stderr, "tailsuite: warning: %s\n", runner.OneLine(w))
			}
		}
	}
	if err == nil && ctx.Err() != nil {
		// Interrupted: probes cut short read as failures to connect.
		return nil, fmt.Errorf("interrupted: %w", ctx.Err())
	}
	return r, err
}

// sayMatrixStarts tells whoever waits at a terminal why the results aren't
// out yet, after what the caller says is going on. It goes to stderr: stdout
// is the results, often JSON.
func sayMatrixStarts(stderr io.Writer, doing string) func(paths int, limit time.Duration) {
	return func(paths int, limit time.Duration) {
		_, _ = fmt.Fprintf(stderr, "%s: %d paths, %s at most.\n", doing, paths, limit)
	}
}

// sayLoginsStart is sayMatrixStarts for the SSH logins.
func sayLoginsStart(stderr io.Writer) func(logins int, limit time.Duration) {
	return func(logins int, limit time.Duration) {
		_, _ = fmt.Fprintf(stderr, "Trying SSH logins: %d in all, %s at most.\n", logins, limit)
	}
}

// loginsFor plans the table of SSH logins: as root, as an ordinary account, and as
// each login that the policy or a test names, tests that this run skips included.
func loginsFor(p *project.Project, e engine.Engine, low engine.Lowering, o suite.Options, planned []suite.Planned) *suite.Logins {
	return suite.BuildLogins(p, e.Capabilities(), low, o, suite.Accounts(p.Tailnet.Policy, planned))
}

// onUpsLab runs on the lab `up` started, after checking it's still what
// this project and this build would start, and applying the current
// policy. A result is only true of the lab it was read on.
func onUpsLab(ctx context.Context, dir string, st labState, plan engine.LabPlan, low engine.Lowering, planned []suite.Planned, cfg runner.Config) (*runner.Run, error) {
	again := "; tailsuite down, then tailsuite up, starts a lab that matches"
	abs, err := projectDir(dir)
	if err != nil {
		return nil, err
	}
	switch {
	case st.Dir != abs:
		return nil, fmt.Errorf("%s holds the lab state of %s (run %s): if this folder is a copy, delete %s; if the project moved, tailsuite down --run %s and up again", stateDir, st.Dir, st.Run, statePath(dir), st.Run)
	case st.Engine != cfg.Options.Engine:
		return nil, fmt.Errorf("the lab that's up (run %s) runs %s, and this run asks for %s%s, or choose --engine %s", st.Run, st.Engine, cfg.Options.Engine, again, st.Engine)
	case !samePlan(plan.Devices, st.Devices), !sameLANs(plan.LANs, st.LANs):
		return nil, fmt.Errorf("lab.yaml or tailnet.auto.tfvars changed a device or a LAN since the lab came up (run %s): a node keeps the user, tags, SSH server and advertised routes it joined with, and a LAN its machines%s", st.Run, again)
	}
	if plan, err = onItsBlock(plan, cfg.Project, st.Internet); err != nil {
		return nil, fmt.Errorf("the lab that's up (run %s) %w%s", st.Run, err, again)
	}
	// Checked before the lab is touched: a Tailscale lab's credentials are never on
	// disk, so a later test can't apply a new policy, nor turn a route on or off,
	// and must refuse either (decisions 0043, 0070).
	switch {
	case cfg.Engine != tsengine.Name:
	case st.Marker == 0 || st.Policy == "" || st.Policy != policyHash(low.Policy):
		return nil, fmt.Errorf("the lab that's up (run %s) was started with another policy; its credentials aren't on disk, so tailsuite can't apply the new one%s", st.Run, again)
	case !sameRoutesOn(plan.Devices, st.Devices):
		return nil, fmt.Errorf("the lab that's up (run %s) was started with other routes on; its credentials aren't on disk, so tailsuite can't turn on what tofu/ lists now%s", st.Run, again)
	}
	sb, err := docker.Attach(ctx, st.Run)
	if err != nil {
		return nil, fmt.Errorf("%w%s", err, again)
	}
	defer func() { _ = sb.Close() }()
	agent, err := agentbin.For(sb.Arch())
	if err != nil {
		return nil, err
	}
	if b := buildOf(agent); !reflect.DeepEqual(b, st.Build) {
		return nil, fmt.Errorf("the lab that's up (run %s) was started by another tailsuite build (%s, agent %.12s), and this is %s, agent %.12s%s", st.Run, st.Build.Tailsuite, st.Build.Agent, b.Tailsuite, b.Agent, again)
	}
	if cfg.Engine == tsengine.Name {
		lab, err := attachLab(ctx, sb, cfg.Engine, sb.Nodes(), plan, st)
		if err != nil {
			return nil, fmt.Errorf("%w%s", err, again)
		}
		holds, ok := lab.(interface {
			StillHolds(context.Context) error
		})
		if !ok {
			return nil, fmt.Errorf("engine %s can't check its lab's policy%s", cfg.Engine, again)
		}
		if err := holds.StillHolds(ctx); err != nil {
			return nil, fmt.Errorf("the lab that's up (run %s) no longer holds its policy: %w%s", st.Run, err, again)
		}
		cfg.Sandbox, cfg.Lab, cfg.Holds = sb, lab, holds.StillHolds
		return runner.Execute(ctx, cfg, planned)
	}
	lab, err := attachLab(ctx, sb, cfg.Engine, sb.Nodes(), plan, st)
	if err != nil {
		return nil, fmt.Errorf("%w%s", err, again)
	}
	hl, ok := lab.(interface {
		Apply(context.Context, []byte) ([]byte, error)
		StillHolds(context.Context) error
	})
	if !ok {
		return nil, fmt.Errorf("engine %s can't reopen a lab%s", cfg.Engine, again)
	}
	// The policy may have changed since up, and so may the routes that tofu/ turns
	// on: apply them, and wait for every node to hold them, before any probe (0016).
	if _, err := hl.Apply(ctx, low.Policy); err != nil {
		return nil, fmt.Errorf("applying the policy to the lab: %w", err)
	}
	// Another process may apply its own policy while this one probes: the
	// run asks after its tests, and around each phase that follows them.
	cfg.Sandbox, cfg.Lab, cfg.Holds = sb, lab, hl.StillHolds
	return runner.Execute(ctx, cfg, planned)
}

// onOwnLab starts a lab for this run alone, and always tears it down. A
// teardown that fails after the run doesn't change what was proven; it's
// in the run's warnings, with what removes the rest, for the caller to say.
// abs is the folder with the project's files, project the ID its lab is
// labelled with, and starting what to say once the run has an ID.
func onOwnLab(ctx context.Context, abs, project string, plan engine.LabPlan, low engine.Lowering, planned []suite.Planned, cfg runner.Config, starting func(run string) string, stderr io.Writer) (*runner.Run, error) {
	e, err := engineFor(cfg.Engine)
	if err != nil {
		return nil, err
	}
	var org tsengine.OAuthClient
	if cfg.Engine == tsengine.Name {
		if org, err = tailscaleCredentials(); err != nil {
			return nil, err
		}
	}
	plan, err = freeBlock(ctx, plan)
	if err != nil {
		return nil, err
	}
	sb, agent, err := newSandbox(ctx, project)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sb.Close() }()
	warnHostGateway(gatewayWarning(sb, plan), stderr)
	_, _ = fmt.Fprintln(stderr, starting(sb.RunID()))
	var r *runner.Run
	err = sandbox.Run(ctx, sb, func(ctx context.Context) error {
		lab, err := startLab(ctx, e, startConfig{sandbox: sb, agent: agent, projectDir: abs, tofu: "tofu", org: org}, plan, low)
		if err != nil {
			return fmt.Errorf("the lab didn't start: %w", err)
		}
		cfg.Sandbox, cfg.Lab = sb, lab
		r, err = runner.Execute(ctx, cfg, planned)
		if cfg.Engine == tsengine.Name {
			// Deleting the throwaway tailnet needs the credentials that
			// only this process holds; tear the engine's lab down too.
			tctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sandbox.TeardownTimeout)
			terr := lab.Teardown(tctx)
			cancel()
			if terr != nil {
				err = errors.Join(err, fmt.Errorf("tearing down run %s: %w", sb.RunID(), terr))
			}
		}
		return err
	})
	if err != nil && r != nil && ctx.Err() == nil {
		r.Warnings = append(r.Warnings, fmt.Sprintf("tearing down run %s: %v; %s", sb.RunID(), err, leftoverHint(cfg.Engine, sb.RunID(), true)))
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// report writes the run, and returns its exit code. A result that can't
// be written is exit 3: nobody saw it.
func report(r *runner.Run, dir string, asJSON bool, junit, markdown string, stdout, stderr io.Writer) int {
	// The files first: if one can't be written the exit is 3, and the results
	// printed below say so.
	var fileErrs error
	for _, f := range []struct {
		flag, path string
		write      func(io.Writer, *runner.Run) error
	}{{"--junit", junit, runner.WriteJUnit}, {"--markdown", markdown, runner.WriteMarkdown}} {
		if f.path == "" {
			continue
		}
		if err := writeReport(f.path, func(w io.Writer) error { return f.write(w, r) }); err != nil {
			err = fmt.Errorf("%s: %w", f.flag, err)
			fileErrs = errors.Join(fileErrs, err)
			r.Exit = exitCouldNotRun
			r.Warnings = append(r.Warnings, err.Error())
		}
	}
	write := runner.WriteText
	if asJSON {
		write = runner.WriteJSON
	}
	writeErr := write(stdout, r)
	// The last results, for the UI (#11). Losing them loses no result.
	if _, err := saveResults(dir, r); err != nil {
		_, _ = fmt.Fprintf(stderr, "tailsuite: warning: couldn't save the results in %s: %v\n", stateDir, err)
	}
	if err := errors.Join(fileErrs, writeErr); err != nil {
		return fail(stderr, err)
	}
	return r.Exit
}

// writeReport writes a report to a file, once it's whole.
func writeReport(path string, write func(io.Writer) error) error {
	var b bytes.Buffer
	if err := write(&b); err != nil {
		return err
	}
	return os.WriteFile(path, b.Bytes(), 0o644) //nolint:gosec // G306: a report for CI to read
}

// saveResults writes the last run's JSON for the UI (#11), through a temp
// file and a rename so a reader never sees half of it. It returns the
// version naming that write, for the page's view association (#99).
func saveResults(dir string, r *runner.Run) (string, error) {
	var b bytes.Buffer
	if err := runner.WriteJSON(&b, r); err != nil {
		return "", err
	}
	state := filepath.Join(dir, stateDir)
	if err := os.MkdirAll(state, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(state, "results-*.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer func() {
		if tmp != "" {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(b.Bytes()); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	// Stat the temp inode before the rename: rename keeps its mtime and
	// size, and a reader that later overwrites results.json must not
	// change the version returned for this write.
	fi, err := os.Stat(tmp)
	if err != nil {
		return "", err
	}
	version := ui.ResultsVersion(fi.ModTime(), b.Bytes())
	if err := os.Rename(tmp, filepath.Join(state, "results.json")); err != nil {
		return "", err
	}
	tmp = ""
	return version, nil
}
