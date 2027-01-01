package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	tsengine "github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/gitbase"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

func cmdDiff(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return diffWith(ctx, args, stdout, stderr, checkRanges, onDiffsLab)
}

// diffWith is the command, with the two steps that need Docker passed in.
func diffWith(ctx context.Context, args []string, stdout, stderr io.Writer, ranges diffRanges, on diffLab) int {
	fs := flags("diff", stderr)
	dir := fs.String("dir", ".", "the project")
	base := fs.String("base", "", "the git commit to compare with, such as origin/main (required)")
	var f suite.Options
	fs.StringVar(&f.Profile, "profile", "", "the profile in lab.yaml that names the engine (default: default)")
	fs.StringVar(&f.Engine, "engine", "", "the engine, over the profile's")
	asJSON := fs.Bool("json", false, "print the comparison as JSON")
	markdown := fs.String("markdown", "", "also write the comparison as Markdown to this file, for a CI job's page")
	if ok, code := parse(fs, args, 0); !ok {
		return code
	}
	if *base == "" {
		return fail(stderr, errors.New("diff needs --base, the git commit to compare with, such as --base origin/main"))
	}
	d, err := runDiff(ctx, *dir, *base, f, stderr, ranges, on)
	if err != nil {
		return fail(stderr, err)
	}
	if *markdown != "" {
		if err := writeReport(*markdown, func(w io.Writer) error { return runner.WriteDiffMarkdown(w, d) }); err != nil {
			return fail(stderr, fmt.Errorf("--markdown: %w", err))
		}
	}
	write := runner.WriteDiffText
	if *asJSON {
		write = runner.WriteDiffJSON
	}
	// What changed never fails this command (0051). Tests, and baseline
	// findings if the profile says so, fail tailsuite test.
	if err := write(stdout, d); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

// diffVersion is one of the two versions of the project that a diff runs.
type diffVersion struct {
	// name is for a person: the base, origin/main (abc1234), or this version.
	name string
	// dir is where its files are, and owner the user's own project, which
	// both labs belong to, so that up --clean finds the lab a killed run leaves.
	dir     string
	owner   string
	loaded  *project.Project
	engine  engine.Engine
	options suite.Options
	low     engine.Lowering
	matrix  *suite.Matrix
	// logins are tried as the same accounts on both versions, so they're planned once
	// both are loaded.
	logins *suite.Logins
	// refused is why no lab can stand in for this version (0014).
	refused []string
}

// diffLab checks every path of one version, and then its SSH logins, on a lab of its own.
type diffLab func(ctx context.Context, v diffVersion, stderr io.Writer) (*runner.Run, error)

// diffRanges says why this computer can't hold the LANs of a lab.
type diffRanges func(ctx context.Context, plans ...engine.LabPlan) error

// runDiff compares the project in dir, as it is now, with itself at a commit.
// Both versions are checked before the first lab starts, and the base's lab is
// torn down before the second starts. Each warning goes to stderr as soon as
// it's known, so a run that fails later has still given it. Any error is exit
// 3.
func runDiff(ctx context.Context, dir, ref string, flags suite.Options, stderr io.Writer, ranges diffRanges, on diffLab) (_ *runner.Diff, err error) {
	const current = "this version"
	p, o, err := load(dir, flags)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", current, err)
	}
	e, err := engineFor(o.Engine)
	if err != nil {
		return nil, err
	}
	abs, err := projectDir(dir)
	if err != nil {
		return nil, err
	}
	now, err := versionOf(current, abs, abs, p, e, o)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", current, err)
	}

	b, err := gitbase.Read(ctx, dir, ref)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := b.Close(); cerr != nil {
			_, _ = fmt.Fprintf(stderr, "tailsuite: warning: couldn't remove the copy of the base: %v\n", cerr)
		}
	}()
	var warnings []string
	say := func(w string) { _, _ = fmt.Fprintf(stderr, "tailsuite: warning: %s\n", runner.OneLine(w)) }
	warn := func(w string) {
		say(w)
		warnings = append(warnings, w)
	}
	for _, w := range b.Warnings {
		warn(w)
	}
	base, err := baseVersion(b, abs, e, o)
	if err != nil {
		return nil, err
	}
	if w := planLogins(&base, &now); w != "" {
		warn(w)
	}
	if e.Name() == tsengine.Name && (len(base.refused) == 0 || len(now.refused) == 0) {
		if _, err := tailscaleCredentials(); err != nil {
			return nil, err
		}
	}

	var plans []engine.LabPlan
	for _, v := range []diffVersion{base, now} {
		if len(v.refused) == 0 {
			plans = append(plans, planFor(v.engine, v.loaded.Tailnet))
		}
	}
	if err := ranges(ctx, plans...); err != nil {
		return nil, err
	}

	_, _ = fmt.Fprintf(stderr, "Comparing this version with %s, each on a lab of its own.\n", b)
	run := func(v diffVersion) (runner.DiffSide, error) {
		for _, w := range v.loaded.Warnings {
			warn(v.name + ": " + gitNames(b, w))
		}
		r, err := onVersion(ctx, v, stderr, on)
		if err != nil {
			return runner.DiffSide{}, fmt.Errorf("%s: %w", v.name, asGitNames(b, err))
		}
		for _, w := range r.Warnings {
			warn(v.name + ": " + gitNames(b, w))
		}
		return runner.DiffSide{Lab: v.loaded.Lab, Run: r}, nil
	}
	before, err := run(base)
	if err != nil {
		return nil, err
	}
	after, err := run(now)
	if err != nil {
		return nil, err
	}
	d, err := runner.NewDiff(before, after)
	if err != nil {
		return nil, err
	}
	d.Base = runner.DiffBase{Ref: b.Ref, Commit: b.Commit}
	for _, w := range d.Warnings { // the comparison's own
		say(w)
	}
	d.Warnings = append(d.Warnings, warnings...)
	return d, nil
}

// planLogins plans the two versions' SSH logins (0074), both as root, as an ordinary
// account and as each one that either version's policy names, or this version's tests/.
// With a list of its own, a version couldn't be compared on an account that only the
// other one names. The base's tests/ isn't copied from git. An account that it alone
// names is one that neither policy does, and the ordinary account stands for those.
//
// A diff runs no test, so a tests/ that can't be read doesn't stop it. Then it returns
// a warning.
func planLogins(base, now *diffVersion) (warning string) {
	var planned []suite.Planned
	tests, err := suite.ReadDir(now.dir)
	for _, t := range tests {
		planned = append(planned, suite.Planned{Test: t})
	}
	names := slices.Concat(suite.Accounts(base.loaded.Tailnet.Policy, nil), suite.Accounts(now.loaded.Tailnet.Policy, planned))
	tried := false
	for _, v := range []*diffVersion{base, now} {
		v.logins = suite.BuildLogins(v.loaded, v.engine.Capabilities(), v.low, v.options, names)
		tried = tried || v.logins != nil && len(v.logins.Cells) > 0
	}
	if err != nil && tried {
		return fmt.Sprintf("tests/ couldn't be read, so no SSH login is tried as an account that only tests/ names: %v", err)
	}
	return ""
}

// versionOf lowers and plans a loaded version. Of the options only the
// engine and the profile's name count: only, skip and unproven are about
// tests, and none runs here.
func versionOf(name, dir, owner string, p *project.Project, e engine.Engine, o suite.Options) (diffVersion, error) {
	v := diffVersion{name: name, dir: dir, owner: owner, loaded: p, engine: e, options: suite.Options{Profile: o.Profile, Engine: o.Engine}}
	var err error
	if v.low, err = e.Lower(p.Tailnet); err == nil {
		err = v.low.Err()
	}
	if err != nil {
		return diffVersion{}, err
	}
	v.matrix = suite.BuildMatrix(p, e.Capabilities(), v.low, v.options)
	v.refused = tofu.CheckProject(filepath.Join(dir, "tofu"))
	return v, nil
}

// baseVersion loads the base's copy, for the engine the project asks for now:
// on another one, what differs could be the engine's doing. Its errors name
// the files as git does.
func baseVersion(b *gitbase.Base, dir string, e engine.Engine, o suite.Options) (diffVersion, error) {
	p, err := readProject(b.Dir)
	var v diffVersion
	if err == nil {
		v, err = versionOf("the base, "+b.String(), b.Dir, dir, p, e, o)
	}
	if err != nil {
		return diffVersion{}, fmt.Errorf("the base, %s: %w", b, asGitNames(b, err))
	}
	for i := range v.refused {
		v.refused[i] = gitNames(b, v.refused[i])
		if strings.Contains(v.refused[i], tofu.UpgradeCommand) {
			v.refused[i] += ". This is the base's tofu/, so don't run that for it here: it would change this version's"
		}
	}
	return v, nil
}

// gitNames puts git's name for the base's folder, origin/main:net, where a
// message has the copy's, which is gone by the time anyone reads it.
func gitNames(b *gitbase.Base, message string) string {
	return strings.ReplaceAll(message, b.Dir, b.Path())
}

// asGitNames is gitNames for an error, which stays the one it was.
func asGitNames(b *gitbase.Base, err error) error {
	return &renamed{err: err, text: gitNames(b, err.Error())}
}

type renamed struct {
	err  error
	text string
}

func (r *renamed) Error() string { return r.text }
func (r *renamed) Unwrap() error { return r.err }

// onVersion checks one version's paths and SSH logins. When its tofu/ isn't
// tailsuite's module alone, as a release shipped it, no lab can stand in for it, and
// all of them are REFUSED.
func onVersion(ctx context.Context, v diffVersion, stderr io.Writer, on diffLab) (*runner.Run, error) {
	if len(v.refused) > 0 {
		return runner.RefuseAll(v.engine.Name(), v.engine.Version(), v.options, nil, v.matrix, v.logins, nil, refusedTofu(v.refused)), nil
	}
	r, err := on(ctx, v, stderr)
	if ctx.Err() != nil {
		// Interrupted: probes cut short read as failures to connect.
		return nil, fmt.Errorf("interrupted: %w", ctx.Err())
	}
	return r, err
}

// onDiffsLab runs one version's matrix and then its logins, and no test, on a lab of its own. The
// lab up holds is never used: it would need its policy replaced, and it can't
// change a device.
func onDiffsLab(ctx context.Context, v diffVersion, stderr io.Writer) (*runner.Run, error) {
	cfg := runner.Config{Engine: v.engine.Name(), Version: v.engine.Version(), Project: v.loaded, Options: v.options, Matrix: v.matrix,
		MatrixStarts: sayMatrixStarts(stderr, "Checking every device against every declared port"),
		Logins:       v.logins, LoginsStart: sayLoginsStart(stderr)}
	starting := func(run string) string {
		return fmt.Sprintf("Starting a lab for %s (run %s).", v.name, run)
	}
	return onOwnLab(ctx, v.dir, projectID(v.owner), planFor(v.engine, v.loaded.Tailnet), v.low, nil, cfg, starting, stderr)
}
