package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

// A route that an approver may turn on in production and tofu/ doesn't list is said
// by every command that reads the project (#44): up and test before their lab starts,
// diff before that version's. It changes no result.
func TestCommandsWarnOfApprovedRoutes(t *testing.T) {
	const approved = "policy.hujson, line 6: autoApprovers.routes has tag:router for 10.0.0.0/8, so Tailscale may turn on office-router's 10.20.0.0/24 without anyone approving it, and tofu/tailnet.auto.tfvars doesn't list 10.20.0.0/24 for office-router."
	unlist := func(dir string) {
		rewrite(t, filepath.Join(dir, "tofu", tofu.ValuesFile), `["tag:router"], routes = ["10.20.0.0/24"]`, `["tag:router"]`)
	}
	listed, dir, nobody := officeProject(t, nil), officeProject(t, nil), officeProject(t, nil)
	unlist(dir)
	unlist(nobody)
	rewrite(t, filepath.Join(nobody, project.PolicyFile), `{ "10.0.0.0/8": ["tag:router"] }`, `{ "10.0.0.0/8": [] }`)

	for _, name := range []string{headscale.Name, tailscale.Name} {
		run := func(dir string) (int, []suite.Planned) {
			var planned []suite.Planned
			sr, err := runSuite(t.Context(), dir, suite.Options{Engine: name}, func(_ context.Context, _ string, _ *project.Project, _ suite.Options, _ engine.Lowering, p []suite.Planned, _ *suite.Baseline) (*runner.Run, error) {
				planned = p
				return &runner.Run{}, nil
			})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return strings.Count(strings.Join(sr.Run.Warnings, "\n"), approved), planned
		}
		if n, _ := run(listed); n != 0 {
			t.Errorf("%s warns of a route that's listed", name)
		}
		n, with := run(dir)
		if n != 1 {
			t.Errorf("%s: the results have the warning %d times, want once", name, n)
		}
		n, without := run(nobody)
		if n != 0 {
			t.Errorf("%s warns with no approver", name)
		}
		// The reason that the route isn't on speaks of approvers, as it did before.
		for _, pt := range with {
			for i := range pt.Pairs {
				pt.Pairs[i].NoRoute, _, _ = strings.Cut(pt.Pairs[i].NoRoute, ". The policy's autoApprovers")
			}
		}
		if !reflect.DeepEqual(with, without) {
			t.Errorf("%s: the approver changed the tests:\n%+v\n%+v", name, with, without)
		}
	}

	// A build with the node agent in it would start a lab. The Tailscale engine stops
	// before that when it has no credentials, and the warning has been said by then.
	t.Setenv("TAILSCALE_OAUTH_CLIENT_ID", "")
	t.Setenv("TAILSCALE_OAUTH_CLIENT_SECRET", "")
	for _, command := range []string{"up", "test"} {
		if code, _, errOut := runCmd(t, command, "--dir", dir, "--engine", tailscale.Name); code != exitCouldNotRun || strings.Count(errOut, "tailsuite: warning: "+approved) != 1 {
			t.Errorf("%s: exit %d, and says:\n%s", command, code, errOut)
		}
	}
	if code, _, errOut := runCmd(t, "export", "tofu", "--dir", dir, t.TempDir()); code != 0 || strings.Count(errOut, "tailsuite: warning: "+approved) != 1 {
		t.Errorf("export: exit %d, and says:\n%s", code, errOut)
	}

	base := committedIn(t, func(dir string) {
		if err := os.CopyFS(dir, os.DirFS(listed)); err != nil {
			t.Fatal(err)
		}
	}, nil)
	unlist(base)
	f := &fakeLabs{t: t}
	code, out, errOut := f.diff(t.Context(), base, "--base", "HEAD", "--json")
	var d runner.Diff
	if err := json.Unmarshal([]byte(out), &d); err != nil || code != 0 {
		t.Fatalf("diff: exit %d, %v\n%s\n%s", code, err, out, errOut)
	}
	said := slices.DeleteFunc(slices.Clone(d.Warnings), func(w string) bool { return !strings.Contains(w, approved) })
	if len(said) != 1 || !strings.HasPrefix(said[0], "this version: "+approved) || strings.Count(errOut, approved) != 1 {
		t.Errorf("diff warns %q, want it of this version alone\n%s", d.Warnings, errOut)
	}
}
