package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

// officeProject is a synthetic project with two LANs behind two routers, whose
// tofu/ has this build's module, or another.
func officeProject(t *testing.T, module []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "..", "internal", "suite", "testdata", "office"))); err != nil {
		t.Fatal(err)
	}
	if module == nil {
		module = tofu.Current().Module
	}
	if err := os.WriteFile(filepath.Join(dir, "tofu", tofu.ModuleFile), module, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A project whose module is an older release's, and whose values have routes,
// can't come up until it's upgraded. That keeps the routes.
func TestUpgradeKeepsRoutes(t *testing.T) {
	old, err := os.ReadFile(filepath.Join("..", "..", "internal", "tofu", "shipped", "v0.2.1", tofu.ModuleFile))
	if err != nil {
		t.Fatal(err)
	}
	dir := officeProject(t, old)
	values := filepath.Join(dir, "tofu", tofu.ValuesFile)
	before, err := os.ReadFile(values)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCmd(t, "up", "--dir", dir); code != exitCouldNotRun || !strings.Contains(errOut, "tofu/tailsuite.tf is v0.2.1's, and it would ignore the routes in tailnet.auto.tfvars: tailsuite upgrade tofu replaces it") {
		t.Errorf("up with an old module and routes: exit %d, %q", code, errOut)
	}
	code, out, errOut := runCmd(t, "upgrade", "tofu", "--dir", dir)
	if code != 0 || !strings.Contains(out, "Replacing the module from release v0.2.1") {
		t.Fatalf("upgrade: exit %d, %q %q", code, out, errOut)
	}
	if after, err := os.ReadFile(values); err != nil || !bytes.Equal(after, before) {
		t.Errorf("upgrade changed the values: %v\n%s", err, after)
	}
	if problems := tofu.CheckProject(filepath.Join(dir, "tofu")); len(problems) > 0 {
		t.Errorf("still refused: %q", problems)
	}
	if code, out, errOut := runCmd(t, "export", "tofu", "--dir", dir, t.TempDir()); code != 0 || !strings.Contains(out, "(5 devices, 2 tagged, 2 with routes)") {
		t.Errorf("export: exit %d, %q %q", code, out, errOut)
	}
}

// What lab.yaml may not use is what the engines do use.
func TestNamesAndAddressesTheLabKeeps(t *testing.T) {
	if project.MarkerAddress+"/32" != engine.MarkerSource || project.ControlName != headscale.ControlName {
		t.Errorf("project has %s and %s; the engines use %s and %s", project.MarkerAddress, project.ControlName, engine.MarkerSource, headscale.ControlName)
	}
}

const (
	notInTheMatrix = "Machines behind routers aren't in the matrix or the baseline yet (#173), and a test of one is REFUSED until the lab can build a LAN (#171)."
	notCompared    = "Paths to machines behind routers aren't compared yet (#173), so a change that opens or closes one isn't seen here."
	noSuchRoute    = "tofu/tailnet.auto.tfvars turns on 10.99.0.0/24 for server, and lab.yaml doesn't say that it advertises exactly that range"
)

// Every command that reads a project with a LAN says what it leaves out, and
// what of its routes doesn't fit together.
func TestCommandsWarnOfLANsAndRoutes(t *testing.T) {
	dir := officeProject(t, nil)
	rewrite(t, filepath.Join(dir, "tofu", tofu.ValuesFile), `server        = { tags = ["tag:prod"] }`, `server        = { tags = ["tag:prod"], routes = ["10.99.0.0/24"] }`)
	var planned []suite.Planned
	sr, err := runSuite(t.Context(), dir, suite.Options{}, func(_ context.Context, _ string, _ *project.Project, _ suite.Options, _ engine.Lowering, p []suite.Planned, _ *suite.Baseline) (*runner.Run, error) {
		planned = p
		return &runner.Run{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(sr.Run.Warnings, "\n"); !strings.Contains(got, notInTheMatrix) || !strings.Contains(got, noSuchRoute) {
		t.Errorf("test warns:\n%s", got)
	}
	// The tests of the LAN are refused, and the rest of the suite runs.
	refused := 0
	for _, pt := range planned {
		for _, pp := range pt.Pairs {
			if (pp.Through != nil) != (len(pp.Needs.Refused) > 0) {
				t.Errorf("%s: %+v", pt.Name, pp)
			}
			if pp.Through != nil {
				refused++
			}
		}
	}
	if len(planned) != 5 || refused != 6 {
		t.Errorf("%d tests, %d pairs refused, want 5 and 6", len(planned), refused)
	}

	// A build with the node agent in it would start a lab and hold it. The
	// Tailscale engine stops before that when it has no credentials.
	t.Setenv("TAILSCALE_OAUTH_CLIENT_ID", "")
	t.Setenv("TAILSCALE_OAUTH_CLIENT_SECRET", "")
	if code, _, errOut := runCmd(t, "up", "--dir", dir, "--engine", "tailscale"); code != exitCouldNotRun || !strings.Contains(errOut, "tailsuite: warning: "+notInTheMatrix+"\n") || !strings.Contains(errOut, noSuchRoute) {
		t.Errorf("up: exit %d, and says:\n%s", code, errOut)
	}
	if code, _, errOut := runCmd(t, "export", "tofu", "--dir", dir, t.TempDir()); code != 0 || !strings.Contains(errOut, noSuchRoute) || strings.Contains(errOut, notInTheMatrix) {
		t.Errorf("export: exit %d, and says:\n%s", code, errOut)
	}
}

// A diff that can't see who reaches a LAN says so to whoever runs it, and in
// its JSON. Its title would otherwise read as no change.
func TestDiffWarnsThatLANsArentCompared(t *testing.T) {
	dir := committedIn(t, func(dir string) {
		if err := os.CopyFS(dir, os.DirFS(officeProject(t, nil))); err != nil {
			t.Fatal(err)
		}
	}, nil)
	// Everyone reaches the printer now.
	rewrite(t, filepath.Join(dir, project.PolicyFile), `"src": ["group:office"], "dst": ["10.20.0.0/24"]`, `"src": ["*"], "dst": ["10.20.0.0/24"]`)
	f := &fakeLabs{t: t}
	code, out, errOut := f.diff(t.Context(), dir, "--base", "HEAD", "--json")
	var d runner.Diff
	if err := json.Unmarshal([]byte(out), &d); err != nil || code != 0 {
		t.Fatalf("exit %d, %v\n%s\n%s", code, err, out, errOut)
	}
	if strings.Count(errOut, "tailsuite: warning: "+notCompared+"\n") != 1 || len(d.Warnings) != 1 || d.Warnings[0] != notCompared {
		t.Errorf("warnings %q\n%s", d.Warnings, errOut)
	}
	if d.Title != "None of the 4 paths checked between devices opens, 0 close, 4 unchanged" {
		t.Errorf("title %q", d.Title)
	}
}
