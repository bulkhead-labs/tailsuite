package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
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
