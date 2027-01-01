package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

// Why tofu/ can't be used is the run's own reason, whichever it is. The page shows it
// as it is, and internal/ui/testdata/matrix.py has these same words (#157).
func TestWhyTofuIsRefused(t *testing.T) {
	const why = "a lab can't stand in for production: tofu/ must apply only tailsuite's module (decision 0032), and "
	old, err := os.ReadFile(filepath.Join("..", "..", "internal", "tofu", "shipped", "v0.2.1", tofu.ModuleFile))
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile(filepath.Join("..", "..", "internal", "ui", "testdata", "matrix.py"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), `"`+why+`"`) {
		t.Errorf("the page's test doesn't have %q", why)
	}
	write := func(name, body string) func(tofuDir string) error {
		return func(tofuDir string) error { return os.WriteFile(filepath.Join(tofuDir, name), []byte(body), 0o600) }
	}
	for problem, spoil := range map[string]func(tofuDir string) error{
		"tofu/extra.tf:1: a resource block applies something beside tailsuite.tf, so the lab would differ from production":                     write("extra.tf", `resource "tailscale_dns_nameservers" "x" { nameservers = ["192.0.2.1"] }`),
		"tofu/tailsuite.tf is missing: tailsuite upgrade tofu writes it":                                                                       func(tofuDir string) error { return os.Remove(filepath.Join(tofuDir, tofu.ModuleFile)) },
		"tofu/tailsuite.tf isn't one a tailsuite release shipped (edited?): tailsuite upgrade tofu replaces it, and keeps tailnet.auto.tfvars": write(tofu.ModuleFile, string(tofu.Current().Module)+"# mine\n"),
		"tofu/tailsuite.tf is v0.2.1's, and it would ignore the routes in tailnet.auto.tfvars: tailsuite upgrade tofu replaces it":             write(tofu.ModuleFile, string(old)),
	} {
		if !strings.Contains(string(page), `"`+problem+`"`) {
			t.Errorf("the page's test doesn't have %q", problem)
		}
		dir := officeProject(t, nil)
		if err := spoil(filepath.Join(dir, "tofu")); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runCmd(t, "test", "--dir", dir, "--json")
		var r runner.Run
		if err := json.Unmarshal([]byte(out), &r); err != nil || code != 2 || len(r.Tests) == 0 || r.Matrix == nil || len(r.Matrix.Cells) == 0 {
			t.Fatalf("%s: exit %d, %v\n%s", problem, code, err, errOut)
		}
		for _, tr := range r.Tests {
			if tr.Result != runner.Refused || tr.Cause != "tofu" || tr.Reason != why+problem {
				t.Errorf("%s: %s, %s, %q, want %q", tr.Name, tr.Result, tr.Cause, tr.Reason, why+problem)
			}
		}
		for _, c := range r.Matrix.Cells {
			if c.State != runner.CellRefused || c.Cause != "tofu" || c.Reason != why+problem {
				t.Errorf("%s to %s: %s, %s, %q, want %q", c.From, c.To, c.State, c.Cause, c.Reason, why+problem)
			}
		}
	}
}
