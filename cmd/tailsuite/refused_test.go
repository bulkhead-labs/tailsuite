package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

// Why tofu/ can't be used is the run's own reason, whichever it is. The page shows it
// as it is, and internal/ui/testdata/matrix.py has these same words (#157). A command
// that a reason names does what it says: the test runs it.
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
	const (
		extra   = "tofu/extra.tf:1: a resource block applies something beside tailsuite.tf, so the lab would differ from production"
		missing = "tofu/tailsuite.tf is missing: tailsuite upgrade tofu writes this release's, and its .terraform.lock.hcl over any that's there"
		edited  = "tofu/tailsuite.tf isn't one this tailsuite knows. If a newer release wrote it, use that release. If it was edited, tailsuite upgrade tofu --force replaces it and .terraform.lock.hcl with this release's: the edits are lost, and OpenTofu's next apply destroys any resource they added. tailnet.auto.tfvars stays"
		older   = "tofu/tailsuite.tf is v0.2.1's, and it would ignore the routes in tailnet.auto.tfvars: tailsuite upgrade tofu replaces it and .terraform.lock.hcl with this release's"
		next    = ". OpenTofu's next apply in production then turns on the routes that tailnet.auto.tfvars lists, and turns off every other route of those devices"
	)
	command := regexp.MustCompile(`tailsuite (upgrade tofu(?: --force)?)`)
	for problem, spoil := range map[string]func(tofuDir string) error{
		extra:          write("extra.tf", `resource "tailscale_dns_nameservers" "x" { nameservers = ["192.0.2.1"] }`),
		missing + next: func(tofuDir string) error { return os.Remove(filepath.Join(tofuDir, tofu.ModuleFile)) },
		edited + next:  write(tofu.ModuleFile, string(tofu.Current().Module)+"# mine\n"),
		older + next:   write(tofu.ModuleFile, string(old)),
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

		named := command.FindStringSubmatch(problem)
		if named == nil {
			continue // it names none
		}
		values, lock := filepath.Join(dir, "tofu", tofu.ValuesFile), filepath.Join(dir, "tofu", tofu.LockFile)
		before, err := os.ReadFile(values)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(lock, []byte("# the project's own\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, errOut := runCmd(t, append(strings.Fields(named[1]), "--dir", dir)...); code != 0 {
			t.Errorf("%s: %s: exit %d, %s", problem, named[0], code, errOut)
		}
		if left := tofu.CheckProject(filepath.Join(dir, "tofu")); len(left) != 0 {
			t.Errorf("%s: after %s: %q", problem, named[0], left)
		}
		if after, err := os.ReadFile(values); err != nil || !slices.Equal(before, after) {
			t.Errorf("%s: %s changed %s: %v", problem, named[0], tofu.ValuesFile, err)
		}
		if got, err := os.ReadFile(lock); err != nil || !slices.Equal(got, tofu.Current().Lock) {
			t.Errorf("%s: %s didn't replace %s: %v", problem, named[0], tofu.LockFile, err)
		}
	}
}
