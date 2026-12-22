package tofu

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	proj "github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
	"github.com/bulkhead-labs/tailsuite/internal/templates"
)

// templateProject writes the startup template into a new project folder.
func templateProject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files, err := templates.Files("startup")
	if err != nil {
		t.Fatal(err)
	}
	if err := templates.Write(dir, files); err != nil {
		t.Fatal(err)
	}
	return dir
}

// freshProject copies a project's non-tofu inputs byte-for-byte into a new
// folder: policy.hujson, lab.yaml, tests/ and .gitignore if present. It
// never copies tofu/ or .tailsuite/ (decision 0044).
func freshProject(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	for _, name := range []string{proj.PolicyFile, proj.LabFile, ".gitignore"} {
		b, err := os.ReadFile(filepath.Join(src, name))
		if errors.Is(err, fs.ErrNotExist) && name == ".gitignore" {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srcTests := filepath.Join(src, "tests")
	if _, err := os.Stat(srcTests); err == nil {
		err := filepath.WalkDir(srcTests, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(src, p)
			if err != nil {
				return err
			}
			if d.IsDir() {
				return os.MkdirAll(filepath.Join(dst, rel), 0o750)
			}
			b, err := os.ReadFile(p) //nolint:gosec // G122: test fixture tree under t.TempDir
			if err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(dst, rel), b, 0o600)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func TestExportWritesTofuOnly(t *testing.T) {
	source := templateProject(t)
	p, err := proj.Load(source)
	if err != nil {
		t.Fatal(err)
	}
	values, devices, tagged, err := proj.ExportTFVars(p.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	if devices != 4 || tagged != 2 {
		t.Errorf("counts = %d devices, %d tagged; want 4, 2", devices, tagged)
	}
	if !strings.HasPrefix(string(values), "# Written by tailsuite export from the tailnet model. The files are yours now.\n") {
		t.Errorf("tfvars header:\n%s", values)
	}
	for _, want := range []string{"devices = {", `tags = ["tag:db"]`, `tags = ["tag:prod"]`} {
		if !strings.Contains(string(values), want) {
			t.Errorf("tfvars lacks %q:\n%s", want, values)
		}
	}
	if strings.Contains(string(values), "laptop") || strings.Contains(string(values), "bobs-laptop") {
		t.Errorf("untagged devices were written:\n%s", values)
	}
	if strings.Index(string(values), "db") > strings.Index(string(values), "server") {
		t.Errorf("devices aren't in name order:\n%s", values)
	}

	sourceFiles := snapshot(t, source)
	dest := t.TempDir()
	if err := Export(dest, values, false); err != nil {
		t.Fatal(err)
	}
	entries := names(t, dest)
	if !slices.Equal(entries, []string{"tofu"}) {
		t.Errorf("dest holds %q, want only tofu/", entries)
	}
	if got := names(t, filepath.Join(dest, "tofu")); !slices.Equal(got, []string{ValuesFile, ModuleFile}) {
		t.Errorf("tofu/ holds %q", got)
	}
	if fi, err := os.Stat(filepath.Join(dest, "tofu")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("tofu/ mode = %v, %v; want 0755", fi.Mode().Perm(), err)
	}
	for _, name := range []string{ModuleFile, ValuesFile} {
		if fi, err := os.Stat(filepath.Join(dest, "tofu", name)); err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("%s mode = %v, %v; want 0644", name, fi.Mode().Perm(), err)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dest, "tofu", ModuleFile)); err != nil || !bytes.Equal(b, Current().Module) {
		t.Errorf("exported module doesn't match this release's")
	}
	if b, err := os.ReadFile(filepath.Join(dest, "tofu", ValuesFile)); err != nil || !bytes.Equal(b, values) {
		t.Errorf("exported values differ")
	}
	if problems := CheckProject(filepath.Join(dest, "tofu")); len(problems) > 0 {
		t.Errorf("CheckProject: %q", problems)
	}
	vars, err := proj.ReadTFVars(values, ValuesFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(vars.Devices) != 2 || !slices.Equal(vars.Devices["db"].Tags, []string{"tag:db"}) || !slices.Equal(vars.Devices["server"].Tags, []string{"tag:prod"}) {
		t.Errorf("ReadTFVars = %+v", vars.Devices)
	}
	if _, ok := vars.Devices["laptop"]; ok {
		t.Error("untagged laptop was written to tfvars")
	}

	// Exporting again gives the same bytes; an existing empty tofu/ works too.
	again := t.TempDir()
	if err := os.Mkdir(filepath.Join(again, "tofu"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := Export(again, values, false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{ModuleFile, ValuesFile} {
		a, _ := os.ReadFile(filepath.Join(dest, "tofu", name))
		b, _ := os.ReadFile(filepath.Join(again, "tofu", name))
		if !bytes.Equal(a, b) {
			t.Errorf("%s isn't deterministic", name)
		}
	}
	if got := names(t, again); !slices.Equal(got, []string{"tofu"}) {
		t.Errorf("export over an empty tofu/ left %q", got)
	}

	// The source project is untouched when dest differs.
	if !reflect.DeepEqual(snapshot(t, source), sourceFiles) {
		t.Error("export changed the source project")
	}
	if _, err := os.Stat(filepath.Join(source, ".tailsuite")); err == nil {
		t.Error("export wrote .tailsuite into the source")
	}
}

func TestExportTFVarsSortsAndOmitsUntagged(t *testing.T) {
	tailnet := model.Tailnet{Devices: []model.Device{
		{Name: "web", Tags: []string{"tag:z", "tag:a"}},
		{Name: "laptop", User: "alice@example.com"},
		{Name: "db", Tags: []string{"tag:m"}},
	}}
	values, devices, tagged, err := proj.ExportTFVars(tailnet)
	if err != nil {
		t.Fatal(err)
	}
	if devices != 3 || tagged != 2 {
		t.Errorf("counts = %d, %d; want 3, 2", devices, tagged)
	}
	vars, err := proj.ReadTFVars(values, ValuesFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(vars.Devices) != 2 || !slices.Equal(vars.Devices["web"].Tags, []string{"tag:a", "tag:z"}) || len(vars.Devices["db"].Tags) != 1 {
		t.Errorf("ReadTFVars = %+v\n%s", vars.Devices, values)
	}
	if strings.Index(string(values), `"tag:a"`) > strings.Index(string(values), `"tag:z"`) {
		t.Errorf("tags aren't sorted:\n%s", values)
	}
	if strings.Index(string(values), `web`) < strings.Index(string(values), `db`) {
		t.Errorf("devices aren't sorted:\n%s", values)
	}
	if strings.Contains(string(values), "laptop") {
		t.Errorf("untagged device was written:\n%s", values)
	}

	for name, devs := range map[string][]model.Device{
		"none tagged": {{Name: "laptop", User: "alice@example.com"}},
		"none at all": nil,
	} {
		values, devices, tagged, err := proj.ExportTFVars(model.Tailnet{Devices: devs})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if tagged != 0 || devices != len(devs) {
			t.Errorf("%s: counts = %d, %d", name, devices, tagged)
		}
		if !strings.Contains(string(values), "devices = {}") {
			t.Errorf("%s: tfvars:\n%s", name, values)
		}
		vars, err := proj.ReadTFVars(values, ValuesFile)
		if err != nil || len(vars.Devices) != 0 {
			t.Errorf("%s: ReadTFVars = %+v, %v", name, vars.Devices, err)
		}
	}
}

func TestExportTFVarsRefusesInvalidTags(t *testing.T) {
	for name, devs := range map[string][]model.Device{
		"a tag that isn't one": {{Name: "server", Tags: []string{"prod"}}},
		"a tag twice":          {{Name: "server", Tags: []string{"tag:prod", "tag:prod"}}},
		"a device twice":       {{Name: "server", Tags: []string{"tag:prod"}}, {Name: "server", Tags: []string{"tag:db"}}},
	} {
		if _, _, _, err := proj.ExportTFVars(model.Tailnet{Devices: devs}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExportRefusesExistingFilesAndOtherEntries(t *testing.T) {
	values, _, _, err := proj.ExportTFVars(model.Tailnet{Devices: []model.Device{{Name: "server", Tags: []string{"tag:prod"}}}})
	if err != nil {
		t.Fatal(err)
	}

	// Existing targets: refused without force, then replaced with force.
	dest := t.TempDir()
	tofuDir := filepath.Join(dest, "tofu")
	if err := os.Mkdir(tofuDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tofuDir, ModuleFile), []byte("old module\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tofuDir, ValuesFile), []byte("old values = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Export(dest, values, false); err == nil || !strings.Contains(err.Error(), "tofu/"+ModuleFile) || !strings.Contains(err.Error(), "tofu/"+ValuesFile) || !strings.Contains(err.Error(), "--force") {
		t.Errorf("export over existing files: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(tofuDir, ModuleFile)); string(b) != "old module\n" {
		t.Error("a refused export changed the module")
	}
	if err := Export(dest, values, true); err != nil {
		t.Fatalf("export --force: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(tofuDir, ModuleFile)); !bytes.Equal(b, Current().Module) {
		t.Error("--force didn't replace the module")
	}
	if b, _ := os.ReadFile(filepath.Join(tofuDir, ValuesFile)); !bytes.Equal(b, values) {
		t.Error("--force didn't replace the values")
	}
	if got := names(t, dest); !slices.Equal(got, []string{"tofu"}) {
		t.Errorf("forced export left %q", got)
	}
	if got := names(t, tofuDir); !slices.Equal(got, []string{ValuesFile, ModuleFile}) {
		t.Errorf("forced export left %q in tofu/", got)
	}
	if problems := CheckProject(tofuDir); len(problems) > 0 {
		t.Errorf("CheckProject after forced export: %q", problems)
	}

	// One existing target: named, and force writes both.
	one := t.TempDir()
	if err := os.Mkdir(filepath.Join(one, "tofu"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(one, "tofu", ModuleFile), []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Export(one, values, false); err == nil || !strings.Contains(err.Error(), "tofu/"+ModuleFile+" already exists") {
		t.Errorf("export over one existing file: %v", err)
	}
	if err := Export(one, values, true); err != nil {
		t.Fatal(err)
	}
	if got := names(t, filepath.Join(one, "tofu")); !slices.Equal(got, []string{ValuesFile, ModuleFile}) {
		t.Errorf("tofu/ after force = %q", got)
	}

	// Any other entry in tofu/ is refused always, --force or not.
	for _, force := range []bool{false, true} {
		other := t.TempDir()
		if err := os.Mkdir(filepath.Join(other, "tofu"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(other, "tofu", "main.tf"), []byte("resource \"x\" \"y\" {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := Export(other, values, force)
		if err == nil || !strings.Contains(err.Error(), "main.tf") {
			t.Errorf("force=%v with another tofu file: %v", force, err)
		}
		if b, _ := os.ReadFile(filepath.Join(other, "tofu", "main.tf")); string(b) != "resource \"x\" \"y\" {}\n" {
			t.Error("export touched the other tofu file")
		}
		if got := names(t, filepath.Join(other, "tofu")); !slices.Equal(got, []string{"main.tf"}) {
			t.Errorf("tofu/ after refusal = %q", got)
		}
		if got := names(t, other); !slices.Equal(got, []string{"tofu"}) {
			t.Errorf("refused export left %q", got)
		}
	}
}

func TestExportValidatesBeforeTouchingTofu(t *testing.T) {
	// Invalid tfvars HCL.
	dest := t.TempDir()
	if err := Export(dest, []byte("devices = {\n"), false); err == nil {
		t.Error("invalid tfvars accepted")
	}
	if got := names(t, dest); len(got) != 0 {
		t.Errorf("failed export left %q", got)
	}
	// A variable tailsuite.tf doesn't declare.
	if err := Export(dest, []byte("devices = {}\npolicy_file = \"../elsewhere\"\n"), false); err == nil || !strings.Contains(err.Error(), "policy_file") {
		t.Errorf("undeclared variable: %v", err)
	}
	if got := names(t, dest); len(got) != 0 {
		t.Errorf("failed export left %q", got)
	}
	// With --force, a bad value doesn't touch existing files either.
	existing := t.TempDir()
	if err := Export(existing, []byte("devices = {}\n"), false); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, existing)
	if err := Export(existing, []byte("devices = {\n"), true); err == nil {
		t.Error("invalid tfvars accepted with --force")
	}
	if !reflect.DeepEqual(snapshot(t, existing), before) {
		t.Error("a failed forced export changed tofu/")
	}
}

func TestExportRefusesMissingOrFileDestination(t *testing.T) {
	values := []byte("devices = {}\n")
	missing := filepath.Join(t.TempDir(), "no-such-dir")
	if err := Export(missing, values, false); err == nil || !strings.Contains(err.Error(), missing) {
		t.Errorf("missing dest: %v", err)
	}
	if _, err := os.Stat(missing); err == nil {
		t.Error("export created a missing destination")
	}
	file := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Export(file, values, false); err == nil || !strings.Contains(err.Error(), "isn't a directory") {
		t.Errorf("file dest: %v", err)
	}
	notDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(notDir, "tofu"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Export(notDir, values, false); err == nil || !strings.Contains(err.Error(), "isn't a directory") {
		t.Errorf("tofu that's a file: %v", err)
	}
}

func TestExportedProjectReadsBack(t *testing.T) {
	source := templateProject(t)
	srcP, err := proj.Load(source)
	if err != nil {
		t.Fatal(err)
	}
	fresh := freshProject(t, source)
	if _, err := os.Stat(filepath.Join(fresh, "tofu")); err == nil {
		t.Fatal("the fresh project has a tofu/")
	}
	if _, err := os.Stat(filepath.Join(fresh, ".tailsuite")); err == nil {
		t.Fatal("the fresh project has .tailsuite/")
	}
	values, _, _, err := proj.ExportTFVars(srcP.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	if err := Export(fresh, values, false); err != nil {
		t.Fatal(err)
	}
	if problems := CheckProject(filepath.Join(fresh, "tofu")); len(problems) > 0 {
		t.Errorf("CheckProject(fresh/tofu): %q", problems)
	}
	freshP, err := proj.Load(fresh)
	if err != nil {
		t.Fatal(err)
	}

	// The models are equal field by field: devices' name, user, tags, OS,
	// client version and IP; users; and the policy bytes.
	if len(srcP.Tailnet.Devices) != len(freshP.Tailnet.Devices) || len(freshP.Tailnet.Devices) != 4 {
		t.Fatalf("devices: source %d, fresh %d, want 4", len(srcP.Tailnet.Devices), len(freshP.Tailnet.Devices))
	}
	for i := range srcP.Tailnet.Devices {
		a, b := srcP.Tailnet.Devices[i], freshP.Tailnet.Devices[i]
		if a.Name != b.Name || a.User != b.User || !slices.Equal(a.Tags, b.Tags) || a.OS != b.OS || a.ClientVersion != b.ClientVersion || a.IPv4 != b.IPv4 {
			t.Errorf("device %d differs: %+v vs %+v", i, a, b)
		}
	}
	if !reflect.DeepEqual(srcP.Tailnet.Users, freshP.Tailnet.Users) {
		t.Errorf("users differ: %+v vs %+v", srcP.Tailnet.Users, freshP.Tailnet.Users)
	}
	if !bytes.Equal(srcP.Tailnet.Policy.Raw, freshP.Tailnet.Policy.Raw) {
		t.Error("policy bytes differ")
	}
	for _, rel := range []string{proj.PolicyFile, proj.LabFile, filepath.Join("tests", "startup.yaml")} {
		a, err := os.ReadFile(filepath.Join(source, rel))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(fresh, rel))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(a, b) {
			t.Errorf("%s differs after the fresh copy", rel)
		}
	}
	if a, b := engine.PlanEveryDevice(srcP.Tailnet), engine.PlanEveryDevice(freshP.Tailnet); !reflect.DeepEqual(a, b) {
		t.Errorf("PlanEveryDevice differs:\n%+v\n%+v", a, b)
	}
	e := headscale.New(headscale.Config{})
	lowSrc, err := e.Lower(srcP.Tailnet)
	if err != nil || lowSrc.Err() != nil {
		t.Fatalf("source Lower: %v %v", err, lowSrc.Err())
	}
	lowFresh, err := e.Lower(freshP.Tailnet)
	if err != nil || lowFresh.Err() != nil {
		t.Fatalf("fresh Lower: %v %v", err, lowFresh.Err())
	}
	if !reflect.DeepEqual(lowSrc, lowFresh) {
		t.Errorf("headscale Lower differs:\n%+v\n%+v", lowSrc, lowFresh)
	}
	planned := func(p *proj.Project, low engine.Lowering) []suite.Planned {
		t.Helper()
		tests, err := suite.ReadDir(p.Dir)
		if err != nil {
			t.Fatal(err)
		}
		tests = append(tests, suite.PolicyTests(p.Tailnet.Policy)...)
		got, err := suite.Build(p, tests, e.Capabilities(), low)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	srcPlanned, freshPlanned := planned(srcP, lowSrc), planned(freshP, lowFresh)
	if len(srcPlanned) == 0 || !reflect.DeepEqual(srcPlanned, freshPlanned) {
		t.Errorf("planned suite differs (%d vs %d tests)", len(srcPlanned), len(freshPlanned))
	}
}

func TestExportedProjectPreparesRun(t *testing.T) {
	source := templateProject(t)
	p, err := proj.Load(source)
	if err != nil {
		t.Fatal(err)
	}
	values, _, _, err := proj.ExportTFVars(p.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	fresh := freshProject(t, source)
	if err := Export(fresh, values, false); err != nil {
		t.Fatal(err)
	}
	r, err := PrepareRun(fresh, "0123abcd", []byte(`{"grants": []}`), Lab{Tailnet: "lab.example", BaseURL: "https://api.example"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Remove() }()
	if r.Release.Name != "current" {
		t.Errorf("run release = %q", r.Release.Name)
	}
	if b, err := os.ReadFile(filepath.Join(r.Dir, "tofu", ModuleFile)); err != nil || !bytes.Equal(b, Current().Module) {
		t.Errorf("run directory module differs: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(r.Dir, "tofu", ValuesFile)); err != nil || !bytes.Equal(b, values) {
		t.Errorf("run directory values differ: %v", err)
	}
	for _, name := range []string{"lab.tf", LockFile} {
		if _, err := os.Stat(filepath.Join(r.Dir, "tofu", name)); err != nil {
			t.Errorf("run directory has no %s: %v", name, err)
		}
	}
}

// names lists a directory's entries, sorted.
func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Name()
	}
	slices.Sort(out)
	return out
}

// snapshot reads every file under dir by relative path.
func snapshot(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // G122: test fixture tree under t.TempDir
		if err != nil {
			return err
		}
		out[rel] = b
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
